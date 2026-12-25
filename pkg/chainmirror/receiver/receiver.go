// Package receiver implements a durable HTTP receiver for chainmirror v2.
// It is intentionally separate from the Xhelix agent and should be deployed
// under an independently administered identity and storage root.
package receiver

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/chain"
	"github.com/xhelix/xhelix/pkg/chainmirror"
)

const (
	appendPath       = "/v1/append"
	maxManifestBytes = 64 << 10
	maxHostsHard     = 1 << 16
	maxRecordsHard   = 1 << 20
	maxInFlightHard  = 256
	maxBytesHard     = 10 << 30
)

// Pin ties the verified mTLS leaf certificate to a host ID and an
// independently provisioned Ed25519 chain key. InitialSequence/InitialHash
// establish an explicit anchor when mirroring starts after local history has
// already been created. Use sequence 0 and the all-zero hash for a genesis
// anchor.
type Pin struct {
	HostID           string
	ClientCertSHA256 string
	HostPublicKey    ed25519.PublicKey
	InitialSequence  uint64
	InitialHash      string
}

// Config bounds and identifies the receiver's durable store.
type Config struct {
	RootDir     string
	Pins        []Pin
	MaxHosts    int
	MaxRecords  int
	MaxInFlight int
	MaxBytes    int64
}

type diskRecord struct {
	Manifest chainmirror.Manifest `json:"manifest"`
	Receipt  chainmirror.Receipt  `json:"receipt"`
}

type hostState struct {
	pin      Pin
	lastSeq  uint64
	lastHash string
	records  map[uint64]recordIndex
	log      *os.File
	bytes    int64
	failed   bool
}

type recordIndex struct {
	manifestDigest [sha256.Size]byte
	receipt        chainmirror.Receipt
}

// Receiver validates and durably stores host commitments before acknowledging.
// It permits only one process to own RootDir at a time.
type Receiver struct {
	mu              sync.Mutex
	root            string
	maxBytes        int64
	maxHosts        int
	maxRecords      int
	recordCount     int
	appendSlots     chan struct{}
	used            int64
	hosts           map[string]*hostState
	byCert          map[string]*hostState
	lock            *os.File
	closed          bool
	healthErr       error
	capacityReached bool
	syncDir         func(string) error
}

func New(cfg Config) (*Receiver, error) {
	if strings.TrimSpace(cfg.RootDir) == "" {
		return nil, errors.New("receiver root directory is required")
	}
	if cfg.MaxHosts == 0 {
		cfg.MaxHosts = 4096
	}
	if cfg.MaxRecords == 0 {
		cfg.MaxRecords = 262144
	}
	if cfg.MaxInFlight == 0 {
		cfg.MaxInFlight = 32
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = 1 << 30
	}
	if cfg.MaxHosts < 1 || cfg.MaxHosts > maxHostsHard || cfg.MaxRecords < 1 || cfg.MaxRecords > maxRecordsHard || cfg.MaxInFlight < 1 || cfg.MaxInFlight > maxInFlightHard || cfg.MaxBytes < maxManifestBytes || cfg.MaxBytes > maxBytesHard {
		return nil, errors.New("invalid receiver bounds")
	}
	if len(cfg.Pins) == 0 || len(cfg.Pins) > cfg.MaxHosts {
		return nil, errors.New("receiver requires a bounded nonempty host pin set")
	}
	root, err := filepath.Abs(cfg.RootDir)
	if err != nil {
		return nil, err
	}
	root = filepath.Clean(root)
	if err := validateRootAncestors(filepath.Dir(root)); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	st, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || owner.Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("receiver root must be an owned private non-symlink directory")
	}
	lockPath := filepath.Join(root, ".receiver.lock")
	lockFD, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	lf := os.NewFile(uintptr(lockFD), lockPath)
	lockInfo, err := lf.Stat()
	if err != nil {
		_ = lf.Close()
		return nil, err
	}
	lockOwner, lockOwnerOK := lockInfo.Sys().(*syscall.Stat_t)
	if !lockOwnerOK || !lockInfo.Mode().IsRegular() || lockOwner.Uid != uint32(os.Geteuid()) || lockInfo.Mode().Perm()&0077 != 0 {
		_ = lf.Close()
		return nil, errors.New("receiver lock must be an owned private regular file")
	}
	if err = syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("receiver store already has an owner: %w", err)
	}
	r := &Receiver{root: root, maxBytes: cfg.MaxBytes, maxHosts: cfg.MaxHosts, maxRecords: cfg.MaxRecords, appendSlots: make(chan struct{}, cfg.MaxInFlight), hosts: map[string]*hostState{}, byCert: map[string]*hostState{}, lock: lf, syncDir: syncDirectory}
	cleanup := func(e error) (*Receiver, error) { _ = r.Close(); return nil, e }
	for _, p := range cfg.Pins {
		if err := validatePin(p); err != nil {
			return cleanup(err)
		}
		if _, exists := r.hosts[p.HostID]; exists {
			return cleanup(errors.New("duplicate receiver host id"))
		}
		if _, exists := r.byCert[strings.ToLower(p.ClientCertSHA256)]; exists {
			return cleanup(errors.New("duplicate receiver client certificate pin"))
		}
		cp := p
		cp.HostPublicKey = append(ed25519.PublicKey(nil), p.HostPublicKey...)
		h := &hostState{pin: cp, lastSeq: p.InitialSequence, lastHash: strings.ToLower(p.InitialHash), records: map[uint64]recordIndex{}}
		if err := r.loadHost(h); err != nil {
			return cleanup(fmt.Errorf("load host %s: %w", p.HostID, err))
		}
		r.hosts[p.HostID] = h
		r.byCert[strings.ToLower(p.ClientCertSHA256)] = h
	}
	r.capacityReached = r.used >= r.maxBytes || r.recordCount >= r.maxRecords
	return r, nil
}

// validateRootAncestors prevents the receiver from following attacker-owned
// symlinks or writable non-sticky path components while opening its trust
// store. The final root itself is checked for private ownership separately.
func validateRootAncestors(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	absolute = filepath.Clean(absolute)
	parts := strings.Split(strings.TrimPrefix(absolute, string(filepath.Separator)), string(filepath.Separator))
	cur := string(filepath.Separator)
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return fmt.Errorf("inspect receiver path component %q: %w", cur, err)
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe receiver path component %q", cur)
		}
		if owner.Uid != 0 && owner.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("untrusted owner on receiver path component %q", cur)
		}
		if st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("writable receiver path component %q", cur)
		}
	}
	return nil
}

func validatePin(p Pin) error {
	if p.HostID == "" || len(p.HostID) > 256 || strings.ContainsAny(p.HostID, "\x00\r\n/\\") {
		return errors.New("invalid pinned host id")
	}
	cert, err := hex.DecodeString(p.ClientCertSHA256)
	if err != nil || len(cert) != sha256.Size {
		return errors.New("client certificate pin must be a SHA-256 hex digest")
	}
	if len(p.HostPublicKey) != ed25519.PublicKeySize {
		return errors.New("pinned host public key must be Ed25519")
	}
	if p.InitialHash == "" {
		return errors.New("explicit initial chain hash is required")
	}
	hash, err := hex.DecodeString(p.InitialHash)
	if err != nil || len(hash) != sha256.Size {
		return errors.New("initial hash must be a SHA-256 hex digest")
	}
	if p.InitialSequence == 0 && !bytes.Equal(hash, make([]byte, 32)) {
		return errors.New("genesis anchor must use the zero hash")
	}
	if p.InitialSequence == ^uint64(0) {
		return errors.New("initial sequence cannot be exhausted")
	}
	return nil
}

// TLSConfig returns a server TLS config that verifies client certificates
// against the supplied CA roots. The HTTP handler additionally checks exact
// leaf-certificate pins against each configured host.
func (r *Receiver) TLSConfig(clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
}

// Handler exposes the append endpoint and a small health endpoint.
func (r *Receiver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(appendPath, r.handleAppend)
	mux.HandleFunc("/healthz", r.handleHealth)
	return mux
}

func (r *Receiver) handleHealth(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.healthErr != nil || r.capacityReached {
		http.Error(w, "degraded", http.StatusServiceUnavailable)
		return
	}
	for _, h := range r.hosts {
		if h.failed {
			http.Error(w, "degraded", http.StatusServiceUnavailable)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "hosts": len(r.hosts), "stored_bytes": r.used})
}

func (r *Receiver) handleAppend(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost || req.URL.Path != appendPath {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	select {
	case r.appendSlots <- struct{}{}:
		defer func() { <-r.appendSlots }()
	default:
		http.Error(w, "receiver request capacity reached", http.StatusServiceUnavailable)
		return
	}
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.PeerCertificates) == 0 {
		http.Error(w, "verified client certificate required", http.StatusUnauthorized)
		return
	}
	certHash := sha256.Sum256(req.TLS.PeerCertificates[0].Raw)
	certKey := hex.EncodeToString(certHash[:])
	r.mu.Lock()
	h := r.byCert[certKey]
	r.mu.Unlock()
	if h == nil {
		http.Error(w, "client certificate is not pinned", http.StatusForbidden)
		return
	}
	if req.Header.Get("X-Xhelix-Host") != h.pin.HostID {
		http.Error(w, "host header does not match pinned client identity", http.StatusForbidden)
		return
	}
	if req.ContentLength > maxManifestBytes {
		http.Error(w, "manifest too large", http.StatusRequestEntityTooLarge)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxManifestBytes))
	if err != nil {
		http.Error(w, "invalid or oversized request body", http.StatusRequestEntityTooLarge)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var m chainmirror.Manifest
	if err := dec.Decode(&m); err != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid manifest JSON", http.StatusBadRequest)
		return
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, body) {
		http.Error(w, "manifest must use canonical JSON", http.StatusBadRequest)
		return
	}
	if err := validateManifest(m, h.pin); err != nil {
		http.Error(w, "manifest rejected", http.StatusBadRequest)
		return
	}
	if req.Context().Err() != nil {
		http.Error(w, "request canceled", http.StatusRequestTimeout)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.healthErr != nil || h.failed {
		http.Error(w, "receiver degraded", http.StatusServiceUnavailable)
		return
	}
	if m.HostID != h.pin.HostID {
		http.Error(w, "manifest host mismatch", http.StatusForbidden)
		return
	}
	if old, ok := h.records[m.Sequence]; ok {
		if old.manifestDigest != manifestDigest(m) {
			http.Error(w, "sequence conflict", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(old.receipt)
		return
	}
	if m.Sequence != h.lastSeq+1 || m.PrevHashHex != h.lastHash {
		http.Error(w, "sequence or predecessor mismatch", http.StatusConflict)
		return
	}
	receipt := chainmirror.Receipt{Sequence: m.Sequence, TailHashHex: m.HashHex, StoredAt: time.Now().UTC()}
	record := diskRecord{Manifest: m, Receipt: receipt}
	line, err := json.Marshal(record)
	if err != nil {
		http.Error(w, "encode failed", 500)
		return
	}
	line = append(line, '\n')
	if r.used+int64(len(line)) > r.maxBytes || h.bytes+int64(len(line)) > r.maxBytes || r.recordCount >= r.maxRecords {
		r.capacityReached = true
		http.Error(w, "receiver storage limit reached", http.StatusInsufficientStorage)
		return
	}
	if err := r.appendDurable(h, line); err != nil {
		h.failed = true
		r.healthErr = fmt.Errorf("ambiguous durable append for %s/%d: %w", h.pin.HostID, m.Sequence, err)
		http.Error(w, "durable store unavailable", http.StatusServiceUnavailable)
		return
	}
	h.records[m.Sequence] = recordIndex{manifestDigest: manifestDigest(m), receipt: receipt}
	h.lastSeq = m.Sequence
	h.lastHash = m.HashHex
	h.bytes += int64(len(line))
	r.used += int64(len(line))
	r.recordCount++
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(receipt)
}

func (r *Receiver) appendDurable(h *hostState, line []byte) error {
	if h.log == nil {
		path := filepath.Join(r.root, hostDirectory(h.pin.HostID), "manifest.log")
		hostDir := filepath.Dir(path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		dirInfo, err := os.Lstat(hostDir)
		if err != nil {
			return err
		}
		dirOwner, ok := dirInfo.Sys().(*syscall.Stat_t)
		if !ok || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || dirOwner.Uid != uint32(os.Geteuid()) || dirInfo.Mode().Perm()&0077 != 0 {
			return errors.New("unsafe receiver host directory")
		}
		// Persist the host-directory entry in RootDir before creating the log.
		// Syncing hostDir alone cannot make this parent entry durable.
		if err := r.syncDir(r.root); err != nil {
			return fmt.Errorf("sync receiver root before journal creation: %w", err)
		}
		fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_WRONLY|syscall.O_APPEND|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), path)
		fileInfo, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return err
		}
		fileOwner, ownerOK := fileInfo.Sys().(*syscall.Stat_t)
		if !ownerOK || !fileInfo.Mode().IsRegular() || fileOwner.Uid != uint32(os.Geteuid()) || fileInfo.Mode().Perm()&0077 != 0 {
			_ = f.Close()
			return errors.New("unsafe receiver journal file")
		}
		if err = f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		if err = r.syncDir(hostDir); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync receiver host directory after journal creation: %w", err)
		}
		h.log = f
	}
	n, err := h.log.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = h.log.Sync()
	}
	return err
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func (r *Receiver) loadHost(h *hostState) error {
	path := filepath.Join(r.root, hostDirectory(h.pin.HostID), "manifest.log")
	st, err := os.Lstat(filepath.Dir(path))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || owner.Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0077 != 0 {
		return errors.New("unsafe host storage directory")
	}
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	fst, ok := info.Sys().(*syscall.Stat_t)
	if !ok || fst.Uid != uint32(os.Geteuid()) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("unsafe receiver journal file")
	}
	if info.Size() > r.maxBytes-r.used {
		return errors.New("receiver storage limit exceeded")
	}
	reader := bufio.NewReaderSize(f, 4096)
	for {
		line, readErr := readBoundedLine(reader, maxManifestBytes*2)
		if readErr == io.EOF {
			if len(line) > 0 {
				return errors.New("receiver journal has an incomplete final record; refusing implicit recovery")
			}
			break
		}
		if readErr != nil {
			return readErr
		}
		if len(line) < 2 {
			return errors.New("empty receiver journal record")
		}
		var rec diskRecord
		d := json.NewDecoder(bytes.NewReader(line[:len(line)-1]))
		d.DisallowUnknownFields()
		if err := d.Decode(&rec); err != nil {
			return fmt.Errorf("corrupt receiver journal: %w", err)
		}
		if err := validateManifest(rec.Manifest, h.pin); err != nil {
			return fmt.Errorf("invalid journal manifest: %w", err)
		}
		if rec.Manifest.HostID != h.pin.HostID || rec.Receipt.Sequence != rec.Manifest.Sequence || rec.Receipt.TailHashHex != rec.Manifest.HashHex || rec.Receipt.StoredAt.IsZero() {
			return errors.New("journal receipt does not match manifest")
		}
		if rec.Manifest.Sequence != h.lastSeq+1 || rec.Manifest.PrevHashHex != h.lastHash {
			return errors.New("receiver journal has chain discontinuity")
		}
		if r.recordCount >= r.maxRecords {
			return errors.New("receiver record count exceeds configured limit")
		}
		h.records[rec.Manifest.Sequence] = recordIndex{manifestDigest: manifestDigest(rec.Manifest), receipt: rec.Receipt}
		h.lastSeq = rec.Manifest.Sequence
		h.lastHash = rec.Manifest.HashHex
		h.bytes += int64(len(line))
		r.used += int64(len(line))
		r.recordCount++
		if r.used > r.maxBytes {
			return errors.New("receiver storage limit exceeded")
		}
	}
	return nil
}

func readBoundedLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > max {
			return nil, errors.New("receiver journal record too large")
		}
		line = append(line, part...)
		if err == nil {
			return line, nil
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, err
	}
}

func validateManifest(m chainmirror.Manifest, p Pin) error {
	if m.Version != 2 || m.HostID != p.HostID || m.Sequence == 0 || m.BatchID+1 != m.Sequence || m.EventCount == 0 || m.StartTime.IsZero() || m.EndTime.IsZero() || m.FlushedAt.IsZero() || m.EndTime.Before(m.StartTime) {
		return errors.New("invalid manifest fields")
	}
	for _, v := range []string{m.PrevHashHex, m.BodyHashHex, m.HashHex} {
		b, e := hex.DecodeString(v)
		if e != nil || len(b) != sha256.Size || strings.ToLower(v) != v {
			return errors.New("invalid manifest hash")
		}
	}
	pubBytes, e := hex.DecodeString(m.PubKeyHex)
	if e != nil || !bytes.Equal(pubBytes, p.HostPublicKey) {
		return errors.New("host public key pin mismatch")
	}
	keyID, e := hex.DecodeString(m.HostKeyIDHex)
	if e != nil || len(keyID) != 16 {
		return errors.New("invalid host key id")
	}
	kh := sha256.Sum256(p.HostPublicKey)
	if !bytes.Equal(keyID, kh[:16]) {
		return errors.New("host key id pin mismatch")
	}
	prev, _ := hex.DecodeString(m.PrevHashHex)
	body, _ := hex.DecodeString(m.BodyHashHex)
	sig, e := hex.DecodeString(m.SignatureHex)
	var p32, b32 [32]byte
	var k16 [16]byte
	copy(p32[:], prev)
	copy(b32[:], body)
	copy(k16[:], keyID)
	if e != nil || !chain.VerifyBatchSignature(p.HostPublicKey, m.BatchID, m.StartTime, m.EndTime, m.EventCount, p32, b32, k16, sig) {
		return errors.New("invalid chain signature")
	}
	return nil
}

func manifestDigest(m chainmirror.Manifest) [sha256.Size]byte {
	b, _ := json.Marshal(m)
	return sha256.Sum256(b)
}
func hostDirectory(host string) string {
	h := sha256.Sum256([]byte(host))
	return hex.EncodeToString(h[:])
}

// Health returns a stable machine-readable snapshot without exposing secrets.
func (r *Receiver) Health() (map[string]any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errors.New("receiver closed")
	}
	if r.healthErr != nil {
		return nil, r.healthErr
	}
	hosts := make(map[string]map[string]any, len(r.hosts))
	for id, h := range r.hosts {
		hosts[id] = map[string]any{"last_sequence": h.lastSeq, "tail_hash": h.lastHash, "records": len(h.records), "failed": h.failed}
	}
	status := "ok"
	if r.capacityReached {
		status = "degraded"
	}
	return map[string]any{"status": status, "capacity_reached": r.capacityReached, "stored_bytes": r.used, "record_count": r.recordCount, "hosts": hosts}, nil
}

// Close releases the process ownership lock and file descriptors. It never
// rewrites or truncates committed records.
func (r *Receiver) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	var first error
	for _, h := range r.hosts {
		if h.log != nil {
			if e := h.log.Sync(); e != nil && first == nil {
				first = e
			}
			if e := h.log.Close(); e != nil && first == nil {
				first = e
			}
			h.log = nil
		}
	}
	if r.lock != nil {
		_ = syscall.Flock(int(r.lock.Fd()), syscall.LOCK_UN)
		if e := r.lock.Close(); e != nil && first == nil {
			first = e
		}
		r.lock = nil
	}
	return first
}
