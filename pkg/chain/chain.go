// Package chain implements xhelix's tamper-evident hash-chained
// event log.
//
// Events are batched and finalised every Interval (or on size). Each
// finalised batch is written to disk with a header that includes the
// SHA-256 of the previous batch's body, forming an append-only hash
// chain. Each batch body is also signed by the host's Ed25519 key.
//
// Tampering with any historic batch breaks the chain forward and
// invalidates the signature. Investigators verify by re-walking the
// chain with the host's public key.
package chain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// Header is the on-disk metadata for one finalised batch.
type Header struct {
	BatchID    uint64
	StartTime  time.Time
	EndTime    time.Time
	EventCount uint32
	PrevHash   [32]byte
	BodyHash   [32]byte
	Signature  [64]byte
	HostKeyID  [16]byte
}

// FinalizedBatch is immutable chain metadata made available after a batch is
// durably written. Hash is SHA-256(header || body), and PublicKey is the key
// that verifies Header.Signature. OnFinalized must be nonblocking because it
// runs while the chain's serialization lock is held.
type FinalizedBatch struct {
	Header      Header
	Hash        [32]byte
	PublicKey   ed25519.PublicKey
	FinalizedAt time.Time
}

// Chain manages the lifecycle of finalised batches in dir.
type Chain struct {
	Dir       string
	BatchCap  int           // max events per batch (default 10_000)
	BodyCap   int           // max body bytes per batch (default 4 MB)
	Interval  time.Duration // periodic finalise (default 60s)
	PrivKey   ed25519.PrivateKey
	HostKeyID [16]byte
	// OnFinalized is called once for each newly persisted batch. It is not
	// called for batches already on disk when New resumes the chain.
	OnFinalized func(FinalizedBatch)

	// MaxBatches caps the number of *.bin files kept in Dir. After each
	// finalise, the oldest batches are deleted until the count is at or
	// below MaxBatches. 0 = unbounded (legacy behavior — DO NOT USE in
	// production; pre-rotation builds destroyed disks at ~3.5MB/batch
	// × hundreds of batches/hour). Recommended: 2000-5000 for typical
	// workloads (covers ~6-24h of history at default event volume).
	//
	// Pruning writes a signed checkpoint.json (see checkpoint.go) before
	// deleting, so chain.Verify can tell legitimate pruning from a deleted
	// prefix. Long-window forensics still belongs off-host.
	MaxBatches int

	// MaxBytes caps the total size of the *.bin files kept in Dir, with the
	// same oldest-first pruning as MaxBatches (whichever cap is hit first
	// wins). The newest batch is always kept. 0 = no byte cap.
	MaxBytes int64

	mu          sync.Mutex
	current     []model.Event
	bodyBytes   int
	nextBatchID uint64
	prevHash    [32]byte

	// pruneHook, if set, runs before each pruned file is removed; a non-nil
	// return aborts the prune (test-only crash injection).
	pruneHook func(i int) error

	// AnchorEvery > 0 with a non-nil Anchor calls Anchor for every batch whose
	// id is a multiple of AnchorEvery. Anchor is the external head anchor
	// (syslog, see SyslogAnchor): deleting the newest batches of the local chain
	// is only detectable against a copy of the head kept somewhere the attacker
	// cannot reach. It runs under the chain lock and must not block.
	AnchorEvery uint64
	Anchor      func(FinalizedBatch)

	// rotErr is the most recent pruning failure (guarded by mu). A failed
	// checkpoint write stops pruning by design (nothing is deleted without a
	// signed checkpoint covering it), so the chain then grows past its caps; the
	// error used to be discarded, which is the silent-growth shape of the
	// 2026-05-24 and 2026-12-01 disk incidents.
	rotErr   string
	rotErrAt time.Time
	rotLogAt time.Time
}

// New creates (or resumes) a chain rooted at dir.
//
// On resume, New scans dir for existing batch files, reads the last
// header, and seeds nextBatchID + prevHash so the new chain links to
// the existing tail.
//
// privKey is required; nil returns an error.
func New(dir string, privKey ed25519.PrivateKey) (*Chain, error) {
	if len(privKey) == 0 {
		return nil, errors.New("chain: private key required")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	c := &Chain{
		Dir:       dir,
		BatchCap:  10_000,
		BodyCap:   4 * 1024 * 1024,
		Interval:  time.Minute,
		PrivKey:   privKey,
		HostKeyID: keyIDFor(privKey),
	}
	if err := c.resume(); err != nil {
		return nil, err
	}
	return c, nil
}

// Add appends ev to the in-progress batch and finalises if size or
// count caps are reached. Caller is responsible for invoking Tick
// (or relying on a timer) to handle the time-based cap.
func (c *Chain) Add(ev model.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	snapshot, err := ev.Snapshot()
	if err != nil {
		return err
	}
	body, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	c.current = append(c.current, snapshot)
	c.bodyBytes += len(body) + 1
	if len(c.current) >= c.BatchCap || c.bodyBytes >= c.BodyCap {
		return c.finaliseLocked()
	}
	return nil
}

// AddAndFinalize appends ev and returns the exact durably finalized batch that
// contains it. It holds the chain lock across append and finalization so a
// caller can safely bind an external receipt to this batch even while other
// event producers are active.
func (c *Chain) AddAndFinalize(ev model.Event) (FinalizedBatch, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	snapshot, err := ev.Snapshot()
	if err != nil {
		return FinalizedBatch{}, err
	}
	body, err := json.Marshal(snapshot)
	if err != nil {
		return FinalizedBatch{}, err
	}
	c.current = append(c.current, snapshot)
	c.bodyBytes += len(body) + 1
	return c.finalizeBatchLocked()
}

// Tick finalises the in-progress batch if non-empty. Call from a
// goroutine on Interval cadence.
func (c *Chain) Tick() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.current) == 0 {
		return nil
	}
	return c.finaliseLocked()
}

// Close finalises any pending batch.
func (c *Chain) Close() error { return c.Tick() }

// RetainedBatches returns the currently retained, locally verified chain range
// in sequence order. A nonzero first BatchID means rotation removed the local
// prefix; callers must not treat the returned range as complete history.
func (c *Chain) RetainedBatches() ([]FinalizedBatch, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	files, err := batchFiles(c.Dir)
	if err != nil {
		return nil, err
	}
	pub, ok := c.PrivKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("chain: invalid public key")
	}
	out := make([]FinalizedBatch, 0, len(files))
	var prev [32]byte
	var lastID uint64
	for i, path := range files {
		h, body, err := readBatch(path)
		if err != nil {
			return nil, fmt.Errorf("read retained batch %s: %w", filepath.Base(path), err)
		}
		if h.BatchID == ^uint64(0) {
			return nil, errors.New("retained chain batch sequence exhausted")
		}
		if filepath.Base(path) != fmt.Sprintf("%016x.bin", h.BatchID) {
			return nil, fmt.Errorf("retained batch filename does not match header batch id %d", h.BatchID)
		}
		if i > 0 && (h.BatchID != lastID+1 || h.PrevHash != prev) {
			return nil, fmt.Errorf("retained chain gap or predecessor mismatch at batch %d", h.BatchID)
		}
		if sha256.Sum256(body) != h.BodyHash || h.HostKeyID != c.HostKeyID {
			return nil, fmt.Errorf("retained batch %d body or host key mismatch", h.BatchID)
		}
		if !verifyHeaderSig(pub, h) {
			return nil, fmt.Errorf("retained batch %d signature invalid", h.BatchID)
		}
		hash := sha256.Sum256(append(headerBytes(h), body...))
		// This is replay time, not an assertion about the original filesystem
		// mtime; the latter is mutable and is not covered by the chain signature.
		out = append(out, FinalizedBatch{Header: h, Hash: hash, PublicKey: append(ed25519.PublicKey(nil), pub...), FinalizedAt: time.Now().UTC()})
		prev, lastID = hash, h.BatchID
	}
	return out, nil
}

// finaliseLocked writes the in-progress batch to disk and clears it.
// Caller holds c.mu.
func (c *Chain) finaliseLocked() error {
	_, err := c.finalizeBatchLocked()
	return err
}

func (c *Chain) finalizeBatchLocked() (FinalizedBatch, error) {
	if len(c.current) == 0 {
		return FinalizedBatch{}, nil
	}
	now := time.Now().UTC()
	body := encodeBody(c.current)
	bodyHash := sha256.Sum256(body)

	hdr := Header{
		BatchID:    c.nextBatchID,
		StartTime:  c.current[0].Time,
		EndTime:    c.current[len(c.current)-1].Time,
		EventCount: uint32(len(c.current)),
		PrevHash:   c.prevHash,
		BodyHash:   bodyHash,
		HostKeyID:  c.HostKeyID,
	}
	if hdr.StartTime.IsZero() {
		hdr.StartTime = now
	}
	if hdr.EndTime.IsZero() {
		hdr.EndTime = now
	}
	sig := ed25519.Sign(c.PrivKey, signedBytesV2(hdr))
	copy(hdr.Signature[:], sig)

	path := filepath.Join(c.Dir, fmt.Sprintf("%016x.bin", hdr.BatchID))
	if err := writeBatch(path, hdr, body); err != nil {
		return FinalizedBatch{}, err
	}

	c.prevHash = sha256.Sum256(append(headerBytes(hdr), body...))
	c.nextBatchID++
	c.current = c.current[:0]
	c.bodyBytes = 0
	pub, _ := c.PrivKey.Public().(ed25519.PublicKey)
	finalized := FinalizedBatch{Header: hdr, Hash: c.prevHash, PublicKey: append(ed25519.PublicKey(nil), pub...), FinalizedAt: now}
	if c.OnFinalized != nil {
		c.OnFinalized(finalized)
	}
	if err := writeHead(c.Dir, c.PrivKey, hdr.BatchID, c.prevHash, now); err != nil {
		slog.Warn("chain: head record not written", "err", err)
	}
	if c.Anchor != nil && c.AnchorEvery > 0 && hdr.BatchID%c.AnchorEvery == 0 {
		c.Anchor(finalized)
	}

	// Rotate: delete oldest batches if we exceed MaxBatches. 0 = no
	// rotation (legacy unbounded growth). Operators should set this
	// in config — typical: 2000-5000.
	if c.MaxBatches > 0 || c.MaxBytes > 0 {
		if err := c.rotateLocked(); err != nil {
			c.noteRotateErrorLocked(err, now)
		}
	}
	return finalized, nil
}

// rotateLocked deletes oldest batch files until count ≤ MaxBatches.
// Caller holds c.mu. Errors deleting individual files are not fatal —
// the chain still functions; next rotation tick will retry.
func (c *Chain) rotateLocked() error {
	files, err := batchFiles(c.Dir)
	if err != nil {
		return err
	}
	// batchFiles returns sorted by name (which is hex batch ID) —
	// oldest first.
	remove := 0
	if c.MaxBatches > 0 && len(files) > c.MaxBatches {
		remove = len(files) - c.MaxBatches
	}
	if c.MaxBytes > 0 {
		sizes := make([]int64, len(files))
		var total int64
		for i, f := range files {
			if st, err := os.Stat(f); err == nil {
				sizes[i] = st.Size()
			}
			total += sizes[i]
		}
		// Drop what the batch cap already removes, then keep dropping the
		// oldest until under the byte cap. Never drop the newest batch.
		for i := 0; i < remove; i++ {
			total -= sizes[i]
		}
		for remove < len(files)-1 && total > c.MaxBytes {
			total -= sizes[remove]
			remove++
		}
	}
	if remove == 0 {
		return nil
	}
	// Record the new anchor BEFORE deleting anything, so the verifier never
	// sees missing batches without a covering signed checkpoint. If the
	// checkpoint cannot be written or the retained successor cannot be read,
	// nothing is deleted (fail closed; the next finalize retries).
	// AUTHENTICATE what is about to be certified: every batch from the oldest
	// file through the first retained one must verify (signatures, links, and a
	// genesis or covering checkpoint at the start). Otherwise a prefix deleted
	// earlier by someone with file access (no key needed) would be turned into a
	// signed, legitimate-looking state by the next prune.
	pub, _ := c.PrivKey.Public().(ed25519.PublicKey)
	if _, _, verr := verifyFiles(c.Dir, files[:remove+1], pub, false, nil); verr != nil {
		return fmt.Errorf("chain prune: refusing to certify a chain range that does not verify: %w", verr)
	}
	next, _, err := readBatch(files[remove])
	if err != nil {
		return fmt.Errorf("chain prune: read first retained batch: %w", err)
	}
	if _, pruned, cerr := loadCheckpoint(c.Dir, pub); cerr == nil && next.BatchID < pruned {
		return fmt.Errorf("chain prune: refusing to move the checkpoint backwards (batch %d < %d already pruned)", next.BatchID, pruned)
	}
	if err := writeCheckpoint(c.Dir, c.PrivKey, next.PrevHash, next.BatchID, time.Now()); err != nil {
		return fmt.Errorf("chain prune: write checkpoint: %w", err)
	}
	for i := 0; i < remove; i++ {
		if c.pruneHook != nil {
			if err := c.pruneHook(i); err != nil {
				return err
			}
		}
		if err := os.Remove(files[i]); err != nil {
			return err
		}
	}
	return nil
}

func (c *Chain) resume() error {
	files, err := batchFiles(c.Dir)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	last := files[len(files)-1]
	hdr, body, err := readBatch(last)
	if err != nil {
		return err
	}
	if hdr.BatchID == ^uint64(0) {
		return errors.New("chain batch sequence exhausted")
	}
	c.nextBatchID = hdr.BatchID + 1
	c.prevHash = sha256.Sum256(append(headerBytes(hdr), body...))
	return nil
}

// ErrEmptyChain is returned by Verify when the directory holds no batches (or
// does not exist): an emptied or missing chain must never read as "verified".
var ErrEmptyChain = errors.New("chain: no batches found (empty or missing chain directory); set AllowEmpty / --allow-empty only for a chain that has never been written")

// VerifyOptions are the extra assertions an offline verifier can make.
type VerifyOptions struct {
	// AllowEmpty accepts a chain with zero batches (default: ErrEmptyChain).
	AllowEmpty bool
	// ExpectMinBatches requires the head to be at least this far along: the last
	// batch id + 1 (pruned batches count) must be >= this value. 0 = no check.
	ExpectMinBatches uint64
	// HaveExpectHead requires the batch with id ExpectHeadID to be retained and
	// to hash to ExpectHead (the id and hash an external anchor logged).
	HaveExpectHead bool
	ExpectHeadID   uint64
	ExpectHead     [32]byte
}

// VerifyResult describes a verified chain.
type VerifyResult struct {
	Batches  int      // retained batches verified
	Legacy   int      // batches signed with the old scheme (header metadata unauthenticated)
	HeadID   uint64   // id of the last retained batch
	HeadHash [32]byte // hash of the last retained batch
	HeadFile bool     // a valid signed head record was present and consistent
}

// Verify walks every batch in dir in order and confirms the chain is
// internally consistent and validly signed by pub. Returns the
// number of batches verified and the first error encountered. An empty or
// missing chain is an error (ErrEmptyChain).
func Verify(dir string, pub ed25519.PublicKey) (int, error) {
	r, err := VerifyWith(dir, pub, VerifyOptions{})
	return r.Batches, err
}

// VerifyWith is Verify with explicit options and a detailed result.
func VerifyWith(dir string, pub ed25519.PublicKey, o VerifyOptions) (VerifyResult, error) {
	var r VerifyResult
	files, err := batchFiles(dir)
	if err != nil {
		return r, err
	}
	if len(files) == 0 && !o.AllowEmpty {
		return r, ErrEmptyChain
	}
	var matched bool
	visit := func(h Header, hash [32]byte) {
		r.HeadID, r.HeadHash = h.BatchID, hash
		if !verifySigV2(pub, h) {
			r.Legacy++
		}
		if o.HaveExpectHead && h.BatchID == o.ExpectHeadID && hash == o.ExpectHead {
			matched = true
		}
	}
	n, _, err := verifyFiles(dir, files, pub, false, visit)
	r.Batches = n
	if err != nil {
		return r, err
	}
	if n == 0 {
		return r, nil
	}
	if o.ExpectMinBatches > 0 && r.HeadID+1 < o.ExpectMinBatches {
		return r, fmt.Errorf("chain head is batch %d but at least %d batches were expected: the tail has been truncated", r.HeadID, o.ExpectMinBatches)
	}
	if o.HaveExpectHead && !matched {
		return r, fmt.Errorf("expected head batch %d with hash %x is not in the chain (tail truncated, or the chain was rewritten)", o.ExpectHeadID, o.ExpectHead)
	}
	hid, hhash, herr := loadHead(dir, pub)
	switch {
	case herr == nil:
		if r.HeadID < hid || (r.HeadID == hid && r.HeadHash != hhash) {
			return r, fmt.Errorf("signed head record names batch %d but the chain ends at batch %d: the tail has been truncated or replaced", hid, r.HeadID)
		}
		r.HeadFile = true
	case errors.Is(herr, os.ErrNotExist):
		// absent: older chain, or deleted along with the tail. Not provable either way.
	default:
		return r, fmt.Errorf("signed head record invalid: %w", herr)
	}
	return r, nil
}

// Adopt is the offline operator action for a chain whose prefix was pruned by a
// build that wrote no checkpoint: it authenticates every retained batch, then
// signs a checkpoint for the first one. Run it with the daemon stopped, once. It
// replaces the old standing config flag, which also laundered an attacker's
// deletion of the prefix and checkpoint for as long as it stayed on.
func Adopt(dir string, priv ed25519.PrivateKey) error {
	files, err := batchFiles(dir)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return ErrEmptyChain
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	_, adopted, err := verifyFiles(dir, files, pub, true, nil)
	if err != nil {
		return err
	}
	if !adopted {
		return errors.New("chain adopt: nothing to adopt (the chain starts at genesis or already has a valid checkpoint)")
	}
	first, _, err := readBatch(files[0])
	if err != nil {
		return err
	}
	return writeCheckpoint(dir, priv, first.PrevHash, first.BatchID, time.Now())
}

// signedBytesV2 is what a v2 signature covers: every header field except the
// signature itself, so BatchID, times, count and host key are authenticated.
func signedBytesV2(h Header) []byte {
	var buf bytes.Buffer
	buf.WriteString("xhelix-chain-batch-v2\n")
	_ = binary.Write(&buf, binary.LittleEndian, h.BatchID)
	_ = binary.Write(&buf, binary.LittleEndian, h.StartTime.UnixNano())
	_ = binary.Write(&buf, binary.LittleEndian, h.EndTime.UnixNano())
	_ = binary.Write(&buf, binary.LittleEndian, h.EventCount)
	buf.Write(h.PrevHash[:])
	buf.Write(h.BodyHash[:])
	buf.Write(h.HostKeyID[:])
	return buf.Bytes()
}

func verifySigV2(pub ed25519.PublicKey, h Header) bool {
	return ed25519.Verify(pub, signedBytesV2(h), h.Signature[:])
}

// verifyHeaderSig accepts a v2 signature or a legacy one (PrevHash||BodyHash,
// written by builds before the v2 format). Accepting legacy is not a downgrade
// path: a forger needs the key for either, and a v2-signed header never verifies
// as legacy.
func verifyHeaderSig(pub ed25519.PublicKey, h Header) bool {
	if verifySigV2(pub, h) {
		return true
	}
	legacy := append(append([]byte(nil), h.PrevHash[:]...), h.BodyHash[:]...)
	return ed25519.Verify(pub, legacy, h.Signature[:])
}

// verifyFiles checks a sorted (oldest first) run of batch files: signatures,
// body hashes, links between batches, and that the first batch is the genesis or
// is covered by a valid signed checkpoint. The daemon runs it over the range it is
// about to prune BEFORE signing a checkpoint, so a prefix deleted earlier cannot be
// laundered into a signed state. adopt lets a first batch that is not the genesis
// and has no checkpoint file at all pass (reported via the adopted result); it is
// never used by Verify.
func verifyFiles(dir string, files []string, pub ed25519.PublicKey, adopt bool, visit func(Header, [32]byte)) (n int, adopted bool, err error) {
	var prevHash, cpAnchor [32]byte
	var firstID, cpPruned uint64
	var needCP, covered bool
	for i, f := range files {
		hdr, body, err := readBatch(f)
		if err != nil {
			return i, false, fmt.Errorf("read batch %s: %w", f, err)
		}
		if i == 0 {
			prevHash = hdr.PrevHash
			if prevHash != ([32]byte{}) {
				// The chain does not start at genesis, so a prefix is
				// missing. That is legitimate only if the daemon pruned it
				// and recorded a signed checkpoint covering it.
				firstID = hdr.BatchID
				anchor, pruned, cerr := loadCheckpoint(dir, pub)
				if cerr != nil {
					if _, serr := os.Lstat(filepath.Join(dir, CheckpointFile)); adopt && errors.Is(serr, os.ErrNotExist) {
						adopted = true // explicit operator opt-in: no checkpoint file exists at all
					} else {
						return 0, false, fmt.Errorf("batch %d: a prefix of the chain is missing and no valid signed checkpoint covers it (%v)", hdr.BatchID, cerr)
					}
				} else {
					needCP, cpAnchor, cpPruned = true, anchor, pruned
				}
			}
		}
		// The checkpoint anchor must be the PrevHash of a retained batch whose
		// id equals the pruned count. Normally that is the first batch; after a
		// crash between writing the checkpoint and deleting the pruned files
		// it can be a later one (the checkpoint is written first on purpose).
		// A stale checkpoint matches no retained batch.
		if needCP && hdr.PrevHash == cpAnchor && hdr.BatchID == cpPruned {
			covered = true
		}
		if hdr.PrevHash != prevHash {
			return i, false, fmt.Errorf("batch %d: prev_hash mismatch", hdr.BatchID)
		}
		if got := sha256.Sum256(body); got != hdr.BodyHash {
			return i, false, fmt.Errorf("batch %d: body_hash mismatch", hdr.BatchID)
		}
		if !verifyHeaderSig(pub, hdr) {
			return i, false, fmt.Errorf("batch %d: signature invalid", hdr.BatchID)
		}
		prevHash = sha256.Sum256(append(headerBytes(hdr), body...))
		if visit != nil {
			visit(hdr, prevHash)
		}
	}
	if needCP && !covered {
		return 0, false, fmt.Errorf("batch %d: a prefix of the chain is missing and no valid signed checkpoint covers it (checkpoint is stale or does not match)", firstID)
	}
	return len(files), adopted, nil
}

// keyIDFor returns the 16-byte truncation of the public-key SHA-256.
func keyIDFor(priv ed25519.PrivateKey) [16]byte {
	pub := priv.Public().(ed25519.PublicKey)
	h := sha256.Sum256(pub)
	var id [16]byte
	copy(id[:], h[:16])
	return id
}

func encodeBody(events []model.Event) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, ev := range events {
		_ = enc.Encode(ev)
	}
	return buf.Bytes()
}

func headerBytes(h Header) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, h.BatchID)
	_ = binary.Write(&buf, binary.LittleEndian, h.StartTime.UnixNano())
	_ = binary.Write(&buf, binary.LittleEndian, h.EndTime.UnixNano())
	_ = binary.Write(&buf, binary.LittleEndian, h.EventCount)
	buf.Write(h.PrevHash[:])
	buf.Write(h.BodyHash[:])
	buf.Write(h.Signature[:])
	buf.Write(h.HostKeyID[:])
	return buf.Bytes()
}

func writeBatch(path string, hdr Header, body []byte) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	defer f.Close()
	hb := headerBytes(hdr)
	if err := binary.Write(f, binary.LittleEndian, uint32(len(hb))); err != nil {
		return err
	}
	if _, err := f.Write(hb); err != nil {
		return err
	}
	if err := binary.Write(f, binary.LittleEndian, uint32(len(body))); err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = d.Sync()
	cerr := d.Close()
	if err != nil {
		return err
	}
	return cerr
}

func readBatch(path string) (Header, []byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return Header{}, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 8 || st.Size() > 64<<20 {
		return Header{}, nil, errors.New("chain batch is not a bounded regular file")
	}
	var hLen uint32
	if err := binary.Read(f, binary.LittleEndian, &hLen); err != nil {
		return Header{}, nil, err
	}
	if hLen != uint32(len(headerBytes(Header{}))) {
		return Header{}, nil, errors.New("invalid chain header size")
	}
	hb := make([]byte, hLen)
	if _, err := io.ReadFull(f, hb); err != nil {
		return Header{}, nil, err
	}
	hdr := decodeHeader(hb)
	var bLen uint32
	if err := binary.Read(f, binary.LittleEndian, &bLen); err != nil {
		return Header{}, nil, err
	}
	if bLen > 64<<20 || int64(8)+int64(hLen)+int64(bLen) != st.Size() {
		return Header{}, nil, errors.New("invalid or oversized chain body length")
	}
	body := make([]byte, bLen)
	if _, err := io.ReadFull(f, body); err != nil {
		return Header{}, nil, err
	}
	return hdr, body, nil
}

func decodeHeader(b []byte) Header {
	r := bytes.NewReader(b)
	var h Header
	var startNs, endNs int64
	_ = binary.Read(r, binary.LittleEndian, &h.BatchID)
	_ = binary.Read(r, binary.LittleEndian, &startNs)
	_ = binary.Read(r, binary.LittleEndian, &endNs)
	_ = binary.Read(r, binary.LittleEndian, &h.EventCount)
	_, _ = io.ReadFull(r, h.PrevHash[:])
	_, _ = io.ReadFull(r, h.BodyHash[:])
	_, _ = io.ReadFull(r, h.Signature[:])
	_, _ = io.ReadFull(r, h.HostKeyID[:])
	h.StartTime = time.Unix(0, startNs)
	h.EndTime = time.Unix(0, endNs)
	return h
}

func batchFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".bin") {
			continue
		}
		if strings.HasSuffix(name, ".tmp") {
			continue
		}
		out = append(out, filepath.Join(dir, name))
	}
	sort.Strings(out)
	return out, nil
}

// noteRotateErrorLocked records a pruning failure and logs it at most once a
// minute (a failing disk must not flood the log). Caller holds c.mu.
func (c *Chain) noteRotateErrorLocked(err error, now time.Time) {
	c.rotErr, c.rotErrAt = err.Error(), now
	if now.Sub(c.rotLogAt) >= time.Minute {
		c.rotLogAt = now
		slog.Warn("chain pruning failed: the chain is growing past its caps until this is fixed", "err", err, "dir", c.Dir)
	}
}

// LastPruneError is the most recent pruning failure and when it happened; the
// message is empty if pruning has not failed since the chain was opened.
func (c *Chain) LastPruneError() (string, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rotErr, c.rotErrAt
}
