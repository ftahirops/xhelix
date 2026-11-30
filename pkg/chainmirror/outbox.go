package chainmirror

// Durable outbox persistence. Records are signed by the chain key, bounded by
// count and bytes, and atomically replaced before network submission. Ack
// records are local signed statements that a matching receipt was observed;
// they are not independent proof of remote durability.
import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/xhelix/xhelix/pkg/budget"
)

const outboxDomain = "xhelix-chainmirror-outbox-v1\x00"
const ackStorageReserve = 1024 // leave room to durably tombstone a pending manifest before deleting it
const outboxInventoryRecordsResource = "chainmirror.outbox.records"
const outboxInventoryMaxRecords = 1<<16 + 1 // pending/ack bound plus one checkpoint

type signedDiskRecord struct {
	Kind      string          `json:"kind"`
	Sequence  uint64          `json:"sequence"`
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"`
}
type ackPayload struct {
	ManifestHash string  `json:"manifest_hash"`
	Receipt      Receipt `json:"receipt"`
}

// Outbox stores pending manifests and receipt tombstones under a private
// directory. A record is rejected if its signature or canonical encoding is
// invalid. maxRecords bounds all pending and out-of-order ack records; maxBytes
// bounds every persisted pending, ack, and checkpoint record together.
type Outbox struct {
	mu                   sync.Mutex
	dir                  string
	priv                 ed25519.PrivateKey
	pub                  ed25519.PublicKey
	maxRecords, maxBytes int
	pending              map[uint64]Manifest
	acks                 map[uint64]ackPayload
	bytes                int
	checkpoint           uint64
	checkpointHash       string
	totalBytes           int64
	checkpointPersisted  bool
	inventory            *budget.Inventory
	inventoryBytes       int64
	inventoryRecords     uint64
	inventoryFault       error
	warningGaps          uint64
}
type checkpointPayload struct {
	Sequence    uint64 `json:"sequence"`
	Hash        string `json:"hash"`
	WarningGaps uint64 `json:"warning_gaps,omitempty"`
}

func OpenOutbox(dir string, priv ed25519.PrivateKey, maxRecords, maxBytes int) (*Outbox, error) {
	return openOutbox(dir, priv, maxRecords, maxBytes)
}

// OpenOutboxWithInventory restores the durable outbox and accounts its
// pending, acknowledgement, and checkpoint bytes plus persisted record count
// in the shared inventory. The global byte charge uses the engine resource;
// the component-local record resource bounds chainmirror's durable objects.
func OpenOutboxWithInventory(dir string, priv ed25519.PrivateKey, maxRecords, maxBytes int, inventory *budget.Inventory) (*Outbox, error) {
	if inventory == nil {
		return nil, errors.New("chain mirror outbox inventory unavailable")
	}
	o, err := openOutbox(dir, priv, maxRecords, maxBytes)
	if err != nil {
		return nil, err
	}
	if err := ensureOutboxInventoryResource(inventory, budget.EngineEstimatedBytesResource, budget.EngineEstimatedBytesUnit, budget.DefaultEngineEstimatedBytes); err != nil {
		return nil, err
	}
	if err := ensureOutboxInventoryResource(inventory, outboxInventoryRecordsResource, "records", outboxInventoryMaxRecords); err != nil {
		return nil, err
	}
	o.inventory = inventory
	o.inventoryBytes = o.totalBytes
	o.inventoryRecords = o.persistedRecordCount()
	if amounts := outboxInventoryAmounts(o.inventoryBytes, o.inventoryRecords); len(amounts) > 0 {
		if err := inventory.Acquire(amounts); err != nil {
			return nil, fmt.Errorf("account restored chain mirror outbox: %w", err)
		}
	}
	return o, nil
}

func outboxInventoryAmounts(bytes int64, records uint64) map[string]uint64 {
	amounts := make(map[string]uint64, 2)
	if bytes > 0 {
		amounts[budget.EngineEstimatedBytesResource] = uint64(bytes)
	}
	if records > 0 {
		amounts[outboxInventoryRecordsResource] = records
	}
	return amounts
}

func (o *Outbox) persistedRecordCount() uint64 {
	n := uint64(len(o.pending) + len(o.acks))
	if o.checkpointPersisted {
		n++
	}
	return n
}

// setInventory atomically replaces this outbox's reservation. Any accounting
// error becomes sticky so future mutations fail closed.
func (o *Outbox) setInventory(bytes int64, records uint64) error {
	if bytes < 0 {
		err := errors.New("negative chain mirror outbox inventory size")
		o.inventoryFault = err
		return err
	}
	if o.inventory == nil {
		return nil
	}
	oldAmounts := outboxInventoryAmounts(o.inventoryBytes, o.inventoryRecords)
	newAmounts := outboxInventoryAmounts(bytes, records)
	if len(oldAmounts)+len(newAmounts) == 0 {
		return nil
	}
	if err := o.inventory.Adjust(oldAmounts, newAmounts); err != nil {
		return fmt.Errorf("chain mirror outbox inventory adjustment failed: %w", err)
	}
	o.inventoryBytes, o.inventoryRecords = bytes, records
	return nil
}

func (o *Outbox) checkInventory() error {
	if o.inventoryFault != nil {
		return fmt.Errorf("chain mirror outbox inventory is fail-closed: %w", o.inventoryFault)
	}
	return nil
}

func (o *Outbox) compensateInventory(bytes int64, records uint64) error {
	if err := o.setInventory(bytes, records); err != nil {
		o.inventoryFault = fmt.Errorf("chain mirror outbox inventory compensation failed: %w", err)
		return o.inventoryFault
	}
	return nil
}

func ensureOutboxInventoryResource(inventory *budget.Inventory, name, unit string, limit uint64) error {
	if err := inventory.RegisterCeiling(name, unit, limit); err != nil {
		return fmt.Errorf("register chain mirror inventory resource %q: %w", name, err)
	}
	return nil
}

func openOutbox(dir string, priv ed25519.PrivateKey, maxRecords, maxBytes int) (*Outbox, error) {
	if len(priv) != ed25519.PrivateKeySize || maxRecords < 1 || maxRecords > 1<<16 || maxBytes < 1024 || maxBytes > 256<<20 {
		return nil, errors.New("invalid chain mirror outbox key or limits")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	absDir = filepath.Clean(absDir)
	if err := validateOutboxAncestors(filepath.Dir(absDir)); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absDir, 0700); err != nil {
		return nil, err
	}
	dir = absDir
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	stat, ownerOK := st.Sys().(*syscall.Stat_t)
	if !ownerOK || stat.Uid != uint32(os.Geteuid()) || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("chain mirror outbox directory must be a private non-symlink directory")
	}
	pub := append(ed25519.PublicKey(nil), priv.Public().(ed25519.PublicKey)...)
	o := &Outbox{dir: dir, priv: append(ed25519.PrivateKey(nil), priv...), pub: pub, maxRecords: maxRecords, maxBytes: maxBytes, pending: map[uint64]Manifest{}, acks: map[uint64]ackPayload{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var totalBytes int64
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			if (!strings.HasPrefix(e.Name(), "pending-") && !strings.HasPrefix(e.Name(), "ack-") && e.Name() != "checkpoint.json.tmp") || e.Type()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("unexpected or unsafe temporary outbox entry %q", e.Name())
			}
			tmpPath := filepath.Join(dir, e.Name())
			tmpInfo, statErr := os.Lstat(tmpPath)
			if statErr != nil && !os.IsNotExist(statErr) {
				return nil, statErr
			}
			if statErr == nil && (!tmpInfo.Mode().IsRegular() || tmpInfo.Mode()&os.ModeSymlink != 0 || tmpInfo.Size() > int64(maxBytes) || tmpInfo.Mode().Perm()&0077 != 0) {
				return nil, fmt.Errorf("unsafe or oversized temporary outbox record %q", e.Name())
			}
			if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			continue
		}
		if e.Name() != "checkpoint.json" && !strings.HasPrefix(e.Name(), "pending-") && !strings.HasPrefix(e.Name(), "ack-") {
			return nil, fmt.Errorf("unexpected outbox entry %q", e.Name())
		}
		if e.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("outbox entry %q is symlink", e.Name())
		}
		path := filepath.Join(dir, e.Name())
		fd, er := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if er != nil {
			return nil, fmt.Errorf("open outbox record %q safely: %w", e.Name(), er)
		}
		f := os.NewFile(uintptr(fd), path)
		fi, er := f.Stat()
		if er != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() < 0 || fi.Size() > int64(maxBytes) || totalBytes+fi.Size() > int64(maxBytes) {
			_ = f.Close()
			return nil, fmt.Errorf("unsafe outbox file %q", e.Name())
		}
		totalBytes += fi.Size()
		b, er := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
		closeErr := f.Close()
		if er != nil {
			return nil, er
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if int64(len(b)) != fi.Size() {
			return nil, fmt.Errorf("outbox record size changed while reading %q", e.Name())
		}
		var r signedDiskRecord
		if er = json.Unmarshal(b, &r); er != nil {
			return nil, fmt.Errorf("decode outbox %q: %w", e.Name(), er)
		}
		canon, _ := json.Marshal(r)
		if string(canon) != string(b) {
			return nil, fmt.Errorf("non-canonical outbox record %q", e.Name())
		}
		payload, _ := json.Marshal(struct {
			Kind     string          `json:"kind"`
			Sequence uint64          `json:"sequence"`
			Payload  json.RawMessage `json:"payload"`
		}{r.Kind, r.Sequence, r.Payload})
		sig, er := hex.DecodeString(r.Signature)
		if er != nil || !ed25519.Verify(pub, append([]byte(outboxDomain), payload...), sig) {
			return nil, fmt.Errorf("outbox signature invalid: %s", e.Name())
		}
		switch r.Kind {
		case "checkpoint":
			var cp checkpointPayload
			if er = json.Unmarshal(r.Payload, &cp); er != nil || cp.Sequence != r.Sequence || !validHash(cp.Hash) {
				return nil, fmt.Errorf("invalid checkpoint %s", e.Name())
			}
			if e.Name() != "checkpoint.json" || o.checkpoint != 0 {
				return nil, fmt.Errorf("duplicate or misnamed checkpoint %q", e.Name())
			}
			o.checkpoint = cp.Sequence
			o.checkpointHash = cp.Hash
			o.warningGaps = cp.WarningGaps
			o.checkpointPersisted = true
		case "pending":
			var m Manifest
			if er = json.Unmarshal(r.Payload, &m); er != nil || !validManifest(m) || m.Sequence != r.Sequence || !bytesEqualKey(m.PubKeyHex, pub) {
				return nil, fmt.Errorf("invalid pending manifest %s", e.Name())
			}
			if e.Name() != fmt.Sprintf("pending-%020d.json", r.Sequence) {
				return nil, fmt.Errorf("pending filename/sequence mismatch %q", e.Name())
			}
			if _, ok := o.pending[r.Sequence]; ok {
				return nil, fmt.Errorf("duplicate pending sequence %d", r.Sequence)
			}
			o.pending[r.Sequence] = m
			o.bytes += len(b)
			if len(o.pending)+len(o.acks) > maxRecords {
				return nil, errors.New("persisted pending outbox entry count exceeds configured limit")
			}
		case "ack":
			var a ackPayload
			if er = json.Unmarshal(r.Payload, &a); er != nil || a.Receipt.Sequence != r.Sequence || !validHash(a.ManifestHash) || a.Receipt.TailHashHex != a.ManifestHash || a.Receipt.StoredAt.IsZero() {
				return nil, fmt.Errorf("invalid ack record %s", e.Name())
			}
			if e.Name() != fmt.Sprintf("ack-%020d.json", r.Sequence) {
				return nil, fmt.Errorf("ack filename/sequence mismatch %q", e.Name())
			}
			if _, ok := o.acks[r.Sequence]; ok {
				return nil, fmt.Errorf("duplicate ack sequence %d", r.Sequence)
			}
			o.acks[r.Sequence] = a
			if len(o.pending)+len(o.acks) > maxRecords {
				return nil, errors.New("persisted ack outbox entry count exceeds configured limit")
			}
		default:
			return nil, fmt.Errorf("unknown outbox record kind %q", r.Kind)
		}
	}
	if len(entries) > 0 {
		if d, er := os.Open(dir); er == nil {
			er = d.Sync()
			_ = d.Close()
			if er != nil {
				return nil, er
			}
		}
	}
	o.totalBytes = totalBytes
	for seq := range o.acks {
		if seq <= o.checkpoint {
			delete(o.acks, seq)
			if fi, err := os.Stat(o.path("ack", seq)); err == nil {
				o.totalBytes -= fi.Size()
			}
			if err := os.Remove(o.path("ack", seq)); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
		}
	}
	for seq, a := range o.acks {
		if m, ok := o.pending[seq]; ok && m.HashHex != a.ManifestHash {
			return nil, fmt.Errorf("pending/ack hash conflict at sequence %d", seq)
		}
	}
	if len(o.pending)+len(o.acks) > maxRecords || o.bytes > maxBytes {
		return nil, errors.New("persisted chain mirror outbox exceeds configured bounds")
	}
	if err := syncOutboxDir(dir); err != nil {
		return nil, err
	}
	return o, nil
}

// validateOutboxAncestors rejects symlinks and untrusted writable path
// components above the private outbox/chain directory. Sticky shared roots
// such as /tmp are allowed, but the immediate chain directory may not be
// group/world writable.
func validateOutboxAncestors(dir string) error {
	absolute, err := filepath.Abs(dir)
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
		if err != nil {
			return fmt.Errorf("inspect outbox path component %q: %w", cur, err)
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe outbox path component %q", cur)
		}
		if owner.Uid != 0 && owner.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("untrusted owner on outbox path component %q", cur)
		}
		if st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("writable outbox path component %q", cur)
		}
	}
	return nil
}

func bytesEqualKey(hexKey string, pub ed25519.PublicKey) bool {
	b, e := hex.DecodeString(hexKey)
	return e == nil && string(b) == string(pub)
}
func (o *Outbox) path(kind string, seq uint64) string {
	if kind == "checkpoint" {
		return filepath.Join(o.dir, "checkpoint.json")
	}
	return filepath.Join(o.dir, fmt.Sprintf("%s-%020d.json", kind, seq))
}
func (o *Outbox) write(kind string, seq uint64, value any) ([]byte, error) {
	if err := o.checkInventory(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	unsigned, _ := json.Marshal(struct {
		Kind     string          `json:"kind"`
		Sequence uint64          `json:"sequence"`
		Payload  json.RawMessage `json:"payload"`
	}{kind, seq, payload})
	sig := ed25519.Sign(o.priv, append([]byte(outboxDomain), unsigned...))
	record, _ := json.Marshal(signedDiskRecord{kind, seq, payload, hex.EncodeToString(sig)})
	target := o.path(kind, seq)
	oldData, oldExists := []byte(nil), false
	oldSize := int64(0)
	if st, statErr := os.Lstat(target); statErr == nil {
		if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("unsafe existing outbox target")
		}
		oldSize = st.Size()
		oldData, statErr = os.ReadFile(target)
		if statErr != nil {
			return nil, statErr
		}
		oldExists = true
	} else if !os.IsNotExist(statErr) {
		return nil, statErr
	}
	if o.totalBytes-oldSize+int64(len(record)) > int64(o.maxBytes) {
		return nil, errors.New("chain mirror durable outbox byte capacity exceeded")
	}
	oldRecords := o.persistedRecordCount()
	newRecords := oldRecords
	if !oldExists {
		newRecords++
	}
	newBytes := o.totalBytes - oldSize + int64(len(record))
	if err := o.setInventory(newBytes, newRecords); err != nil {
		return nil, err
	}
	rollback := func(cause error) error {
		if restoreErr := restoreOutboxTarget(target, oldData, oldExists, o.dir); restoreErr != nil {
			o.inventoryFault = fmt.Errorf("durable outbox rollback failed after %v: %w", cause, restoreErr)
			return fmt.Errorf("%v; %w", cause, o.inventoryFault)
		}
		if compErr := o.compensateInventory(o.totalBytes, oldRecords); compErr != nil {
			return fmt.Errorf("%v; %w", cause, compErr)
		}
		return cause
	}
	tmp := o.path(kind, seq) + ".tmp"
	fd, err := syscall.Open(tmp, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, rollback(err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	if _, err = f.Write(record); err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return nil, rollback(err)
	}
	if err = os.Rename(tmp, target); err != nil {
		return nil, rollback(err)
	}
	err = syncOutboxDir(o.dir)
	if err == nil {
		o.totalBytes = newBytes
		if kind == "checkpoint" {
			o.checkpointPersisted = true
		}
	} else {
		err = rollback(err)
	}
	return record, err
}

func restoreOutboxTarget(path string, data []byte, existed bool, dir string) error {
	if !existed {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return syncOutboxDir(dir)
	}
	tmp := path + ".rollback"
	fd, err := syscall.Open(tmp, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncOutboxDir(dir)
}

func (o *Outbox) removeRecord(kind string, seq uint64) error {
	if err := o.checkInventory(); err != nil {
		return err
	}
	path := o.path(kind, seq)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			o.inventoryFault = fmt.Errorf("durable outbox record disappeared before removal: %s", filepath.Base(path))
			return o.inventoryFault
		}
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if err := syncOutboxDir(o.dir); err != nil {
		if restoreErr := restoreOutboxTarget(path, data, true, o.dir); restoreErr != nil {
			o.inventoryFault = fmt.Errorf("durable outbox delete rollback failed: %w", restoreErr)
			return fmt.Errorf("sync deleted outbox record: %v; %w", err, o.inventoryFault)
		}
		return err
	}
	newBytes := o.totalBytes - int64(len(data))
	newRecords := o.persistedRecordCount() - 1
	if err := o.setInventory(newBytes, newRecords); err != nil {
		o.inventoryFault = fmt.Errorf("outbox inventory release failed: %w", err)
		if restoreErr := restoreOutboxTarget(path, data, true, o.dir); restoreErr != nil {
			o.inventoryFault = fmt.Errorf("outbox inventory release and delete rollback failed: %v; %w", err, restoreErr)
			return o.inventoryFault
		}
		return o.inventoryFault
	}
	o.totalBytes = newBytes
	if kind == "checkpoint" {
		o.checkpointPersisted = false
	}
	return nil
}

// Put persists a manifest before it may be sent. Exact duplicate insertion is
// idempotent; a sequence collision with different content is rejected.
func (o *Outbox) Put(m Manifest) error {
	if !validManifest(m) || !bytesEqualKey(m.PubKeyHex, o.pub) {
		return errors.New("invalid or wrong-key outbox manifest")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.checkInventory(); err != nil {
		return err
	}
	if m.Sequence < o.checkpoint {
		return nil
	}
	if m.Sequence == o.checkpoint {
		if m.HashHex != o.checkpointHash {
			return errors.New("manifest conflicts with durable mirror checkpoint")
		}
		return nil
	}
	if old, ok := o.pending[m.Sequence]; ok {
		a, _ := json.Marshal(old)
		b, _ := json.Marshal(m)
		if string(a) == string(b) {
			return nil
		}
		return errors.New("conflicting outbox sequence")
	}
	if a, ok := o.acks[m.Sequence]; ok {
		if a.ManifestHash == m.HashHex {
			return nil
		}
		return errors.New("outbox sequence conflicts with acknowledged hash")
	}
	rec, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(o.pending)+len(o.acks) >= o.maxRecords || o.bytes+len(rec) > o.maxBytes || o.totalBytes+int64(len(rec)+ackStorageReserve) > int64(o.maxBytes) {
		return errors.New("chain mirror durable outbox capacity exceeded")
	}
	diskRecord, err := o.write("pending", m.Sequence, m)
	if err != nil {
		return err
	}
	o.pending[m.Sequence] = m
	_ = rec
	o.bytes += len(diskRecord)
	return nil
}

// Ack durably writes a signed receipt tombstone before removing the pending
// record. A crash after receipt but before cleanup can safely replay; receiver
// must accept an identical duplicate sequence/hash idempotently.
func (o *Outbox) Ack(m Manifest, r Receipt) error {
	if r.Sequence != m.Sequence || r.TailHashHex != m.HashHex || !validHash(r.TailHashHex) || r.StoredAt.IsZero() {
		return errors.New("receipt does not acknowledge manifest")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.checkInventory(); err != nil {
		return err
	}
	if m.Sequence < o.checkpoint {
		return nil
	}
	if m.Sequence == o.checkpoint {
		if m.HashHex != o.checkpointHash {
			return errors.New("receipt manifest conflicts with durable checkpoint")
		}
		return nil
	}
	if existing, ok := o.pending[m.Sequence]; ok && existing.HashHex != m.HashHex {
		return errors.New("receipt manifest conflicts with pending sequence")
	}
	if existing, ok := o.acks[m.Sequence]; ok && existing.ManifestHash != m.HashHex {
		return errors.New("receipt manifest conflicts with acknowledged sequence")
	}
	if m.Sequence == o.checkpoint && o.checkpointHash != m.HashHex {
		return errors.New("receipt manifest conflicts with durable checkpoint")
	}
	a := ackPayload{ManifestHash: m.HashHex, Receipt: r}
	_, hasPending := o.pending[m.Sequence]
	_, hasAck := o.acks[m.Sequence]
	if !hasPending && !hasAck && len(o.pending)+len(o.acks) >= o.maxRecords {
		return errors.New("out-of-order mirror acknowledgements exceed durable bound")
	}
	if _, err := o.write("ack", m.Sequence, a); err != nil {
		return err
	}
	o.acks[m.Sequence] = a
	if _, ok := o.pending[m.Sequence]; ok {
		pendingSize := 0
		if fi, statErr := os.Stat(o.path("pending", m.Sequence)); statErr == nil {
			pendingSize = int(fi.Size())
		}
		if err := o.removeRecord("pending", m.Sequence); err != nil {
			return err
		}
		o.bytes -= pendingSize
		delete(o.pending, m.Sequence)
	}
	for {
		next := o.checkpoint + 1
		ack, ok := o.acks[next]
		if !ok {
			break
		}
		cp := checkpointPayload{Sequence: next, Hash: ack.ManifestHash, WarningGaps: o.warningGaps + ack.Receipt.WarningGap}
		if _, err := o.write("checkpoint", next, cp); err != nil {
			return err
		}
		o.checkpoint, o.checkpointHash = next, ack.ManifestHash
		o.warningGaps = cp.WarningGaps
		if err := o.removeRecord("ack", next); err != nil {
			return err
		}
		delete(o.acks, next)
	}
	return nil
}
func syncOutboxDir(dir string) error {
	d, err := os.Open(dir)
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
func (o *Outbox) Pending() []Manifest {
	o.mu.Lock()
	defer o.mu.Unlock()
	keys := make([]uint64, 0, len(o.pending))
	for k := range o.pending {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := make([]Manifest, 0, len(keys))
	for _, k := range keys {
		out = append(out, o.pending[k])
	}
	return out
}
func (o *Outbox) HasDurableHistory() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.checkpoint > 0 || len(o.pending) > 0 || len(o.acks) > 0
}
func (o *Outbox) HasAck(seq uint64, hash string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	a, ok := o.acks[seq]
	return ok && a.ManifestHash == hash
}
func (o *Outbox) Acked() map[uint64]string {
	o.mu.Lock()
	defer o.mu.Unlock()
	m := make(map[uint64]string, len(o.acks))
	for s, a := range o.acks {
		m[s] = a.ManifestHash
	}
	return m
}
func (o *Outbox) Checkpoint() (uint64, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.checkpoint, o.checkpointHash
}
func (o *Outbox) WarningGaps() uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	count := o.warningGaps
	for _, a := range o.acks {
		count += a.Receipt.WarningGap
	}
	return count
}

// HashAt returns an exact retained commitment for a sequence. The checkpoint
// stores only its own tail; older checkpoint-covered hashes are deliberately
// not inferred from a high-water sequence.
func (o *Outbox) HashAt(seq uint64) (string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if seq == o.checkpoint && seq != 0 {
		return o.checkpointHash, true
	}
	if a, ok := o.acks[seq]; ok {
		return a.ManifestHash, true
	}
	if m, ok := o.pending[seq]; ok {
		return m.HashHex, true
	}
	return "", false
}
func (o *Outbox) IsCheckpointed(seq uint64) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return seq <= o.checkpoint
}
func (o *Outbox) Covers(seq uint64) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if seq <= o.checkpoint {
		return true
	}
	if _, ok := o.pending[seq]; ok {
		return true
	}
	_, ok := o.acks[seq]
	return ok
}
func (o *Outbox) HasPending(seq uint64) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.pending[seq]
	return ok
}
