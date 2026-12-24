package chain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// CheckpointFile is the name of the signed pruning checkpoint inside the chain
// directory. When the chain prunes its oldest batches it records here, signed
// with the chain key, the hash the first retained batch must name as its
// PrevHash. Verify uses it to tell legitimate pruning from an attacker
// deleting a prefix of the evidence.
const CheckpointFile = "checkpoint.json"

const (
	checkpointVersion  = 1
	checkpointMaxBytes = 4096
	checkpointDomain   = "xhelix-chain-checkpoint-v1\n"
)

// Checkpoint is the signed record of a prune. Anchor is the hash of the last
// pruned batch (= the PrevHash of the first batch retained after the prune).
// Pruned is the number of batches pruned so far and equals the BatchID of that
// first retained batch (batch ids start at 0), so it only ever grows.
type Checkpoint struct {
	Version   int    `json:"version"`
	Anchor    string `json:"anchor"`
	Pruned    uint64 `json:"pruned"`
	Time      string `json:"time"`
	Signature string `json:"signature"`
}

func (cp Checkpoint) signedBytes(anchor [32]byte, t time.Time) []byte {
	var buf bytes.Buffer
	buf.WriteString(checkpointDomain)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(cp.Version))
	buf.Write(anchor[:])
	_ = binary.Write(&buf, binary.LittleEndian, cp.Pruned)
	_ = binary.Write(&buf, binary.LittleEndian, t.UnixNano())
	return buf.Bytes()
}

// writeCheckpoint atomically (temp file, fsync, rename, directory fsync)
// writes a signed checkpoint into dir with mode 0600.
func writeCheckpoint(dir string, priv ed25519.PrivateKey, anchor [32]byte, pruned uint64, now time.Time) error {
	now = now.UTC().Truncate(time.Nanosecond)
	cp := Checkpoint{Version: checkpointVersion, Pruned: pruned, Anchor: hex.EncodeToString(anchor[:]), Time: now.Format(time.RFC3339Nano)}
	cp.Signature = hex.EncodeToString(ed25519.Sign(priv, cp.signedBytes(anchor, now)))
	data, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, CheckpointFile)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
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

// loadCheckpoint strictly reads and verifies the checkpoint in dir against
// pub. It returns the verified anchor and pruned count.
func loadCheckpoint(dir string, pub ed25519.PublicKey) (anchor [32]byte, pruned uint64, err error) {
	path := filepath.Join(dir, CheckpointFile)
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return anchor, 0, fmt.Errorf("no readable checkpoint: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > checkpointMaxBytes {
		return anchor, 0, errors.New("checkpoint is not a bounded regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, checkpointMaxBytes+1))
	if err != nil {
		return anchor, 0, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cp Checkpoint
	if err := dec.Decode(&cp); err != nil {
		return anchor, 0, fmt.Errorf("checkpoint malformed: %w", err)
	}
	if dec.More() {
		return anchor, 0, errors.New("checkpoint has trailing data")
	}
	if cp.Version != checkpointVersion {
		return anchor, 0, fmt.Errorf("checkpoint version %d unsupported", cp.Version)
	}
	ab, err := hex.DecodeString(cp.Anchor)
	if err != nil || len(ab) != 32 {
		return anchor, 0, errors.New("checkpoint anchor malformed")
	}
	copy(anchor[:], ab)
	sig, err := hex.DecodeString(cp.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return anchor, 0, errors.New("checkpoint signature malformed")
	}
	t, err := time.Parse(time.RFC3339Nano, cp.Time)
	if err != nil {
		return anchor, 0, errors.New("checkpoint time malformed")
	}
	if !ed25519.Verify(pub, cp.signedBytes(anchor, t), sig) {
		return anchor, 0, errors.New("checkpoint signature invalid")
	}
	return anchor, cp.Pruned, nil
}
