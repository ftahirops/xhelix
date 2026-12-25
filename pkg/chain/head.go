package chain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// HeadFile is the signed record of the newest finalised batch. It lets an
// offline verifier notice the newest batches being deleted while this file is
// left behind. It is NOT an anchor: an attacker who deletes it as well is back to
// needing an external copy of the head (Chain.Anchor / xhelix-verify
// --expect-head / --expect-min-batches).
const HeadFile = "head.json"

const headDomain = "xhelix-chain-head-v1\n"

type headRecord struct {
	Version   int    `json:"version"`
	BatchID   uint64 `json:"batch_id"`
	Hash      string `json:"hash"`
	Time      string `json:"time"`
	Signature string `json:"signature"`
}

func headSigned(id uint64, hash [32]byte, t time.Time) []byte {
	var buf bytes.Buffer
	buf.WriteString(headDomain)
	_ = binary.Write(&buf, binary.LittleEndian, id)
	buf.Write(hash[:])
	_ = binary.Write(&buf, binary.LittleEndian, t.UnixNano())
	return buf.Bytes()
}

func writeHead(dir string, priv ed25519.PrivateKey, id uint64, hash [32]byte, now time.Time) error {
	now = now.UTC()
	rec := headRecord{Version: 1, BatchID: id, Hash: hex.EncodeToString(hash[:]), Time: now.Format(time.RFC3339Nano)}
	rec.Signature = hex.EncodeToString(ed25519.Sign(priv, headSigned(id, hash, now)))
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, HeadFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// loadHead returns the signed head; os.ErrNotExist (wrapped) if there is none.
func loadHead(dir string, pub ed25519.PublicKey) (uint64, [32]byte, error) {
	var hash [32]byte
	fd, err := syscall.Open(filepath.Join(dir, HeadFile), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return 0, hash, &os.PathError{Op: "open", Path: HeadFile, Err: err}
	}
	f := os.NewFile(uintptr(fd), HeadFile)
	defer f.Close()
	data := make([]byte, 4097)
	n, _ := f.Read(data)
	if n > 4096 {
		return 0, hash, errors.New("head record too large")
	}
	var rec headRecord
	if err := json.Unmarshal(data[:n], &rec); err != nil {
		return 0, hash, err
	}
	h, err := hex.DecodeString(rec.Hash)
	if err != nil || len(h) != 32 {
		return 0, hash, errors.New("head record hash malformed")
	}
	copy(hash[:], h)
	t, err := time.Parse(time.RFC3339Nano, rec.Time)
	if err != nil {
		return 0, hash, err
	}
	sig, err := hex.DecodeString(rec.Signature)
	if err != nil || !ed25519.Verify(pub, headSigned(rec.BatchID, hash, t.UTC()), sig) {
		return 0, hash, errors.New("head record signature invalid")
	}
	return rec.BatchID, hash, nil
}

// VerifyBatchSignature checks a batch signature from its header fields, for
// off-host mirrors that only hold a manifest. It accepts the current (v2) and
// the legacy (PrevHash||BodyHash) scheme; a receiver that only knows the legacy
// scheme rejects v2 manifests, so upgrade receivers before agents.
func VerifyBatchSignature(pub ed25519.PublicKey, batchID uint64, start, end time.Time, count uint32, prev, body [32]byte, keyID [16]byte, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	h := Header{BatchID: batchID, StartTime: start, EndTime: end, EventCount: count, PrevHash: prev, BodyHash: body, HostKeyID: keyID}
	copy(h.Signature[:], sig)
	return verifyHeaderSig(pub, h)
}
