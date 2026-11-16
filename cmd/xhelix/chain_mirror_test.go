package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/chain"
)

func TestMirrorManifestPreservesPersistedChainCommitment(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var prev, body [32]byte
	prev[0], body[0] = 0x10, 0x20
	signature := ed25519.Sign(priv, append(prev[:], body[:]...))
	var keyID [16]byte
	keyHash := sha256.Sum256(pub)
	copy(keyID[:], keyHash[:16])
	batch := chain.FinalizedBatch{
		Header: chain.Header{BatchID: 3, StartTime: time.Unix(100, 0).UTC(), EndTime: time.Unix(105, 0).UTC(), EventCount: 7, PrevHash: prev, BodyHash: body, HostKeyID: keyID},
		Hash:   sha256.Sum256([]byte("persisted header and body")), PublicKey: pub, FinalizedAt: time.Unix(106, 0).UTC(),
	}
	copy(batch.Header.Signature[:], signature)
	m, err := mirrorManifest(batch, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if m.Sequence != 4 || m.BatchID != 3 || m.EventCount != 7 || m.HostID != "node-a" {
		t.Fatalf("chain identity fields lost: %+v", m)
	}
	if m.PrevHashHex != hex.EncodeToString(prev[:]) || m.BodyHashHex != hex.EncodeToString(body[:]) || m.HashHex != hex.EncodeToString(batch.Hash[:]) {
		t.Fatalf("hash commitment fields differ: %+v", m)
	}
	if m.SignatureHex != hex.EncodeToString(signature) || m.PubKeyHex != hex.EncodeToString(pub) || m.HostKeyIDHex != hex.EncodeToString(keyID[:]) {
		t.Fatalf("signature identity differs: %+v", m)
	}
	if !ed25519.Verify(pub, append(prev[:], body[:]...), signature) {
		t.Fatal("mirrored signature does not verify over the existing chain v1 signed message")
	}
}

func TestMirrorManifestRejectsUnsequencedOverflowAndIncompleteBatch(t *testing.T) {
	if _, err := mirrorManifest(chain.FinalizedBatch{Header: chain.Header{BatchID: math.MaxUint64}, PublicKey: make([]byte, ed25519.PublicKeySize), FinalizedAt: time.Now()}, "host"); err == nil {
		t.Fatal("overflow sequence accepted")
	}
	if _, err := mirrorManifest(chain.FinalizedBatch{}, "host"); err == nil {
		t.Fatal("empty batch accepted")
	}
	if _, err := mirrorManifest(chain.FinalizedBatch{Header: chain.Header{EventCount: 1}, PublicKey: make([]byte, ed25519.PublicKeySize), FinalizedAt: time.Now()}, ""); err == nil {
		t.Fatal("missing host ID accepted")
	}
}
