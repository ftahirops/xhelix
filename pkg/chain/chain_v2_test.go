package chain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// F2: an emptied or nonexistent chain must never verify.
func TestVerifyEmptyOrMissingChainIsAnError(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	if n, err := Verify(t.TempDir(), pub); err == nil {
		t.Fatalf("empty dir verified OK (n=%d)", n)
	}
	if n, err := Verify(filepath.Join(t.TempDir(), "nope"), pub); err == nil {
		t.Fatalf("missing dir verified OK (n=%d)", n)
	}
	if _, err := VerifyWith(t.TempDir(), pub, VerifyOptions{AllowEmpty: true}); err != nil {
		t.Fatalf("AllowEmpty must accept an empty chain: %v", err)
	}
}

// F2: the last batch's BatchID/times/count were unauthenticated (the signature
// covered only PrevHash||BodyHash and nothing chains after the last batch).
func TestLastBatchHeaderMetadataIsSigned(t *testing.T) {
	for _, mut := range map[string]func(*Header){
		"count": func(h *Header) { h.EventCount += 7 },
		"end":   func(h *Header) { h.EndTime = h.EndTime.Add(time.Hour) },
		"start": func(h *Header) { h.StartTime = h.StartTime.Add(-time.Hour) },
	} {
		dir, pub, _ := buildChain(t, 3)
		path := findBatch(t, dir, 2)
		hdr, body, err := readBatch(path)
		if err != nil {
			t.Fatal(err)
		}
		mut(&hdr)
		if err := writeBatch(path, hdr, body); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(dir, pub); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("tampered last-batch metadata accepted: %v", err)
		}
	}
}

// F2: deleting the newest batches while head.json remains is detected, and the
// external expectations catch it even when head.json is gone too.
func TestTailTruncationDetected(t *testing.T) {
	dir, pub, _ := buildChain(t, 5)
	for i := 4; i >= 2; i-- {
		if err := os.Remove(findBatch(t, dir, i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Verify(dir, pub); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("3 of 5 deleted, head.json left: %v", err)
	}
	os.Remove(filepath.Join(dir, HeadFile))
	if _, err := VerifyWith(dir, pub, VerifyOptions{ExpectMinBatches: 5}); err == nil {
		t.Fatal("expect-min-batches did not catch truncation")
	}
	r, err := VerifyWith(dir, pub, VerifyOptions{ExpectMinBatches: 2})
	if err != nil || r.HeadID != 1 {
		t.Fatalf("honest expectation failed: %+v %v", r, err)
	}
}

func TestExpectHead(t *testing.T) {
	dir, pub, _ := buildChain(t, 4)
	r, err := VerifyWith(dir, pub, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ok := VerifyOptions{HaveExpectHead: true, ExpectHeadID: r.HeadID, ExpectHead: r.HeadHash}
	if _, err := VerifyWith(dir, pub, ok); err != nil {
		t.Fatalf("correct head rejected: %v", err)
	}
	bad := ok
	bad.ExpectHead[0] ^= 1
	if _, err := VerifyWith(dir, pub, bad); err == nil {
		t.Fatal("wrong head hash accepted")
	}
	os.Remove(findBatch(t, dir, 3))
	os.Remove(filepath.Join(dir, HeadFile))
	if _, err := VerifyWith(dir, pub, ok); err == nil {
		t.Fatal("truncated chain satisfied expect-head")
	}
}

func TestAnchorCalledEveryN(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(nil)
	c, err := New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	c.BatchCap = 1
	var ids []uint64
	c.AnchorEvery = 3
	c.Anchor = func(b FinalizedBatch) { ids = append(ids, b.Header.BatchID) }
	addN(t, c, 7)
	if len(ids) != 3 || ids[0] != 0 || ids[1] != 3 || ids[2] != 6 {
		t.Fatalf("anchor ids = %v", ids)
	}
}

// Backward compatibility: a golden chain written by the pre-v2 signer (signature
// over PrevHash||BodyHash only) still verifies, and is reported as legacy.
func TestGoldenLegacyChainStillVerifies(t *testing.T) {
	dir := filepath.Join("testdata", "legacy_chain")
	pubRaw, err := os.ReadFile(filepath.Join(dir, "pub.key"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := VerifyWith(dir, ed25519.PublicKey(pubRaw), VerifyOptions{})
	if err != nil || r.Batches != 3 || r.Legacy != 3 {
		t.Fatalf("legacy golden: %+v err=%v", r, err)
	}
}

// Run once with XHELIX_UPDATE_GOLDEN=1 to regenerate the legacy golden chain.
func TestGenerateLegacyGolden(t *testing.T) {
	if os.Getenv("XHELIX_UPDATE_GOLDEN") != "1" {
		t.Skip("set XHELIX_UPDATE_GOLDEN=1 to regenerate")
	}
	dir := filepath.Join("testdata", "legacy_chain")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("xhelix-chain-legacy-golden"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	if err := os.WriteFile(filepath.Join(dir, "pub.key"), priv.Public().(ed25519.PublicKey), 0o644); err != nil {
		t.Fatal(err)
	}
	var prev [32]byte
	for id := uint64(0); id < 3; id++ {
		ev := model.NewEvent("golden", model.SeverityInfo)
		ev.Time = time.Unix(1700000000+int64(id), 0).UTC()
		snap, _ := ev.Snapshot()
		body := encodeBody([]model.Event{snap})
		hdr := Header{BatchID: id, StartTime: ev.Time, EndTime: ev.Time, EventCount: 1, PrevHash: prev, BodyHash: sha256.Sum256(body), HostKeyID: keyIDFor(priv)}
		copy(hdr.Signature[:], ed25519.Sign(priv, append(append([]byte(nil), hdr.PrevHash[:]...), hdr.BodyHash[:]...)))
		if err := writeBatch(filepath.Join(dir, "000000000000000"+string(rune('0'+id))+".bin"), hdr, body); err != nil {
			t.Fatal(err)
		}
		prev = sha256.Sum256(append(headerBytes(hdr), body...))
	}
}
