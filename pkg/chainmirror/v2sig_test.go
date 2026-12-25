package chainmirror

import (
	"crypto/ed25519"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/chain"
	"github.com/xhelix/xhelix/pkg/model"
)

// The chain now signs the batch metadata (v2). A mirror that only knew the
// legacy PrevHash||BodyHash scheme would reject every manifest from a current
// agent and silently stop mirroring.
func TestManifestFromAV2BatchIsAccepted(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	c, err := chain.New(filepath.Join(t.TempDir(), "chain"), priv)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.AddAndFinalize(model.NewEvent("test", model.SeverityInfo))
	if err != nil {
		t.Fatal(err)
	}
	h := b.Header
	m := Manifest{Version: 2, HostID: "h", Sequence: h.BatchID + 1, BatchID: h.BatchID, EventCount: h.EventCount, StartTime: h.StartTime, EndTime: h.EndTime,
		PrevHashHex: hex.EncodeToString(h.PrevHash[:]), BodyHashHex: hex.EncodeToString(h.BodyHash[:]), HashHex: hex.EncodeToString(b.Hash[:]),
		HostKeyIDHex: hex.EncodeToString(h.HostKeyID[:]), SignatureHex: hex.EncodeToString(h.Signature[:]), PubKeyHex: hex.EncodeToString(b.PublicKey), FlushedAt: b.FinalizedAt}
	if !validManifest(m) {
		t.Fatal("a manifest built from a v2-signed batch was rejected")
	}
	m.EventCount += 5 // metadata is covered by the signature now
	if validManifest(m) {
		t.Fatal("a manifest with a forged event count was accepted")
	}
}
