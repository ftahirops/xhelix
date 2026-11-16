package chain

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestBufferedChainDoesNotRetainCallerOwnedEvidence(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := New(t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	ev := model.NewEvent("test", model.SeverityInfo)
	ev.Tags["app_id"] = "original"
	ev.ProcTree = []model.ProcNode{{Argv: []string{"original"}}}
	if err := chain.Add(ev); err != nil {
		t.Fatal(err)
	}
	ev.Tags["app_id"] = "altered"
	ev.ProcTree[0].Argv[0] = "altered"
	if chain.current[0].Tags["app_id"] != "original" || chain.current[0].ProcTree[0].Argv[0] != "original" {
		t.Fatal("buffered signed evidence remained mutable")
	}
	if err := chain.Close(); err != nil {
		t.Fatal(err)
	}
}
