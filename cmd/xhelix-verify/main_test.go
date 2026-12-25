package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/chain"
	"github.com/xhelix/xhelix/pkg/model"
)

// The binary's main() calls os.Exit, so tests re-exec the test binary as
// the verifier (standard helper-process pattern; no go build needed).
func TestMain(m *testing.M) {
	if os.Getenv("XHELIX_VERIFY_AS_MAIN") == "1" {
		args := []string{os.Args[0]}
		for i, a := range os.Args {
			if a == "--" {
				args = append(args, os.Args[i+1:]...)
				break
			}
		}
		os.Args = args
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runVerify(t *testing.T, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"--"}, args...)...)
	cmd.Env = append(os.Environ(), "XHELIX_VERIFY_AS_MAIN=1")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return code, out.String()
}

// fixture builds a real 4-batch chain (one event per batch).
func fixture(t *testing.T) (dir, keyFile string, files []string) {
	t.Helper()
	dir = t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c, err := chain.New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	c.BatchCap = 1
	for i := 0; i < 4; i++ {
		ev := model.NewEvent("test", model.SeverityInfo)
		ev.Tags["i"] = string(rune('0' + i))
		if err := c.Add(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	keyFile = filepath.Join(t.TempDir(), "pub.hex")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, _ = filepath.Glob(filepath.Join(dir, "*.bin"))
	if len(files) != 4 {
		t.Fatalf("fixture batches = %d", len(files))
	}
	return
}

func TestValidChainPasses(t *testing.T) {
	dir, key, _ := fixture(t)
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 0 || !strings.Contains(out, "OK: 4 batches verified") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestFlippedByteDetectedAndBatchNamed(t *testing.T) {
	dir, key, files := fixture(t)
	b, _ := os.ReadFile(files[2])
	b[len(b)-1] ^= 0xff // body byte of the third batch
	os.WriteFile(files[2], b, 0o600)
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 1 || !strings.Contains(out, "after 2 batches") || !strings.Contains(out, "body_hash mismatch") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestFlippedSignatureDetected(t *testing.T) {
	dir, key, files := fixture(t)
	b, _ := os.ReadFile(files[1])
	// Layout: 4B header length, header (signature then 16B host key id), ...
	hLen := int(b[0]) | int(b[1])<<8 | int(b[2])<<16 | int(b[3])<<24
	b[4+hLen-16-1] ^= 0x01
	os.WriteFile(files[1], b, 0o600)
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 1 || !strings.Contains(out, "after 1 batches") || !strings.Contains(out, "signature invalid") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestDroppedMiddleBatchDetected(t *testing.T) {
	dir, key, files := fixture(t)
	os.Remove(files[1])
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 1 || !strings.Contains(out, "after 1 batches") || !strings.Contains(out, "prev_hash mismatch") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

// Dropping the first batch of an UNPRUNED chain leaves a first batch whose
// PrevHash is not genesis and no checkpoint exists: detected, batch named.
func TestDroppedFirstBatchOfUnprunedChainDetected(t *testing.T) {
	dir, key, files := fixture(t)
	os.Remove(files[0])
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 1 || !strings.Contains(out, "batch 1:") || !strings.Contains(out, "no valid signed checkpoint covers it") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

// prunedFixture builds a chain pruned by max_batches (or max_bytes) through
// the real chain package, so a checkpoint.json exists.
func prunedFixture(t *testing.T, maxBatches int, maxBytes int64) (dir, keyFile string, files []string) {
	t.Helper()
	dir = t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c, err := chain.New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	c.BatchCap = 1
	c.MaxBatches = maxBatches
	c.MaxBytes = maxBytes
	for i := 0; i < 12; i++ {
		if err := c.Add(model.NewEvent("test", model.SeverityInfo)); err != nil {
			t.Fatal(err)
		}
	}
	keyFile = filepath.Join(t.TempDir(), "pub.hex")
	os.WriteFile(keyFile, []byte(hex.EncodeToString(pub)), 0o600)
	files, _ = filepath.Glob(filepath.Join(dir, "*.bin"))
	return
}

func TestLegitimatelyPrunedChainPasses(t *testing.T) {
	dir, key, files := prunedFixture(t, 5, 0)
	if len(files) != 5 {
		t.Fatalf("files=%d", len(files))
	}
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 0 || !strings.Contains(out, "OK: 5 batches verified") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	dir, key, files = prunedFixture(t, 0, 3000)
	if len(files) == 0 || len(files) >= 12 {
		t.Fatalf("max_bytes did not prune: %d", len(files))
	}
	if code, out := runVerify(t, "--chain", dir, "--pub", key); code != 0 {
		t.Fatalf("max_bytes pruned chain: code=%d out=%q", code, out)
	}
}

func TestPrefixBeyondCheckpointDetected(t *testing.T) {
	dir, key, files := prunedFixture(t, 5, 0)
	os.Remove(files[0])
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 1 || !strings.Contains(out, "batch 8:") || !strings.Contains(out, "no valid signed checkpoint covers it") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestDeletedCheckpointDetectedByCLI(t *testing.T) {
	dir, key, _ := prunedFixture(t, 5, 0)
	os.Remove(filepath.Join(dir, chain.CheckpointFile))
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 1 || !strings.Contains(out, "no valid signed checkpoint covers it") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestReorderedBatchesDetected(t *testing.T) {
	dir, key, files := fixture(t)
	// swap contents of batches 1 and 2 (file names, which carry order, stay).
	a, _ := os.ReadFile(files[1])
	b, _ := os.ReadFile(files[2])
	os.WriteFile(files[1], b, 0o600)
	os.WriteFile(files[2], a, 0o600)
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 1 || !strings.Contains(out, "after 1 batches") || !strings.Contains(out, "prev_hash mismatch") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestTruncatedFileDetected(t *testing.T) {
	dir, key, files := fixture(t)
	b, _ := os.ReadFile(files[3])
	os.WriteFile(files[3], b[:len(b)-5], 0o600)
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 1 || !strings.Contains(out, "after 3 batches") || !strings.Contains(out, "read batch") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestWrongKeyDetected(t *testing.T) {
	dir, _, _ := fixture(t)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	kf := filepath.Join(t.TempDir(), "other.hex")
	os.WriteFile(kf, []byte(hex.EncodeToString(other)), 0o600)
	code, out := runVerify(t, "--chain", dir, "--pub", kf)
	if code != 1 || !strings.Contains(out, "after 0 batches") || !strings.Contains(out, "signature invalid") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

// Deleting the NEWEST batches: caught by the signed head record while it is left
// behind; with it deleted too only an external anchor can tell.
func TestTailDropDetectedByHeadRecordAndAnchors(t *testing.T) {
	dir, key, files := fixture(t)
	os.Remove(files[3])
	code, out := runVerify(t, "--chain", dir, "--pub", key)
	if code != 1 || !strings.Contains(out, "truncated") {
		t.Fatalf("head record: code=%d out=%q", code, out)
	}
	os.Remove(filepath.Join(dir, chain.HeadFile))
	if code, out = runVerify(t, "--chain", dir, "--pub", key); code != 0 || !strings.Contains(out, "OK: 3 batches") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if code, out = runVerify(t, "--chain", dir, "--pub", key, "--expect-min-batches", "4"); code != 1 || !strings.Contains(out, "truncated") {
		t.Fatalf("expect-min-batches: code=%d out=%q", code, out)
	}
}

// F2: an emptied or missing chain is a failure unless --allow-empty.
func TestEmptyOrMissingChainFails(t *testing.T) {
	_, key, _ := fixture(t)
	empty := t.TempDir()
	if code, out := runVerify(t, "--chain", empty, "--pub", key); code != 1 {
		t.Fatalf("empty: code=%d out=%q", code, out)
	}
	if code, out := runVerify(t, "--chain", filepath.Join(empty, "nope"), "--pub", key); code != 1 {
		t.Fatalf("missing: code=%d out=%q", code, out)
	}
	if code, out := runVerify(t, "--chain", empty, "--pub", key, "--allow-empty"); code != 0 {
		t.Fatalf("allow-empty: code=%d out=%q", code, out)
	}
}

func TestExpectHeadFlag(t *testing.T) {
	dir, key, _ := fixture(t)
	_, out := runVerify(t, "--chain", dir, "--pub", key)
	i := strings.Index(out, "head: id=")
	if i < 0 {
		t.Fatalf("no head line: %q", out)
	}
	var id, hash string
	line := strings.Fields(out[i:])
	id = strings.TrimPrefix(line[1], "id=")
	hash = strings.TrimPrefix(line[2], "hash=")
	if code, out := runVerify(t, "--chain", dir, "--pub", key, "--expect-head", id+":"+hash); code != 0 {
		t.Fatalf("good head: code=%d out=%q", code, out)
	}
	if code, _ := runVerify(t, "--chain", dir, "--pub", key, "--expect-head", id+":"+strings.Repeat("0", 64)); code != 1 {
		t.Fatalf("bad head accepted")
	}
}

func TestUsageAndBadKeyExitCode2(t *testing.T) {
	if code, _ := runVerify(t); code != 2 {
		t.Errorf("no args code=%d", code)
	}
	dir, _, _ := fixture(t)
	bad := filepath.Join(t.TempDir(), "bad")
	os.WriteFile(bad, []byte("tooshort"), 0o600)
	if code, out := runVerify(t, "--chain", dir, "--pub", bad); code != 2 || !strings.Contains(out, "load pubkey") {
		t.Errorf("bad key code=%d out=%q", code, out)
	}
	if code, _ := runVerify(t, "--chain", dir, "--pub", filepath.Join(dir, "missing")); code != 2 {
		t.Errorf("missing key code=%d", code)
	}
}

func TestLoadPublicKeyForms(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	d := t.TempDir()
	hexF := filepath.Join(d, "h")
	rawF := filepath.Join(d, "r")
	os.WriteFile(hexF, []byte("  "+hex.EncodeToString(pub)+"\n"), 0o600)
	os.WriteFile(rawF, []byte(pub), 0o600)
	for _, f := range []string{hexF, rawF} {
		got, err := loadPublicKey(f)
		if err != nil || !bytes.Equal(got, pub) {
			t.Errorf("%s: %v", f, err)
		}
	}
	// 64 non-hex chars must be rejected, not treated as a key.
	nf := filepath.Join(d, "n")
	os.WriteFile(nf, []byte(strings.Repeat("zz", 32)), 0o600)
	if _, err := loadPublicKey(nf); err == nil {
		t.Error("non-hex 64-char key accepted")
	}
}

// A raw 32-byte key whose first or last byte is whitespace used to be trimmed to 31
// bytes before the raw-length check and rejected (about 5% of random keys; seen as a
// flaky TestLoadPublicKeyForms). The raw form must be recognised before trimming.
func TestLoadPublicKeyRawKeyWithWhitespaceEdgeBytes(t *testing.T) {
	d := t.TempDir()
	for name, edge := range map[string][2]byte{"last-newline": {0x41, '\n'}, "first-space": {' ', 0x41}, "both": {'\t', '\r'}} {
		key := bytes.Repeat([]byte{0x7f}, ed25519.PublicKeySize)
		key[0], key[len(key)-1] = edge[0], edge[1]
		f := filepath.Join(d, name)
		os.WriteFile(f, key, 0o600)
		got, err := loadPublicKey(f)
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("%s: raw key with whitespace edge byte not loaded: %v", name, err)
		}
	}
}
