// Command xhelix-verify validates the tamper-evident hash chain
// produced by xhelix.
//
// Designed to run on a trusted host (not the same one the chain
// came from). Investigators copy the chain directory and the host's
// public key here, then run:
//
//	xhelix-verify --chain /path/to/chain --pub /path/to/pubkey
//
// Exit code is 0 on success, non-zero on any verification failure.
//
// This binary deliberately depends only on pkg/chain — the smallest
// possible verifier surface.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/chain"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "adopt" {
		adopt(os.Args[2:])
		return
	}
	var (
		chainDir  = flag.String("chain", "", "directory containing batch files")
		pubPath   = flag.String("pub", "", "path to host's Ed25519 public key (hex or raw 32 bytes)")
		allow     = flag.Bool("allow-empty", false, "accept a chain with zero batches (default: an empty or missing chain is a failure)")
		minBatch  = flag.Uint64("expect-min-batches", 0, "fail unless the chain head is at least this many batches along (pruned batches count)")
		expectHdr = flag.String("expect-head", "", "ID:HASHHEX from an external anchor (syslog line 'xhelix-chain-head id=N hash=H'); fail unless that batch is in the chain")
	)
	flag.Parse()

	if *chainDir == "" || *pubPath == "" {
		fmt.Fprintln(os.Stderr, "usage: xhelix-verify --chain DIR --pub KEYFILE [--allow-empty] [--expect-min-batches N] [--expect-head ID:HASH]")
		fmt.Fprintln(os.Stderr, "       xhelix-verify adopt --chain DIR --key PRIVKEYFILE   (daemon stopped; one-time, see chain.Adopt)")
		os.Exit(2)
	}

	pub, err := loadPublicKey(*pubPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load pubkey:", err)
		os.Exit(2)
	}

	opts := chain.VerifyOptions{AllowEmpty: *allow, ExpectMinBatches: *minBatch}
	if *expectHdr != "" {
		id, hash, perr := parseExpectHead(*expectHdr)
		if perr != nil {
			fmt.Fprintln(os.Stderr, "--expect-head:", perr)
			os.Exit(2)
		}
		opts.HaveExpectHead, opts.ExpectHeadID, opts.ExpectHead = true, id, hash
	}
	r, err := chain.VerifyWith(*chainDir, pub, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VERIFY FAILED after %d batches: %v\n", r.Batches, err)
		os.Exit(1)
	}
	fmt.Printf("OK: %d batches verified\n", r.Batches)
	if r.Batches > 0 {
		fmt.Printf("head: id=%d hash=%x\n", r.HeadID, r.HeadHash)
		if r.Legacy > 0 {
			fmt.Printf("note: %d batches use the legacy signature (event count and times are not authenticated)\n", r.Legacy)
		}
		if !r.HeadFile {
			fmt.Println("note: no signed head record; tail truncation is detectable only with --expect-min-batches / --expect-head")
		}
	}
}

func parseExpectHead(v string) (uint64, [32]byte, error) {
	var hash [32]byte
	idStr, hs, ok := strings.Cut(v, ":")
	if !ok {
		return 0, hash, fmt.Errorf("want ID:HASHHEX")
	}
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil {
		return 0, hash, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(hs))
	if err != nil || len(raw) != 32 {
		return 0, hash, fmt.Errorf("hash must be 64 hex chars")
	}
	copy(hash[:], raw)
	return id, hash, nil
}

// adopt certifies a chain pruned by a build that wrote no checkpoint. It needs
// the chain PRIVATE key, so it runs only where that key lives, with the daemon
// stopped. It replaces the removed standing config flag.
func adopt(args []string) {
	fs := flag.NewFlagSet("adopt", flag.ExitOnError)
	dir := fs.String("chain", "", "chain directory")
	key := fs.String("key", "", "chain private key file (raw 64 bytes)")
	_ = fs.Parse(args)
	if *dir == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "usage: xhelix-verify adopt --chain DIR --key PRIVKEYFILE")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*key)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		fmt.Fprintln(os.Stderr, "adopt: key must be a raw 64-byte ed25519 private key")
		os.Exit(2)
	}
	if err := chain.Adopt(*dir, ed25519.PrivateKey(raw)); err != nil {
		fmt.Fprintln(os.Stderr, "adopt failed:", err)
		os.Exit(1)
	}
	fmt.Println("adopted: checkpoint written for the first retained batch (earlier history cannot be authenticated)")
}

func loadPublicKey(path string) (ed25519.PublicKey, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Raw form FIRST, untrimmed: a random 32-byte key can start or end with a
	// whitespace byte, and trimming it first turned ~5% of raw keys into 31 bytes.
	if len(body) == ed25519.PublicKeySize {
		return ed25519.PublicKey(body), nil
	}
	body = []byte(strings.TrimSpace(string(body)))
	// Hex form?
	if len(body) == ed25519.PublicKeySize*2 {
		raw, err := hex.DecodeString(string(body))
		if err == nil {
			return ed25519.PublicKey(raw), nil
		}
	}
	// Raw form?
	if len(body) == ed25519.PublicKeySize {
		return ed25519.PublicKey(body), nil
	}
	return nil, fmt.Errorf("expected %d hex chars or %d raw bytes, got %d bytes",
		ed25519.PublicKeySize*2, ed25519.PublicKeySize, len(body))
}
