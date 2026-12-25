package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// xhub must refuse to start insecurely. runHub validates before it opens
// anything, so these return immediately.
func TestRunHubRefusesInsecureConfigurations(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name              string
		bind, token, cert string
		key               string
		wantInReason      string
	}{
		{"no auth, loopback", "127.0.0.1:0", "", "", "", "missing --token-file"},
		{"no auth, ipv6 loopback", "[::1]:0", "", "", "", "missing --token-file"},
		{"no auth no tls, public", ":18444", "", "", "", "AND"},
		{"auth but no tls on public bind", "0.0.0.0:18444", tok, "", "", "token would be sniffable"},
		{"cert without key on public bind", "0.0.0.0:18444", tok, "c.pem", "", "token would be sniffable"},
		{"key without cert on public bind", "0.0.0.0:18444", tok, "", "k.pem", "token would be sniffable"},
		// a hostname that merely starts like loopback is NOT loopback
		{"lookalike host", "127.0.0.1.evil.example:18444", tok, "", "", "token would be sniffable"},
	}
	for _, c := range cases {
		err := runHub(c.bind, t.TempDir(), c.token, c.cert, c.key, false, false)
		if err == nil || !strings.Contains(err.Error(), "refusing to start") || !strings.Contains(err.Error(), c.wantInReason) {
			t.Errorf("%s: err=%v", c.name, err)
		}
	}
}

func TestRunHubEmptyTokenFileRefused(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runHub("127.0.0.1:0", t.TempDir(), tok, "", "", false, false)
	if err == nil || !strings.Contains(err.Error(), "token file is empty") {
		t.Fatalf("empty token accepted: %v", err)
	}
}

func TestRunHubMissingTokenFileRefused(t *testing.T) {
	err := runHub("127.0.0.1:0", t.TempDir(), filepath.Join(t.TempDir(), "nope"), "", "", false, false)
	if err == nil || !strings.Contains(err.Error(), "read token file") {
		t.Fatalf("missing token file: %v", err)
	}
}

func TestDescribeInsecureReason(t *testing.T) {
	cases := []struct {
		auth, tls, loop bool
		want            string
	}{
		{true, true, false, "AND"},
		{true, true, true, "auth is required"},
		{true, false, false, "missing --token-file"},
		{false, true, false, "sniffable"},
		{false, false, false, "insecure configuration detected"},
	}
	for _, c := range cases {
		if got := describeInsecureReason(c.auth, c.tls, c.loop); !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q", c, got)
		}
	}
}
