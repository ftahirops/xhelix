//go:build linux

package cageexec

import "testing"

func TestParseMountinfo(t *testing.T) {
	mp, fs, ok := parseMountinfo(`36 35 98:0 /mnt1 /mnt/with\040space rw,noatime master:1 - ext4 /dev/root rw,errors=continue`)
	if !ok || mp != "/mnt/with space" || fs != "ext4" {
		t.Fatalf("got %q %q %v", mp, fs, ok)
	}
	if _, _, ok := parseMountinfo("garbage"); ok {
		t.Fatal("malformed line accepted")
	}
	if !pseudoFS["proc"] || pseudoFS["ext4"] || pseudoFS["tmpfs"] || pseudoFS["overlay"] {
		t.Fatal("pseudo filesystem list wrong: real filesystems must be marked")
	}
}
