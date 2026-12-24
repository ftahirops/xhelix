//go:build linux && xhelix_launch_helper

package main

import (
	"os"
	"os/exec"
	"testing"
)

// The helper must refuse every argument shape other than none or the single
// fixed "--watchdog-v1" flag: exit 2, before touching rolelauncher. (The
// accepted shapes run the privileged launcher and are exercised on a VM, not
// here.) main() is run by re-executing the test binary.
func TestMain(m *testing.M) {
	if os.Getenv("XHELIX_HELPER_AS_MAIN") == "1" {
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

func TestRejectsUnexpectedArguments(t *testing.T) {
	for _, args := range [][]string{
		{"--bogus"},
		{"--watchdog-v2"},
		{"--watchdog-v1", "extra"},
		{"", ""},
		{"-h"},
		{"--config", "/tmp/x"},
	} {
		cmd := exec.Command(os.Args[0], append([]string{"--"}, args...)...)
		cmd.Env = append(os.Environ(), "XHELIX_HELPER_AS_MAIN=1")
		err := cmd.Run()
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 {
			t.Errorf("args %q: err=%v, want exit code 2", args, err)
		}
	}
}
