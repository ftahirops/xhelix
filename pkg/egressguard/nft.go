package egressguard

import (
	"os/exec"
	"sync"
)

var (
	nftBinaryPath  string
	nftBinaryProbe sync.Once
)

// nftBinaryAvailable is retained for observe/shadow backend discovery only.
// The legacy destination-only rule writer was removed because it could only
// enforce a host-wide IP deny and could not honor the backend's cgroup scope.
func nftBinaryAvailable() bool {
	nftBinaryProbe.Do(func() {
		if path, err := exec.LookPath("nft"); err == nil {
			nftBinaryPath = path
		}
	})
	return nftBinaryPath != ""
}
