//go:build linux

package rolelauncher

import (
	"encoding/json"
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// Diagnostics intentionally discard err.Error(): it may contain private paths,
// argv, environment or values. Only reviewed code stages and kernel errno cross
// the already-owned FD4 pipe. Failure to report never changes the fail-closed exit.
func helperWriteFailureAt(fd int, stage string, err error) {
	if !validHelperFailureStage(stage) {
		stage = HelperFailUnknown
	}
	var errno syscall.Errno
	number := uint32(0)
	if errors.As(err, &errno) && errno > 0 && errno <= 4095 {
		number = uint32(errno)
	}
	packet := HelperPacket{Version: HelperProtocolVersion, Stage: "error", Error: "protected launch helper failed", FailureStage: stage, Errno: number}
	raw, e := json.Marshal(packet)
	if e != nil || len(raw)+1 > HelperFailureLimit {
		return
	}
	if unix.SetNonblock(fd, true) != nil {
		return
	}
	_, _ = unix.Write(fd, append(raw, '\n'))
}
