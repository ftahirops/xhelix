//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// HelperFailure contains safe fixed code location and numeric kernel errno only.
// It deliberately carries no original error text, paths, arguments or values.
type HelperFailure struct {
	FailureStage string
	Errno        uint32
}

func (f *HelperFailure) Error() string {
	stage, number := HelperFailUnknown, uint32(0)
	if f != nil {
		if validHelperFailureStage(f.FailureStage) {
			stage = f.FailureStage
		}
		if f.Errno <= 4095 {
			number = f.Errno
		}
	}
	return fmt.Sprintf("protected launch helper failed (stage=%s errno=%d)", stage, number)
}
func unknownHelperFailure() *HelperFailure { return &HelperFailure{FailureStage: HelperFailUnknown} }
func decodeHelperFailure(raw []byte) *HelperFailure {
	if len(raw) == 0 || len(raw) > HelperFailureLimit {
		return unknownHelperFailure()
	}
	var packet HelperPacket
	trimmed := bytes.TrimSpace(raw)
	if helperDecode(trimmed, &packet) != nil || packet.Version != HelperProtocolVersion || packet.Stage != "error" || packet.Nonce != "" || packet.Error != "protected launch helper failed" || !validHelperFailureStage(packet.FailureStage) || packet.Errno > 4095 {
		return unknownHelperFailure()
	}
	canonical, err := json.Marshal(packet)
	if err != nil || !bytes.Equal(trimmed, canonical) {
		return unknownHelperFailure()
	}
	return &HelperFailure{FailureStage: packet.FailureStage, Errno: packet.Errno}
}

// consumeHelperFailure reads only the private CLOEXEC error pipe. The helper
// owns its write end; the executed application cannot forge a report on it.
// An absent/partial/malformed report remains unknown. Diagnostic collection
// never extends the caller's deadline or waits more than 100ms / 4KiB.
func consumeHelperFailure(ctx context.Context, f *os.File) *HelperFailure {
	if f == nil || ctx == nil {
		return unknownHelperFailure()
	}
	fd := int(f.Fd())
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO || unix.SetNonblock(fd, true) != nil {
		return unknownHelperFailure()
	}
	deadline := time.Now().Add(100 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	raw := make([]byte, 0, HelperFailureLimit)
	buffer := make([]byte, HelperFailureLimit+1)
	for {
		n, err := unix.Read(fd, buffer[:HelperFailureLimit+1-len(raw)])
		if n > 0 {
			raw = append(raw, buffer[:n]...)
			if len(raw) > HelperFailureLimit {
				return unknownHelperFailure()
			}
			if bytes.ContainsRune(raw, '\n') {
				return decodeHelperFailure(raw)
			}
		}
		if err == nil && n == 0 {
			return decodeHelperFailure(raw)
		}
		if err != nil && err != unix.EAGAIN && err != unix.EWOULDBLOCK && err != unix.EINTR {
			return unknownHelperFailure()
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return decodeHelperFailure(raw)
		}
		remaining := time.Until(deadline)
		wait := (remaining + time.Millisecond - 1) / time.Millisecond
		if wait > 10 {
			wait = 10
		}
		if wait < 1 {
			wait = 1
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, e := unix.Poll(poll, int(wait)); e != nil && e != unix.EINTR {
			return unknownHelperFailure()
		}
	}
}
