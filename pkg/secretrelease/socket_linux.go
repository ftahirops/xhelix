//go:build linux

package secretrelease

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func passSocketCredentials(_, _ string, raw syscall.RawConn) error {
	var callErr error
	err := raw.Control(func(fd uintptr) { callErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) })
	if err != nil {
		return err
	}
	return callErr
}
func removeOwnedSocket(path string, owned os.FileInfo) {
	if owned == nil {
		return
	}
	current, err := os.Lstat(path)
	if err == nil && current.Mode()&os.ModeSocket != 0 && owned.Mode()&os.ModeSocket != 0 && os.SameFile(current, owned) {
		_ = os.Remove(path)
	}
}
func (s *SocketServer) Start(parent context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.stopped {
		return fmt.Errorf("native socket server is single-use")
	}
	if err := parent.Err(); err != nil {
		return err
	}
	if err := s.CheckAudit(parent); err != nil {
		return err
	}
	if s.engine == nil || s.observer == nil || s.catalog == nil || s.cfg.TaskProbe == nil {
		return fmt.Errorf("native socket dependencies unavailable")
	}
	if native, ok := s.engine.gate.(*NativeGate); ok && !native.Status().Ready {
		return fmt.Errorf("native release health not ready")
	}
	if s.cfg.TaskProbe.BootID() != s.engine.cfg.BootID {
		return fmt.Errorf("native kernel task source boot mismatch")
	}
	if err := s.cfg.TaskProbe.Check(); err != nil {
		return err
	}
	if err := s.observer.validateSocketView(s.engine.cfg.BootID); err != nil {
		return err
	}
	if !filepath.IsAbs(s.cfg.Path) || filepath.Clean(s.cfg.Path) != s.cfg.Path || len(s.cfg.Path) > 100 {
		return fmt.Errorf("short absolute native socket path required")
	}
	dir := filepath.Dir(s.cfg.Path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return fmt.Errorf("native socket parent must be daemon-owned and not group/world writable")
	}
	config := net.ListenConfig{Control: passSocketCredentials}
	listener, err := config.Listen(parent, "unixpacket", s.cfg.Path)
	if err != nil {
		return err
	}
	ln := listener.(*net.UnixListener)
	ln.SetUnlinkOnClose(false)
	owned, err := os.Lstat(s.cfg.Path)
	if err != nil {
		ln.Close()
		return err
	}
	if err := os.Chmod(s.cfg.Path, 0666); err != nil {
		ln.Close()
		removeOwnedSocket(s.cfg.Path, owned)
		return err
	}
	s.listener, s.owned = ln, owned
	s.ctx, s.cancel = context.WithCancel(parent)
	// This separately owned bounded terminal-evidence lifecycle drains handlers
	// after request cancellation; its cancel is joined below with the server.
	s.auditCtx, s.auditCancel = context.WithCancel(context.WithoutCancel(parent))
	s.started = true
	s.wg.Add(2)
	go s.accept()
	go func() { defer s.wg.Done(); <-s.ctx.Done(); s.shutdown() }()
	go func() { s.wg.Wait(); s.auditCancel(); removeOwnedSocket(s.cfg.Path, s.owned); close(s.done) }()
	return nil
}
func (s *SocketServer) shutdown() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	cancel, listener, started := s.cancel, s.listener, s.started
	conns := make([]*net.UnixConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if listener != nil {
		listener.Close()
	}
	for _, c := range conns {
		c.Close()
	}
	if !started {
		close(s.done)
	}
}
func (s *SocketServer) accept() {
	defer s.wg.Done()
	defer s.shutdown()
	for {
		c, err := s.listener.AcceptUnix()
		if err != nil {
			return
		}
		cred, err := runtimecontext.PeerCredentials(c)
		if err != nil || !s.reserve(c, cred.UID) {
			s.rejected.Add(1)
			c.Close()
			continue
		}
		go s.serve(c, cred, time.Now().Add(s.cfg.Timeout))
	}
}
func (s *SocketServer) serve(c *net.UnixConn, connection runtimecontext.Credentials, deadline time.Time) {
	defer s.finish(c)
	defer c.Close()
	audit := newNativeAudit(connection, s.engine.cfg.BootID)
	defer s.finishNativeAudit(audit)
	packetWritten, writeUncertain := false, false
	deny := func(code NativeAuditCode) { audit.failure(code); s.denied.Add(1); _, _ = c.Write([]byte{0}) }
	defer func() {
		if recover() != nil {
			audit.failure(NativeAuditPanic)
			s.failures.Add(1)
			if packetWritten || writeUncertain || audit.mayHaveWritten() {
				s.afterWrite.Add(1)
			} else {
				deny(NativeAuditPanic)
			}
		}
	}()
	_ = c.SetDeadline(deadline)
	ctx, cancel := context.WithDeadline(s.ctx, deadline)
	defer cancel()
	ctx = context.WithValue(ctx, nativeAuditContextKey{}, audit)
	audit.stage("initial_packet")
	if err := runtimecontext.EnableCredentials(c); err != nil {
		deny(NativeAuditOperationalFailure)
		return
	}
	raw, cred, err := runtimecontext.ReceivePacketBounded(c, requestPacketLimit)
	if err != nil {
		deny(NativeAuditOperationalFailure)
		return
	}
	audit.messagePeer(cred)
	if cred != connection {
		deny(NativeAuditPeerDenied)
		return
	}
	var open socketOpen
	if strictSocketJSON(raw, &open) != nil || (open.Version != 1 && !(open.Version == 3 && s.cfg.AllowReplicaV3)) {
		deny(NativeAuditProtocolDenied)
		return
	}
	audit.stage("live_peer")
	pin, err := s.observer.Pin(cred.PID, cred.UID)
	if err != nil {
		deny(NativeAuditIdentityDenied)
		return
	}
	defer pin.Close()
	if err := s.cfg.TaskProbe.Check(); err != nil {
		deny(NativeAuditOperationalFailure)
		return
	}
	watch, err := s.cfg.TaskProbe.Arm(ctx, cred.PID, pin.Peer().PinnedAtBootNS)
	if err != nil {
		deny(NativeAuditOperationalFailure)
		return
	}
	defer watch.Close()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		deny(NativeAuditOperationalFailure)
		return
	}
	challenge := hex.EncodeToString(nonce[:])
	protocolVersion := open.Version
	hello, _ := json.Marshal(socketChallenge{Version: protocolVersion, Challenge: challenge, MaxSecretBytes: MaxPlaintext})
	audit.stage("challenge")
	if _, err := c.Write(hello); err != nil {
		audit.failure(NativeAuditOperationalFailure)
		return
	}
	packetLimit := requestPacketLimit
	if protocolVersion == 3 {
		packetLimit = replicaRequestPacketLimit
	}
	raw, sender, err := runtimecontext.ReceivePacketBounded(c, packetLimit)
	if err != nil {
		deny(NativeAuditOperationalFailure)
		return
	}
	if sender != cred {
		audit.messagePeer(sender)
		deny(NativeAuditPeerDenied)
		return
	}
	if protocolVersion == 3 {
		var request socketReplicaRequest
		if strictReplicaSocketJSON(raw, &request) != nil || request.Version != 3 || request.Challenge != challenge || request.Approval.Grant.Version != 3 {
			deny(NativeAuditProtocolDenied)
			return
		}
		audit.stage("request")
		audit.requestedReplica(request.Approval)
		object, exists := s.catalog.objects[request.Approval.Grant.SecretID]
		if !exists {
			deny(NativeAuditPolicyDenied)
			return
		}
		audit.stage("kernel_identity")
		measurement, err := watch.Sample(ctx)
		now, clockErr := runtimecontext.BootNS()
		if err != nil || clockErr != nil || s.cfg.TaskProbe.Check() != nil || s.cfg.TaskProbe.BootID() != s.engine.cfg.BootID || measurement.PID != cred.PID || measurement.UID != cred.UID || measurement.CgroupID == 0 || measurement.StartBootNS == 0 || measurement.StartBootNS > measurement.EventBootNS || measurement.EventBootNS <= pin.Peer().PinnedAtBootNS || measurement.EventBootNS > now || now-measurement.EventBootNS > uint64(10*time.Second) {
			deny(NativeAuditOperationalFailure)
			return
		}
		event := model.NewEvent("ebpf.task_probe", model.SeverityInfo)
		event.PID, event.UID, event.CGroupID = measurement.PID, measurement.UID, measurement.CgroupID
		event.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: s.engine.cfg.BootID, StartBootNS: measurement.StartBootNS, EventBootNS: measurement.EventBootNS}
		s.engine.workloads.ObserveAndEnrich(&event)
		audit.stage("authorization")
		if s.CheckAudit(ctx) != nil {
			deny(NativeAuditEvidenceUnavailable)
			return
		}
		err = s.engine.ReleaseReplica(ctx, pin, request.Approval, &object, func(deliveryCtx context.Context, pt []byte, _ workloadidentity.ObservedReplicaProcess) error {
			markNativeAuditAuthorization(deliveryCtx)
			if err := s.cfg.TaskProbe.Check(); err != nil {
				return err
			}
			packet := make([]byte, len(pt)+1)
			packet[0] = 1
			copy(packet[1:], pt)
			defer clear(packet)
			n, err := writeAdmissionPacket(deliveryCtx, c, packet)
			if n > 0 && (err != nil || n != len(packet)) {
				writeUncertain = true
			}
			audit.writeResult(err == nil && n == len(packet), writeUncertain)
			if err != nil {
				return err
			}
			if n != len(packet) {
				return io.ErrShortWrite
			}
			packetWritten = true
			s.written.Add(1)
			return nil
		})
		if err != nil {
			audit.failure(NativeAuditOperationalFailure)
			if packetWritten || writeUncertain || audit.mayHaveWritten() {
				s.afterWrite.Add(1)
			} else {
				deny(NativeAuditOperationalFailure)
			}
		}
		return
	}
	var request socketRequest
	if strictSocketJSON(raw, &request) != nil || request.Version != 1 || request.Challenge != challenge {
		deny(NativeAuditProtocolDenied)
		return
	}
	audit.stage("request")
	audit.requested(request.Approval)
	object, exists := s.catalog.objects[request.Approval.Grant.Binding.SecretID]
	if !exists {
		deny(NativeAuditPolicyDenied)
		return
	}
	audit.stage("kernel_identity")
	measurement, err := watch.Sample(ctx)
	now, clockErr := runtimecontext.BootNS()
	if err != nil || clockErr != nil || s.cfg.TaskProbe.Check() != nil || s.cfg.TaskProbe.BootID() != s.engine.cfg.BootID || measurement.PID != cred.PID || measurement.UID != cred.UID || measurement.CgroupID == 0 || measurement.StartBootNS == 0 || measurement.StartBootNS > measurement.EventBootNS || measurement.EventBootNS <= pin.Peer().PinnedAtBootNS || measurement.EventBootNS > now || now-measurement.EventBootNS > uint64(10*time.Second) {
		deny(NativeAuditOperationalFailure)
		return
	}
	event := model.NewEvent("ebpf.task_probe", model.SeverityInfo)
	event.PID, event.UID, event.CGroupID = measurement.PID, measurement.UID, measurement.CgroupID
	event.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: s.engine.cfg.BootID, StartBootNS: measurement.StartBootNS, EventBootNS: measurement.EventBootNS}
	s.engine.workloads.ObserveAndEnrich(&event)
	audit.stage("authorization")
	if err := s.CheckAudit(ctx); err != nil {
		deny(NativeAuditEvidenceUnavailable)
		return
	}
	err = s.engine.Release(ctx, pin, request.Approval, &object, func(deliveryCtx context.Context, pt []byte) error {
		markNativeAuditAuthorization(deliveryCtx)
		if err := s.cfg.TaskProbe.Check(); err != nil {
			return err
		}
		packet := make([]byte, len(pt)+1)
		packet[0] = 1
		copy(packet[1:], pt)
		defer clear(packet)
		n, err := writeAdmissionPacket(deliveryCtx, c, packet)
		if n > 0 && (err != nil || n != len(packet)) {
			writeUncertain = true
		}
		audit.writeResult(err == nil && n == len(packet), writeUncertain)
		if err != nil {
			return err
		}
		if n != len(packet) {
			return io.ErrShortWrite
		}
		packetWritten = true
		s.written.Add(1)
		return nil
	})
	if err != nil {
		audit.failure(NativeAuditOperationalFailure)
		if packetWritten || writeUncertain || audit.mayHaveWritten() {
			s.afterWrite.Add(1)
		} else {
			deny(NativeAuditOperationalFailure)
		}
	}
}

// writeAdmissionPacket interrupts pending IO on authority withdrawal and joins
// its deadline callback before returning. This connection is single-use: its
// deadline is never restored for subsequent messages.
func writeAdmissionPacket(ctx context.Context, c *net.UnixConn, packet []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
	}()
	// Recheck synchronously rather than depending on AfterFunc scheduling.
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	markNativeAuditWriteAttempt(ctx)
	return c.Write(packet)
}
