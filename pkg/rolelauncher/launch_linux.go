//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func validateConfig(cfg Config) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("protected role launcher requires root authority")
	}
	if cfg.Timeout < 100*time.Millisecond || cfg.Timeout > 10*time.Second || cfg.Approve == nil || cfg.Activate == nil || cfg.Probe == nil {
		return fmt.Errorf("bounded launch and independent approval/activation dependencies required")
	}
	if cfg.EgressPolicyBinary == "" {
		if cfg.PrepareEgress != nil || cfg.ReleaseEgress != nil {
			return fmt.Errorf("egress callbacks require an explicit signed policy binary")
		}
	} else if len(cfg.EgressPolicyBinary) > 4096 || strings.TrimSpace(cfg.EgressPolicyBinary) != cfg.EgressPolicyBinary || strings.ContainsAny(cfg.EgressPolicyBinary, "\x00\r\n") || cfg.PrepareEgress == nil || cfg.ReleaseEgress == nil {
		return fmt.Errorf("bounded signed egress policy and paired prearm/release callbacks required")
	}
	v := reflect.ValueOf(cfg.Probe)
	if v.Kind() == reflect.Pointer && v.IsNil() {
		return fmt.Errorf("kernel task probe unavailable")
	}
	if err := secretrelease.VerifyConfinementRoleFloor(cfg.Floor, cfg.PolicyKeys, time.Now().UTC()); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, keys := range []map[string]ed25519.PublicKey{cfg.PolicyKeys, cfg.BindingKeys, cfg.LauncherKeys} {
		if len(keys) == 0 || len(keys) > 64 {
			return fmt.Errorf("bounded separate launch authority sets required")
		}
		for name, key := range keys {
			if name == "" || len(name) > 128 || len(key) != ed25519.PublicKeySize || seen[string(key)] {
				return fmt.Errorf("distinct launch authority keys required")
			}
			seen[string(key)] = true
		}
	}
	launcher, ok := cfg.LauncherKeys[cfg.Floor.Floor.LauncherSigner]
	if !ok {
		return fmt.Errorf("approved launcher signer is not provisioned")
	}
	if cfg.WorkloadPolicy.Version != 1 || len(cfg.WorkloadPolicy.Signers) == 0 || len(cfg.WorkloadPolicy.Signers) > 64 {
		return fmt.Errorf("independent workload authority required")
	}
	groupAuthorized := false
	for _, grant := range cfg.WorkloadPolicy.Signers {
		if len(grant.PublicKey) != ed25519.PublicKeySize || string(grant.PublicKey) == string(launcher) || len(grant.Floors) == 0 || len(grant.Floors) > 512 {
			return fmt.Errorf("workload authority must be bounded and separate from launcher")
		}
		for _, floor := range grant.Floors {
			if len(floor.CgroupIDs) == 0 || len(floor.CgroupIDs) > 512 {
				return fmt.Errorf("bounded explicit workload cgroup authority required")
			}
			if floor.Scope == cfg.Floor.Floor.Role.Scope && floor.BootID == cfg.Floor.Floor.Role.BootID {
				for _, id := range floor.CgroupIDs {
					groupAuthorized = groupAuthorized || id == cfg.CgroupID
				}
			}
		}
	}
	if !groupAuthorized {
		return fmt.Errorf("launch group lacks independently provisioned workload scope authority")
	}
	for _, path := range []string{cfg.HelperPath, cfg.ExecutablePath, cfg.LauncherPrivateKeyPath, cfg.CgroupPath, cfg.ReceiptDirectory} {
		if !cleanPath(path) {
			return fmt.Errorf("explicit protected launch paths required")
		}
	}
	if !cfg.ExclusiveCgroup || cfg.CgroupID == 0 || cfg.Probe.BootID() != cfg.Floor.Floor.Role.BootID {
		return fmt.Errorf("exclusive group and current independent kernel task source required")
	}
	if cfg.HostNamespaces.PID == 0 || cfg.HostNamespaces.Cgroup == 0 || cfg.HostNamespaces.User == 0 || cfg.HostNamespaces.Mount == 0 {
		return fmt.Errorf("independent host namespace expectations required")
	}
	if len(cfg.Argv) == 0 || len(cfg.Argv) > 64 || len(cfg.Env) > 16 {
		return fmt.Errorf("bounded explicit argv/environment required")
	}
	total := 0
	for _, values := range [][]string{cfg.Argv, cfg.Env} {
		for _, s := range values {
			total += len(s)
			if !utf8.ValidString(s) || len(s) > 4096 || strings.ContainsRune(s, 0) || total > 12<<10 {
				return fmt.Errorf("launch argv/environment exceeds budget")
			}
		}
	}
	hc := HelperConfig{Version: HelperProtocolVersion, Nonce: strings.Repeat("0", 64), ParentPID: uint32(os.Getpid()), ParentUID: 0, UID: cfg.Floor.Floor.Role.UID, GID: cfg.Floor.Floor.Role.GID, CgroupID: cfg.CgroupID, Profile: cfg.Floor.Floor.Profile, ExecutableSHA256: cfg.Floor.Floor.AppSHA256, Argv: cfg.Argv, Env: cfg.Env, TimeoutMS: uint32(cfg.Timeout / time.Millisecond)}
	if err := validateHelperConfig(hc, &unix.Ucred{Pid: int32(os.Getpid()), Uid: 0}); err != nil {
		return err
	}
	if raw, err := json.Marshal(hc); err != nil || len(raw) > HelperPacketLimit {
		return fmt.Errorf("helper configuration exceeds packet budget")
	}
	return cfg.Probe.Check()
}

// Launch starts the actual fixed helper and verifies the running image before
// publishing a signed receipt. Failure kills/joins the exact child and declared
// exclusive group. Approval and activation callbacks are trusted bounded control
// integrations, never application-provided runtime hooks. Kernel-backed Probe is
// required in production; this package cannot attest an injected Go interface.
func Launch(parent context.Context, cfg Config) (result *Process, err error) {
	if parent == nil {
		return nil, fmt.Errorf("launch context required")
	}
	if err = parent.Err(); err != nil {
		return nil, err
	}
	if err = validateConfig(cfg); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, cfg.Timeout)
	defer cancel()
	// Snapshot the signed/public authority inputs before asynchronous work.
	bundle := struct {
		Floor                                 secretrelease.SignedConfinementRoleFloor
		PolicyKeys, BindingKeys, LauncherKeys map[string]ed25519.PublicKey
		WorkloadPolicy                        workloadidentity.Policy
	}{cfg.Floor, cfg.PolicyKeys, cfg.BindingKeys, cfg.LauncherKeys, cfg.WorkloadPolicy}
	raw, err := json.Marshal(bundle)
	if err != nil || len(raw) > 1<<20 {
		return nil, fmt.Errorf("launch authority snapshot exceeds budget")
	}
	bundle.Floor = secretrelease.SignedConfinementRoleFloor{}
	bundle.PolicyKeys, bundle.BindingKeys, bundle.LauncherKeys = nil, nil, nil
	bundle.WorkloadPolicy = workloadidentity.Policy{}
	if err = json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}
	cfg.Floor, cfg.PolicyKeys, cfg.BindingKeys, cfg.LauncherKeys, cfg.WorkloadPolicy = bundle.Floor, bundle.PolicyKeys, bundle.BindingKeys, bundle.LauncherKeys, bundle.WorkloadPolicy
	cfg.Argv = append([]string(nil), cfg.Argv...)
	cfg.Env = append([]string(nil), cfg.Env...)
	helper, hraw, err := checkedArtifact(cfg.HelperPath, artifactLimit, false)
	if err != nil {
		return nil, err
	}
	defer helper.Close()
	if err = checkStaticImage(helper, hraw, cfg.Floor.Floor.HelperSHA256); err != nil {
		return nil, err
	}
	app, araw, err := checkedArtifact(cfg.ExecutablePath, artifactLimit, false)
	if err != nil {
		return nil, err
	}
	defer app.Close()
	if err = checkStaticImage(app, araw, cfg.Floor.Floor.AppSHA256); err != nil {
		return nil, err
	}
	key, err := loadLauncherKey(cfg.LauncherPrivateKeyPath, cfg.LauncherKeys[cfg.Floor.Floor.LauncherSigner])
	if err != nil {
		return nil, err
	}
	defer clear(key)
	receipts, err := checkedDirectory(cfg.ReceiptDirectory, true)
	if err != nil {
		return nil, err
	}
	defer receipts.Close()
	group, err := openLaunchGroup(cfg.CgroupPath, cfg.CgroupID, cfg.ExclusiveCgroup)
	if err != nil {
		return nil, err
	}
	groupOwned := true
	defer func() {
		if groupOwned {
			group.Close()
		}
	}()
	var egressReceipt *egressguard.WorkloadPolicyReceipt
	egressTransferred := false
	if cfg.EgressPolicyBinary != "" {
		floorDigest := secretrelease.ConfinementRoleFloorDigest(cfg.Floor.Floor)
		receipt, prepareErr := cfg.PrepareEgress(ctx, cfg.EgressPolicyBinary, floorDigest, cfg.CgroupID)
		if prepareErr != nil {
			return nil, fmt.Errorf("prearm signed workload egress policy: %w", prepareErr)
		}
		if !receipt.Verified() || receipt.Binary != cfg.EgressPolicyBinary || receipt.FloorDigest != floorDigest || receipt.CGroupID != cfg.CgroupID || !exactHex(receipt.PolicySHA256, 64) {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), cfg.Timeout)
			cleanupErr := cfg.ReleaseEgress(cleanupCtx, receipt)
			cleanupCancel()
			return nil, errors.Join(fmt.Errorf("daemon returned a mismatched or unverified egress admission receipt"), cleanupErr)
		}
		egressReceipt = &receipt
		defer func() {
			if egressTransferred {
				return
			}
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), cfg.Timeout)
			cleanupErr := cfg.ReleaseEgress(cleanupCtx, *egressReceipt)
			cleanupCancel()
			err = errors.Join(err, cleanupErr)
		}()
	}
	observer, err := secretrelease.NewPeerObserver(cfg.HostNamespaces)
	if err != nil {
		return nil, err
	}
	defer observer.Close()
	boot, ready := observer.NativeHealth()
	if !ready || boot != cfg.Floor.Floor.Role.BootID {
		return nil, fmt.Errorf("host observation boot differs from independent approval")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parentFile, childFile := os.NewFile(uintptr(pair[0]), "launcher parent control"), os.NewFile(uintptr(pair[1]), "launcher child control")
	defer parentFile.Close()
	defer childFile.Close()
	if err = unix.SetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		return nil, err
	}
	connection, err := net.FileConn(parentFile)
	if err != nil {
		return nil, err
	}
	control, ok := connection.(*net.UnixConn)
	if !ok {
		connection.Close()
		return nil, fmt.Errorf("packet control socket required")
	}
	defer control.Close()
	errorRead, errorWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer errorRead.Close()
	defer errorWrite.Close()
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer null.Close()
	cmd := exec.Command("/proc/self/fd/" + strconv.Itoa(HelperImageFD))
	cmd.Args = []string{"xhelix-launch-helper"}
	cmd.Env = []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = cfg.Stdin, cfg.Stdout, cfg.Stderr
	if cmd.Stdin == nil {
		cmd.Stdin = null
	}
	if cmd.Stdout == nil {
		cmd.Stdout = null
	}
	if cmd.Stderr == nil {
		cmd.Stderr = null
	}
	cmd.ExtraFiles = []*os.File{childFile, errorWrite, app, group, helper}
	pidfd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(group.Fd()), PidFD: &pidfd, Pdeathsig: syscall.SIGKILL}
	if err = cmd.Start(); err != nil {
		return nil, fmt.Errorf("protected helper spawn: %w", err)
	}
	childFile.Close()
	errorWrite.Close()
	process := &Process{watchdogPIDfd: -1, PID: uint32(cmd.Process.Pid), cmd: cmd, pidfd: pidfd, group: group, done: make(chan struct{}), closeLock: make(chan struct{}, 1)}
	groupOwned = false
	if egressReceipt != nil {
		frozenReceipt := *egressReceipt
		process.releaseEgress = func(releaseCtx context.Context) error { return cfg.ReleaseEgress(releaseCtx, frozenReceipt) }
		egressTransferred = true
	}
	go func() { process.waitErr = cmd.Wait(); close(process.done) }()
	defer func() {
		if err != nil {
			cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			cleanupErr := process.Close(cleanup)
			err = errors.Join(err, cleanupErr)
			if cleanupErr != nil && !process.closed.Load() {
				result = process
			}
		}
	}()
	if pidfd < 0 {
		return nil, fmt.Errorf("kernel pidfd child custody unavailable")
	}
	deadline, _ := ctx.Deadline()
	control.SetDeadline(deadline)
	stopControl := context.AfterFunc(ctx, func() { _ = control.SetDeadline(time.Now()) })
	defer stopControl()
	if err = receiveHelper(control, process.PID, 0, "", "hello"); err != nil {
		return nil, consumeHelperFailure(ctx, errorRead)
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	session := hex.EncodeToString(nonce[:])
	floor := cfg.Floor.Floor
	config := HelperConfig{Version: HelperProtocolVersion, Nonce: session, ParentPID: uint32(os.Getpid()), ParentUID: 0, UID: floor.Role.UID, GID: floor.Role.GID, CgroupID: cfg.CgroupID, Profile: floor.Profile, ExecutableSHA256: floor.AppSHA256, Argv: cfg.Argv, Env: cfg.Env, TimeoutMS: uint32(cfg.Timeout / time.Millisecond)}
	if err = sendControl(control, config); err != nil {
		return nil, consumeHelperFailure(ctx, errorRead)
	}
	if err = receiveHelper(control, process.PID, floor.Role.UID, session, "prepared"); err != nil {
		return nil, consumeHelperFailure(ctx, errorRead)
	}
	if err = cgroupContainsOnlyLeader(group, process.PID); err != nil {
		return nil, err
	}
	pin, err := observer.Pin(process.PID, floor.Role.UID)
	if err != nil {
		return nil, err
	}
	defer pin.Close()
	parked, err := pin.Snapshot()
	if err != nil || parked.CgroupID != cfg.CgroupID {
		return nil, fmt.Errorf("parked helper lacks exact hardened group identity")
	}
	// Challenge the parked helper only after the measurement target is armed.
	after, err := runtimecontext.BootNS()
	if err != nil {
		return nil, err
	}
	watch, err := cfg.Probe.Arm(ctx, process.PID, after)
	if err != nil {
		return nil, err
	}
	defer watch.Close()
	if err = sendControl(control, HelperPacket{Version: HelperProtocolVersion, Nonce: session, Stage: "measure"}); err != nil {
		return nil, consumeHelperFailure(ctx, errorRead)
	}
	if err = receiveHelper(control, process.PID, floor.Role.UID, session, "measured"); err != nil {
		return nil, consumeHelperFailure(ctx, errorRead)
	}
	sample, err := watch.Sample(ctx)
	if err != nil {
		return nil, err
	}
	if err = validateMeasurement(sample, process.PID, floor.Role.UID, cfg.CgroupID, 0, after); err != nil {
		return nil, err
	}
	request := ApprovalRequest{Floor: cfg.Floor, Process: workloadidentity.ProcessRef{PID: process.PID, StartBootNS: sample.StartBootNS, CgroupID: sample.CgroupID}, StartTicks: parked.StartTicks, SessionNonce: session, EgressPolicy: cloneEgressReceipt(egressReceipt)}
	approval, err := cfg.Approve(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("independent launch approval: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	approval.EgressPolicy = cloneEgressReceipt(egressReceipt)
	request.EgressPolicy = cloneEgressReceipt(egressReceipt)
	approvalRaw, err := json.Marshal(approval)
	if err != nil || len(approvalRaw) > 64<<10 {
		return nil, fmt.Errorf("bounded independent launch approval required")
	}
	var frozenApproval Approval
	if err = json.Unmarshal(approvalRaw, &frozenApproval); err != nil {
		return nil, err
	}
	approval = frozenApproval
	if err = validateApproval(cfg, request, approval, time.Now().UTC()); err != nil {
		return nil, err
	}
	// Activate only independently signed intent/binding, before application exec.
	if err = cfg.Activate(ctx, approval); err != nil {
		return nil, fmt.Errorf("independent launch activation: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = cgroupContainsOnlyLeader(group, process.PID); err != nil {
		return nil, err
	}
	if err = secretrelease.VerifyConfinementRoleFloor(cfg.Floor, cfg.PolicyKeys, time.Now().UTC()); err != nil {
		return nil, err
	}
	if err = validateApproval(cfg, request, approval, time.Now().UTC()); err != nil {
		return nil, err
	}
	if err = startWatchdog(ctx, process, helper, session, cfg.Timeout); err != nil {
		return nil, fmt.Errorf("independent parent-death watchdog: %w", err)
	}
	if exited, e := pidfdExited(process.watchdogPIDfd); e != nil || exited {
		return nil, fmt.Errorf("independent watchdog unavailable before application exec")
	}
	if err = sendControl(control, HelperPacket{Version: HelperProtocolVersion, Nonce: session, Stage: "exec"}); err != nil {
		return nil, consumeHelperFailure(ctx, errorRead)
	}
	if err = awaitExecHint(ctx, errorRead); err != nil {
		return nil, err
	}
	evidence, err := measureExecuted(ctx, cfg, process, app, pin, request)
	if err != nil {
		return nil, err
	}
	if err = secretrelease.VerifyConfinementRoleFloor(cfg.Floor, cfg.PolicyKeys, time.Now().UTC()); err != nil {
		return nil, err
	}
	if err = validateApproval(cfg, request, approval, time.Now().UTC()); err != nil {
		return nil, err
	}
	parentFD, e := unix.PidfdOpen(os.Getpid(), 0)
	if e != nil {
		return nil, e
	}
	defer unix.Close(parentFD)
	evidence.ParentProcess, evidence.ParentStartTicks, err = measureSupervisor(ctx, cfg, uint32(os.Getpid()), parentFD, false)
	if err != nil {
		return nil, fmt.Errorf("parent kernel supervision identity: %w", err)
	}
	evidence.WatchdogProcess, evidence.WatchdogStartTicks, err = measureSupervisor(ctx, cfg, process.watchdogPID, process.watchdogPIDfd, true)
	if err != nil {
		return nil, fmt.Errorf("watchdog kernel supervision identity: %w", err)
	}
	evidence.WatchdogExeDevice, evidence.WatchdogExeInode, err = watchdogImage(helper, process.watchdogPID, floor.HelperSHA256)
	if err != nil {
		return nil, err
	}
	if evidence.ParentProcess.PID == evidence.WatchdogProcess.PID || evidence.ParentProcess.PID == process.PID || evidence.WatchdogProcess.PID == process.PID {
		return nil, fmt.Errorf("distinct supervisor and application lifetimes required")
	}
	if err = secretrelease.VerifyConfinementRoleFloor(cfg.Floor, cfg.PolicyKeys, time.Now().UTC()); err != nil {
		return nil, err
	}
	if err = validateApproval(cfg, request, approval, time.Now().UTC()); err != nil {
		return nil, err
	}
	if err = cfg.Probe.Check(); err != nil {
		return nil, err
	}
	expiry := floor.ExpiresAt
	for _, v := range []time.Time{approval.Binding.Approval.ExpiresAt, approval.Manifest.Manifest.ExpiresAt} {
		if v.Before(expiry) {
			expiry = v
		}
	}
	launch := secretrelease.ConfinementLaunch{Version: 2, Binding: approval.Binding.Approval.Binding, Process: request.Process, StartTicks: request.StartTicks, PolicyDigest: secretrelease.ConfinementRoleFloorDigest(floor), Method: secretrelease.ConfinementMeasuredLaunchMethod, IssuedAt: time.Now().UTC(), ExpiresAt: expiry, Evidence: evidence}
	evidence.FloorDigest = secretrelease.ConfinementRoleFloorDigest(floor)
	evidence.BindingDigest = secretrelease.ConfinementBindingDigest(approval.Binding)
	evidence.SessionNonce = session
	evidence.HelperSHA256 = floor.HelperSHA256
	evidence.AppSHA256 = floor.AppSHA256
	signed, err := secretrelease.SignConfinementLaunch(launch, floor.LauncherSigner, key)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	// Final readback immediately precedes publication; the signed inherited
	// profile contract, not polling, covers all threads and prevents transitions.
	if _, err = inspectExecuted(ctx, cfg, process, app, pin, request); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if !time.Now().UTC().Before(signed.Launch.ExpiresAt) {
		return nil, fmt.Errorf("launch approval expired before receipt publication")
	}
	if exited, e := pidfdExited(process.watchdogPIDfd); e != nil || exited {
		return nil, fmt.Errorf("independent watchdog unavailable before receipt publication")
	}
	if err = publishReceipt(receipts, request.Process, signed); err != nil {
		return nil, err
	}
	process.Receipt = signed
	process.startSupervisionMonitor()
	return process, nil
}
func validateMeasurement(s taskprobe.Snapshot, pid, uid uint32, cgroup, birth, after uint64) error {
	if s.PID != pid || s.UID != uid || s.CgroupID != cgroup || s.StartBootNS == 0 || birth != 0 && s.StartBootNS != birth || s.EventBootNS < after || s.EventBootNS < s.StartBootNS {
		return fmt.Errorf("kernel launch measurement does not match exact lifetime")
	}
	return nil
}
func sendControl(c *net.UnixConn, v any) error {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > HelperPacketLimit {
		return fmt.Errorf("bounded helper control packet required")
	}
	n, err := c.Write(raw)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	return nil
}
func receiveHelper(c *net.UnixConn, pid, uid uint32, nonce, stage string) error {
	raw, credential, err := runtimecontext.ReceivePacket(c)
	if err != nil {
		return err
	}
	if len(raw) > HelperPacketLimit || credential.PID != pid || credential.UID != uid {
		return fmt.Errorf("helper packet credential mismatch")
	}
	var packet HelperPacket
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err = d.Decode(&packet); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF || packet.Version != HelperProtocolVersion || packet.Nonce != nonce || packet.Stage != stage || packet.Error != "" || packet.FailureStage != "" || packet.Errno != 0 {
		return fmt.Errorf("helper protocol stage mismatch")
	}
	canonical, _ := json.Marshal(packet)
	if string(canonical) != string(raw) {
		return fmt.Errorf("noncanonical helper packet")
	}
	return nil
}
func awaitExecHint(ctx context.Context, f *os.File) error {
	deadline, _ := ctx.Deadline()
	if err := f.SetReadDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = f.SetReadDeadline(time.Now()) })
	defer stop()
	raw, err := io.ReadAll(io.LimitReader(f, HelperFailureLimit+1))
	if len(raw) != 0 {
		return decodeHelperFailure(raw)
	}
	if err != nil {
		return consumeHelperFailure(ctx, f)
	}
	return ctx.Err()
}
