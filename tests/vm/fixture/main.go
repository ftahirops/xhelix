//go:build linux && xhelix_vm

// Guest-only fixture authority/controller. Ephemeral keys deliberately share a
// test trust domain; this is not production independent-key-custody evidence.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/releasehealth"
	"github.com/xhelix/xhelix/pkg/rolelauncher"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

const base = "/etc/xhelix-vm"
const api = "/run/mgmt/xhelix.sock"
const machine = "1234567890abcdef1234567890abcdef"

type fixture struct {
	Floor                                 secretrelease.SignedConfinementRoleFloor
	PolicyKeys, BindingKeys, LauncherKeys map[string]ed25519.PublicKey
	Workload                              workloadidentity.Policy
	Namespaces                            secretrelease.HostNamespaces
	Cgroups                               []string
	CgroupIDs                             []uint64
	ObjectHash, ProbeHash                 string
}
type daemonStatus struct {
	Closing, Closed bool
	Authority       nativecontrol.Status
	Health          releasehealth.Status
	Socket          secretrelease.SocketStats
}
type durableReply struct {
	Enabled bool                  `json:"enabled"`
	Stats   alert.DurableStats    `json:"stats"`
	Records []alert.DurableRecord `json:"records"`
}
type parentReply struct {
	Stage               string `json:"stage"`
	AppPID, WatchdogPID uint32
	Receipt             secretrelease.SignedConfinementLaunch
	Error               string         `json:"error,omitempty"`
	Result              map[string]any `json:"result,omitempty"`
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func write(path string, v any) {
	raw, e := json.Marshal(v)
	must(e)
	must(os.WriteFile(path, raw, 0600))
}
func read(path string, v any) { raw, e := os.ReadFile(path); must(e); must(json.Unmarshal(raw, v)) }
func sha(path string) string {
	raw, e := os.ReadFile(path)
	must(e)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func key() ed25519.PrivateKey                    { _, k, e := ed25519.GenerateKey(rand.Reader); must(e); return k }
func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
func rpc(ctx context.Context, method string, request, out any) error {
	c, e := localapi.DialContext(ctx, api)
	if e != nil {
		return e
	}
	defer c.Close()
	return c.CallContext(ctx, method, request, out)
}
func namespaces() secretrelease.HostNamespaces {
	get := func(n string) uint64 { var st unix.Stat_t; must(unix.Stat("/proc/self/ns/"+n, &st)); return st.Ino }
	return secretrelease.HostNamespaces{PID: get("pid"), User: get("user"), Cgroup: get("cgroup"), Mount: get("mnt")}
}
func provision() (fixture, map[string]ed25519.PrivateKey) {
	for _, p := range []string{base, "/var/lib/xhelix-vm", "/var/lib/xhelix-vm/baseline", "/var/lib/native-authority", "/var/lib/native-bindings", "/var/lib/native-receipts", "/var/log/xhelix-vm", "/run/mgmt", "/run/fixture"} {
		must(os.MkdirAll(p, 0700))
		must(os.Chmod(p, 0700))
	}
	must(os.MkdirAll("/run/native", 0755))
	must(os.WriteFile("/etc/machine-id", []byte(machine+"\n"), 0444))
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	must(e)
	node := "machine:" + machine
	bootID := strings.TrimSpace(string(boot))
	keys := map[string]ed25519.PrivateKey{}
	for _, name := range []string{"policy", "deployer", "binding", "launcher", "grant", "owner", "recovery"} {
		keys[name] = key()
	}
	f := fixture{Namespaces: namespaces(), PolicyKeys: map[string]ed25519.PublicKey{"policy": pub(keys["policy"])}, BindingKeys: map[string]ed25519.PublicKey{"binding": pub(keys["binding"])}, LauncherKeys: map[string]ed25519.PublicKey{"launcher": pub(keys["launcher"])}, ProbeHash: sha("/usr/lib/xhelix/xhelix-taskprobe.o")}
	for _, name := range []string{"role-one", "role-two", "role-three"} {
		path := "/sys/fs/cgroup/" + name
		must(os.Mkdir(path, 0755))
		var st unix.Stat_t
		must(unix.Stat(path, &st))
		f.Cgroups = append(f.Cgroups, path)
		f.CgroupIDs = append(f.CgroupIDs, st.Ino)
	}
	scope := workloadidentity.Scope{Organization: "fixture-org", Tenant: "fixture-tenant", Application: "fixture-app", Role: "reader"}
	now := time.Now().UTC()
	role := secretrelease.ConfinementRole{NodeID: node, BootID: bootID, Scope: scope, Generation: 1, DeploymentDigest: "sha256:" + sha("/usr/local/bin/vm-role-app"), UID: 10001, GID: 10001}
	var profileDir string
	entries, e := os.ReadDir("/sys/kernel/security/apparmor/policy/profiles")
	must(e)
	for _, entry := range entries {
		raw, e := os.ReadFile("/sys/kernel/security/apparmor/policy/profiles/" + entry.Name() + "/name")
		if e == nil && strings.TrimSpace(string(raw)) == "xhelix_vm_role" {
			profileDir = entry.Name()
		}
	}
	if profileDir == "" {
		panic("loaded controlled VM role profile absent")
	}
	hash, e := os.ReadFile("/sys/kernel/security/apparmor/policy/profiles/" + profileDir + "/sha256")
	must(e)
	// Fixture-only policy approval is based on this harness's fixed, reviewed
	// profile source loaded before lock; arbitrary observed app behavior grants nothing.
	f.Floor, e = secretrelease.SignConfinementRoleFloor(secretrelease.ConfinementRoleFloor{Role: role, Profile: "xhelix_vm_role", ProfileDirectory: profileDir, KernelSHA256: strings.TrimSpace(string(hash)), Contract: secretrelease.AppArmorInheritanceContract, HelperSHA256: sha("/usr/local/bin/xhelix-launch-helper"), AppSHA256: sha("/usr/local/bin/vm-role-app"), LauncherSigner: "launcher", IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour)}, "policy", keys["policy"])
	must(e)
	f.Workload = workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {PublicKey: pub(keys["deployer"]), Floors: []workloadidentity.Floor{{Scope: scope, BootID: bootID, CgroupIDs: f.CgroupIDs}}}}}
	write(base+"/workload.json", f.Workload)
	must(os.WriteFile(base+"/launcher.key", []byte(base64.StdEncoding.EncodeToString(keys["launcher"])), 0600))
	master := make([]byte, 32)
	_, e = rand.Read(master)
	must(e)
	must(os.WriteFile(base+"/master.key", master, 0600))
	sealer, e := credbroker.NewAESGCMSealer(master, "vm-native")
	must(e)
	clear(master)
	object, e := credbroker.NewBroker(sealer, 8).Seal(bytes.Repeat([]byte{0x5a}, 64<<10), credbroker.Meta{Class: credbroker.ClassCredentials, Purpose: "vm-query", Issuer: "guest-fixture"})
	must(e)
	f.ObjectHash, e = secretrelease.ObjectHash(object)
	must(e)
	write(base+"/catalog.json", map[string]any{"version": 1, "objects": map[string]any{"db/reader": map[string]any{"meta": object.Meta, "ciphertext": object.Ciphertext}}})
	write(base+"/authority.json", nativecontrol.Config{Directory: "/var/lib/native-authority", Target: node, BootID: bootID, OwnershipKeys: map[string]nativecontrol.OwnershipAuthority{"owner": {PublicKey: pub(keys["owner"]), Resources: []string{"db/reader"}, Controllers: []string{"xhelix"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"recovery": pub(keys["recovery"])}})
	write(base+"/grants.json", secretrelease.Policy{Version: 2, Authorities: map[string]secretrelease.Authority{"grant": {PublicKey: pub(keys["grant"]), RoleFloors: []secretrelease.RoleBindingFloor{{FloorDigest: secretrelease.ConfinementRoleFloorDigest(f.Floor.Floor), SecretID: "db/reader", Purpose: "vm-query", ObjectHash: f.ObjectHash}}}}})
	write(base+"/confinement.json", secretrelease.AppArmorConfinementConfig{NodeID: node, BootID: bootID, HostNamespaces: f.Namespaces, ReceiptDirectory: "/var/lib/native-receipts", BindingStoreDirectory: "/var/lib/native-bindings", PolicyKeys: f.PolicyKeys, LauncherKeys: f.LauncherKeys, BindingKeys: f.BindingKeys, RoleFloors: []secretrelease.SignedConfinementRoleFloor{f.Floor}})
	write(base+"/bootstrap.json", map[string]any{"version": 1, "node_id": node, "boot_id": bootID, "controller": "xhelix", "instance": strings.Repeat("a", 32), "host_namespaces": map[string]uint64{"pid": f.Namespaces.PID, "user": f.Namespaces.User, "mount": f.Namespaces.Mount, "cgroup": f.Namespaces.Cgroup}, "task_probe": map[string]string{"object_path": "/usr/lib/xhelix/xhelix-taskprobe.o", "object_sha256": f.ProbeHash}, "authority_policy_path": base + "/authority.json", "grant_policy_path": base + "/grants.json", "catalog_path": base + "/catalog.json", "master_key_path": base + "/master.key", "sealer_key_id": "vm-native", "confinement_policy_path": base + "/confinement.json", "socket": map[string]any{"path": "/run/native/secret.sock", "timeout_ms": 5000, "max_connections": 8, "per_uid": 4}})
	cfg := config.Default()
	cfg.Preset = "vm-fixture"
	cfg.Agent.StateDir = "/var/lib/xhelix-vm"
	cfg.Agent.LogDir = "/var/log/xhelix-vm"
	cfg.Agent.PIDFile = "/run/mgmt/xhelix.pid"
	cfg.Storage.Hot.Path = "/var/lib/xhelix-vm/hot.db"
	cfg.Sensors = config.SensorsConfig{}
	cfg.SNICheck.Enabled = false
	cfg.EgressLedger.Enabled = false
	cfg.SafetyNet.Enabled = false
	cfg.TelemetryHealth.Enabled = false
	cfg.Baseline.Enabled = true
	cfg.Baseline.StoreDir = "/var/lib/xhelix-vm/baseline"
	cfg.Baseline.Scoring.Enabled = false
	cfg.NativeRelease = config.NativeReleaseConfig{Enabled: true, PolicyPath: base + "/bootstrap.json"}
	cfg.WorkloadIdentity = config.WorkloadIdentityConfig{Enabled: true, TrustPolicyPath: base + "/workload.json", StorePath: "/var/lib/xhelix-vm/workload.json"}
	yamlData, e := yaml.Marshal(cfg)
	must(e)
	must(os.WriteFile(base+"/daemon.yaml", yamlData, 0600))
	write(base+"/public.json", f)
	return f, keys
}
func parent() {
	var f fixture
	read(base+"/public.json", &f)
	index := 0
	orphan := len(os.Args) > 2 && os.Args[2] == "orphan"
	if len(os.Args) > 2 && os.Args[2] == "two" {
		index = 1
	}
	if orphan {
		index = 2
	}
	driver, e := taskprobe.Open(context.Background(), taskprobe.Config{ObjectPath: "/usr/lib/xhelix/xhelix-taskprobe.o", ObjectSHA256: f.ProbeHash, BootID: f.Floor.Floor.Role.BootID})
	must(e)
	defer driver.Close()
	var inR, inW, outR, outW *os.File
	var lines chan map[string]any
	if orphan {
		// Test-only external pipe ends: parent never reads app output or
		// forwards grants in this mode. Production Launch stdio is unchanged.
		inR = os.NewFile(3, "controller-owned-app-input")
		outW = os.NewFile(4, "controller-owned-app-output")
		defer inR.Close()
		defer outW.Close()
	} else {
		inR, inW, e = os.Pipe()
		must(e)
		defer inW.Close()
		defer inR.Close()
		outR, outW, e = os.Pipe()
		must(e)
		defer outR.Close()
		defer outW.Close()
		lines = make(chan map[string]any, 8)
		go func() {
			scan := bufio.NewScanner(outR)
			scan.Buffer(make([]byte, 1024), 16<<10)
			for scan.Scan() {
				var line map[string]any
				if json.Unmarshal(scan.Bytes(), &line) == nil {
					lines <- line
				} else {
					diagnostic := scan.Bytes()
					if len(diagnostic) > 512 {
						diagnostic = diagnostic[:512]
					}
					fmt.Fprintf(os.Stderr, "VM_CHILD_DIAGNOSTIC=%s\n", diagnostic)
				}
			}
			close(lines)
		}()

	}
	activate, e := rolelauncher.NewDaemonActivator(rolelauncher.DaemonActivatorConfig{SocketPath: api, Timeout: 10 * time.Second})
	must(e)
	cfg := rolelauncher.Config{Floor: f.Floor, PolicyKeys: f.PolicyKeys, BindingKeys: f.BindingKeys, LauncherKeys: f.LauncherKeys, WorkloadPolicy: f.Workload, HostNamespaces: f.Namespaces, HelperPath: "/usr/local/bin/xhelix-launch-helper", ExecutablePath: "/usr/local/bin/vm-role-app", LauncherPrivateKeyPath: base + "/launcher.key", CgroupPath: f.Cgroups[index], CgroupID: f.CgroupIDs[index], ExclusiveCgroup: true, ReceiptDirectory: "/var/lib/native-receipts", Argv: []string{"vm-role-app"}, Timeout: 10 * time.Second, Probe: driver, Activate: func(ctx context.Context, a rolelauncher.Approval) error {
		fmt.Fprintln(os.Stderr, "VM_PARENT_STAGE=daemon-activation")
		return activate(ctx, a)
	}, Stdin: inR, Stdout: outW, Stderr: outW}
	cfg.Approve = func(ctx context.Context, req rolelauncher.ApprovalRequest) (rolelauncher.Approval, error) {
		fmt.Fprintln(os.Stderr, "VM_PARENT_STAGE=independent-approval")
		c, e := localapi.DialContext(ctx, "/run/fixture/approval.sock")
		if e != nil {
			return rolelauncher.Approval{}, e
		}
		defer c.Close()
		var answer rolelauncher.Approval
		e = c.CallContext(ctx, "approve", req, &answer)
		return answer, e
	}
	process, e := rolelauncher.Launch(context.Background(), cfg)
	if e != nil {
		json.NewEncoder(os.Stdout).Encode(parentReply{Stage: "error", Error: e.Error()})
		os.Exit(1)
	}
	defer process.Close(context.Background())
	enc := json.NewEncoder(os.Stdout)
	enc.Encode(parentReply{Stage: "launched", AppPID: process.PID, WatchdogPID: process.Status().WatchdogPID, Receipt: process.Receipt})
	if orphan {
		// Park on the separate controller-parent stdin pipe. Its write end
		// remains held until deliberate SIGSTOP/SIGKILL; EOF means abort.
		parked := bufio.NewScanner(os.Stdin)
		for parked.Scan() {
		}
		return
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024), 16<<10)
	for scanner.Scan() {
		if string(scanner.Bytes()) == "close" {
			break
		}
		var grant secretrelease.SignedGrant
		must(json.Unmarshal(scanner.Bytes(), &grant))
		must(json.NewEncoder(inW).Encode(grant))
		for {
			select {
			case result, ok := <-lines:
				if !ok {
					panic("app exited")
				}
				if result["stage"] == "app-ready" {
					if result["direct_secret_read_denied"] != true {
						panic("unprivileged role could read protected provider key")
					}
					continue
				}
				enc.Encode(parentReply{Stage: "result", Result: result})
			case <-time.After(8 * time.Second):
				panic("app reply timed out")
			}
			break
		}
	}
}
func main() {
	if os.Geteuid() != 0 {
		os.Exit(125)
	}
	defer func() {
		if p := recover(); p != nil {
			fmt.Printf("VM_FUNCTIONAL_ERROR=%v\n", p)
			os.Exit(1)
		}
	}()
	if len(os.Args) > 1 && os.Args[1] == "parent" {
		parent()
		return
	}
	control()
}
func diagnostics() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var status daemonStatus
	if e := rpc(ctx, "native.release.status", struct{}{}, &status); e == nil {
		raw, _ := json.Marshal(status)
		fmt.Printf("VM_NATIVE_STATUS=%s\n", raw)
	}
	var audit durableReply
	for ctx.Err() == nil {
		e := rpc(ctx, "alerts.durable", map[string]int{"limit": 16}, &audit)
		if e == nil && len(audit.Records) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(audit.Records) > 0 {
		raw, _ := json.Marshal(audit.Stats)
		fmt.Printf("VM_DURABLE_STATS=%s\n", raw)
		for _, record := range audit.Records {
			if len(record.Alert) <= 16<<10 && bytes.Contains(record.Alert, []byte("native.secret.")) {
				fmt.Printf("VM_NATIVE_TERMINAL_AUDIT=%s\n", record.Alert)
			}
		}
	}
	if raw, e := os.ReadFile("/var/log/xhelix-vm/daemon.log"); e == nil {
		if len(raw) > 16<<10 {
			raw = raw[len(raw)-(16<<10):]
		}
		fmt.Printf("VM_DAEMON_LOG_TAIL=%s\n", raw)
	}
}
func verifyTerminalAudits(parent context.Context, app uint32, scope workloadidentity.Scope) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		var inbox durableReply
		must(rpc(ctx, "alerts.durable", map[string]int{"limit": 16}, &inbox))
		counts := map[string]int{}
		attempts := map[string]bool{}
		for _, stored := range inbox.Records {
			var decoded struct {
				Rule  string `json:"rule_id"`
				Event struct {
					Raw  secretrelease.NativeAuditRecord `json:"raw"`
					Tags map[string]string               `json:"tags"`
				} `json:"event"`
			}
			must(json.Unmarshal(stored.Alert, &decoded))
			if !strings.HasPrefix(decoded.Rule, "native.secret.") {
				continue
			}
			r := decoded.Event.Raw
			if attempts[r.AttemptID] || r.Actor.PID != app || r.Actor.UID != 10001 || r.Actor.Source != "kernel_identity_and_signed_intent_at_request" || r.Actor.Scope == nil || *r.Actor.Scope != scope || r.ApplicationReceipt != "unknown" || decoded.Event.Tags["learnable"] != "false" {
				panic("terminal audit lacks exact qualified non-learning actor/effect semantics")
			}
			attempts[r.AttemptID] = true
			switch {
			case decoded.Rule == "native.secret.packet_written" && r.Outcome == "packet_written" && r.AuthorizationAccepted && r.Effect == "packet_written" && r.Code == "":
				counts["success"]++
			case decoded.Rule == "native.secret.denied" && r.Outcome == "denied" && !r.AuthorizationAccepted && r.Effect == "not_attempted" && r.Code == secretrelease.NativeAuditReplayDenied:
				counts["replay"]++
			case decoded.Rule == "native.secret.denied" && r.Outcome == "denied" && !r.AuthorizationAccepted && r.Effect == "not_attempted" && r.Code == secretrelease.NativeAuditIdentityDenied:
				counts["wrong_scope"]++
			default:
				panic("terminal audit misclassified real native release outcome")
			}
		}
		if counts["success"] == 1 && counts["replay"] == 1 && counts["wrong_scope"] == 1 && len(attempts) == 3 && inbox.Stats.Errors == 0 {
			fmt.Println("VM_CHECK_PASS durable_success_replay_wrong_scope_terminal_audits")
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	panic("actual daemon terminal audit set incomplete before bounded deadline")
}
func retireBinding(ctx context.Context, started parentReply, signingKey ed25519.PrivateKey) {
	var before secretrelease.ConfinementBindingState
	must(rpc(ctx, "native.confinement.bindings", struct{}{}, &before))
	must(secretrelease.ValidateConfinementBindingStateSnapshot(before))
	launch := started.Receipt.Launch
	if launch.Evidence == nil {
		panic("retirement requires measured launch evidence")
	}
	session := launch.Evidence.SessionNonce
	floor := launch.Evidence.FloorDigest
	found := 0
	for _, record := range before.Records {
		a := record.Admission.Approval
		if a.Process == launch.Process && a.SessionNonce == session && a.FloorDigest == floor && a.Binding == launch.Binding && record.Retirement == nil {
			found++
		}
	}
	if found != 1 {
		panic("retirement lacks exact active daemon binding")
	}
	now := time.Now().UTC()
	signed, e := secretrelease.SignConfinementRetirement(secretrelease.ConfinementRetirement{Version: 2, NodeID: before.NodeID, BootID: before.BootID, FloorDigest: floor, Process: launch.Process, SessionNonce: session, ExpectedRevision: before.Revision, ExpectedHash: before.Hash, Reason: "isolated VM dynamic binding retirement qualification", IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}, "binding", signingKey)
	must(e)
	var after secretrelease.ConfinementBindingState
	must(rpc(ctx, "native.confinement.retire", signed, &after))
	must(secretrelease.ValidateConfinementBindingStateSnapshot(after))
	if after.Instance != before.Instance || after.NodeID != before.NodeID || after.BootID != before.BootID || after.Revision != before.Revision+1 {
		panic("daemon retirement acknowledgement changed authority or revision")
	}
	found = 0
	want, _ := json.Marshal(signed)
	for _, record := range after.Records {
		if record.Admission.Approval.Process == launch.Process && record.Admission.Approval.SessionNonce == session && record.Retirement != nil {
			got, _ := json.Marshal(record.Retirement)
			if !bytes.Equal(got, want) || record.RetiredRevision != after.Revision || record.RetiredAt.IsZero() {
				panic("daemon did not retain exact independently signed retirement")
			}
			found++
		}
	}
	if found != 1 {
		panic("daemon retired binding acknowledgement missing")
	}
	fmt.Println("VM_CHECK_PASS independently_signed_dynamic_binding_retired")
}
func pidfdLive(fd int, phase string) {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, e := unix.Poll(poll, 0)
	must(e)
	if n != 0 {
		panic("known process not alive: " + phase)
	}
}
func pidfdDead(fd int, phase string) {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, e := unix.Poll(poll, 10000)
	must(e)
	if n == 0 || poll[0].Revents&unix.POLLIN == 0 {
		panic("known process did not exit: " + phase)
	}
}
func stopped(pid uint32, fd int) {
	for until := time.Now().Add(time.Second); time.Now().Before(until); {
		pidfdLive(fd, "waiting for exact supervisor stop")
		raw, e := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		must(e)
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "State:" && (fields[1] == "T" || fields[1] == "t") {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	panic("exact supervisor failed to stop before deliberate death")
}
func joinAdopted(pid uint32) {
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		var status unix.WaitStatus
		joined, e := unix.Wait4(int(pid), &status, unix.WNOHANG, nil)
		if e == unix.EINTR {
			continue
		}
		must(e)
		if joined == int(pid) {
			if !status.Signaled() || status.Signal() != unix.SIGKILL {
				panic("owned orphan child did not terminate by expected kill")
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	panic("owned orphan child failed to join")
}
func killOwnedThirdGroup(f fixture) {
	group, e := unix.Open(f.Cgroups[2], unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(group)
	var st unix.Stat_t
	must(unix.Fstat(group, &st))
	var fs unix.Statfs_t
	must(unix.Fstatfs(group, &fs))
	if st.Ino != f.CgroupIDs[2] || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		panic("refusing cleanup outside exact owned third cgroup")
	}
	fd, e := unix.Openat(group, "cgroup.kill", unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(fd)
	n, e := unix.Write(fd, []byte("1"))
	must(e)
	if n != 1 {
		panic("owned group kill incomplete")
	}
}
func verifyOrphanAudit(parent context.Context, process workloadidentity.ProcessRef, scope workloadidentity.Scope, freshID string) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		var inbox durableReply
		must(rpc(ctx, "alerts.durable", map[string]int{"limit": 16}, &inbox))
		matched := 0
		for _, stored := range inbox.Records {
			if stored.ID == freshID {
				panic("orphan app's fresh grant was authorized")
			}
			var decoded struct {
				Rule  string `json:"rule_id"`
				Event struct {
					Raw  secretrelease.NativeAuditRecord `json:"raw"`
					Tags map[string]string               `json:"tags"`
				} `json:"event"`
			}
			must(json.Unmarshal(stored.Alert, &decoded))
			r := decoded.Event.Raw
			if !strings.HasPrefix(decoded.Rule, "native.secret.") || r.Actor.PID != process.PID {
				continue
			}
			if decoded.Rule != "native.secret.failed" || r.Code != secretrelease.NativeAuditOperationalFailure || r.Outcome != "operational_failure" || !strings.HasPrefix(r.Stage, "supervisor_parent_") || r.AuthorizationAccepted || r.Effect != "not_attempted" || r.Actor.Process == nil || *r.Actor.Process != process || r.Actor.UID != 10001 || r.Actor.Source != "kernel_identity_and_signed_intent_at_request" || r.Actor.Scope == nil || *r.Actor.Scope != scope || r.ApplicationReceipt != "unknown" || decoded.Event.Tags["learnable"] != "false" {
				panic("orphan denial lacks exact qualified supervisor-failure evidence")
			}
			matched++
		}
		if matched == 1 && inbox.Stats.Errors == 0 {
			fmt.Println("VM_CHECK_PASS durable_both_supervisors_dead_orphan_denial")
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	panic("orphan denial terminal evidence incomplete")
}
func orphanScenario(ctx context.Context, f fixture, keys map[string]ed25519.PrivateKey, expectedWrites, expectedDenials uint64) {
	// Guest-only controller adopts exactly the orphan app/watchdog so their
	// terminal lifetimes can be reaped rather than left to PID1.
	must(unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
	inR, inW, e := os.Pipe()
	must(e)
	defer inR.Close()
	defer inW.Close()
	outR, outW, e := os.Pipe()
	must(e)
	defer outR.Close()
	defer outW.Close()
	command := exec.Command("/usr/local/bin/vm-fixture", "parent", "orphan")
	command.ExtraFiles = []*os.File{inR, outW}
	park, e := command.StdinPipe()
	must(e)
	defer park.Close()
	receipts, e := command.StdoutPipe()
	must(e)
	defer receipts.Close()
	command.Stderr = os.Stdout
	must(command.Start())
	must(inR.Close())
	must(outW.Close())
	parentFD, e := unix.PidfdOpen(command.Process.Pid, 0)
	must(e)
	defer unix.Close(parentFD)
	watchFD, appFD := -1, -1
	var watchPID, appPID uint32
	parentJoined, watchJoined, appJoined := false, false, false
	finished := false
	defer func() {
		if !finished {
			_ = unix.PidfdSendSignal(parentFD, unix.SIGKILL, nil, 0)
			if watchFD >= 0 {
				_ = unix.PidfdSendSignal(watchFD, unix.SIGKILL, nil, 0)
			}
			if appFD >= 0 {
				_ = unix.PidfdSendSignal(appFD, unix.SIGKILL, nil, 0)
			}
			killOwnedThirdGroup(f)
			if !parentJoined {
				_ = command.Wait()
				parentJoined = true
			}
			if watchPID > 0 && !watchJoined {
				joinAdopted(watchPID)
				watchJoined = true
			}
			if appPID > 0 && !appJoined {
				joinAdopted(appPID)
				appJoined = true
			}
		}
		if appFD >= 0 {
			unix.Close(appFD)
		}
		if watchFD >= 0 {
			unix.Close(watchFD)
		}
	}()
	if file, ok := receipts.(*os.File); ok {
		must(file.SetReadDeadline(time.Now().Add(15 * time.Second)))
	}
	scanReceipt := bufio.NewScanner(receipts)
	scanReceipt.Buffer(make([]byte, 1024), 64<<10)
	if !scanReceipt.Scan() {
		panic("orphan scenario launch receipt missing")
	}
	var started parentReply
	must(json.Unmarshal(scanReceipt.Bytes(), &started))
	if started.Stage != "launched" {
		panic("orphan scenario measured launch failed: " + started.Error)
	}
	appPID, watchPID = started.AppPID, started.WatchdogPID
	appFD, e = unix.PidfdOpen(int(started.AppPID), 0)
	must(e)
	watchFD, e = unix.PidfdOpen(int(started.WatchdogPID), 0)
	must(e)
	launch := started.Receipt.Launch
	if launch.Evidence == nil || launch.Evidence.ParentProcess.PID != uint32(command.Process.Pid) || launch.Evidence.WatchdogProcess.PID != started.WatchdogPID || launch.Process.PID != started.AppPID || launch.Process.CgroupID != f.CgroupIDs[2] {
		panic("orphan scenario receipt lacks exact measured lifetimes")
	}
	must(outR.SetReadDeadline(time.Now().Add(8 * time.Second)))
	appScan := bufio.NewScanner(outR)
	appScan.Buffer(make([]byte, 1024), 16<<10)
	if !appScan.Scan() {
		panic("externally retained app-ready output missing")
	}
	var ready map[string]any
	must(json.Unmarshal(appScan.Bytes(), &ready))
	if ready["stage"] != "app-ready" || ready["pid"] != float64(started.AppPID) || ready["direct_secret_read_denied"] != true {
		panic("orphan app readiness or secretfile restriction failed")
	}
	pidfdLive(parentFD, "parent before stop")
	pidfdLive(watchFD, "watchdog before stop")
	pidfdLive(appFD, "app before supervisor stops")
	must(unix.PidfdSendSignal(parentFD, unix.SIGSTOP, nil, 0))
	stopped(uint32(command.Process.Pid), parentFD)
	must(unix.PidfdSendSignal(watchFD, unix.SIGSTOP, nil, 0))
	stopped(started.WatchdogPID, watchFD)
	must(unix.PidfdSendSignal(watchFD, unix.SIGKILL, nil, 0))
	must(unix.PidfdSendSignal(parentFD, unix.SIGKILL, nil, 0))
	pidfdDead(parentFD, "deliberately killed parent")
	pidfdDead(watchFD, "deliberately killed watchdog")
	waitError := command.Wait()
	parentJoined = true
	exit, ok := waitError.(*exec.ExitError)
	if !ok {
		panic("deliberately killed parent did not return signal status")
	}
	parentStatus, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !parentStatus.Signaled() || parentStatus.Signal() != syscall.SIGKILL {
		panic("deliberately killed parent did not exit by SIGKILL")
	}
	joinAdopted(started.WatchdogPID)
	watchJoined = true
	pidfdLive(appFD, "orphan app after both supervisor deaths")
	fmt.Println("VM_CHECK_PASS both_exact_supervisors_dead_orphan_app_alive")
	b := launch.Binding
	var nonce [16]byte
	_, e = rand.Read(nonce[:])
	must(e)
	now := time.Now().UTC()
	grant, e := secretrelease.Sign(secretrelease.Grant{Version: 2, RoleFloorDigest: launch.Evidence.FloorDigest, Binding: secretrelease.Binding{NodeID: b.NodeID, BootID: b.BootID, Scope: b.Scope, Generation: b.Generation, DeploymentDigest: b.DeploymentDigest, ManifestHash: b.ManifestHash, UID: b.UID, SecretID: "db/reader", Purpose: "vm-query", ObjectHash: f.ObjectHash}, Process: launch.Process, Nonce: hex.EncodeToString(nonce[:]), IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}, "grant", keys["grant"])
	must(e)
	must(inW.SetWriteDeadline(time.Now().Add(2 * time.Second)))
	must(json.NewEncoder(inW).Encode(grant))
	must(outR.SetReadDeadline(time.Now().Add(8 * time.Second)))
	if !appScan.Scan() {
		panic("orphan actual native fetch reply missing")
	}
	var reply map[string]any
	must(json.Unmarshal(appScan.Bytes(), &reply))
	if reply["stage"] != "fetch" || reply["ok"] != false || reply["bytes"] != float64(0) || reply["error"] == nil {
		panic("orphan fresh grant released plaintext or lacked actual fetch denial")
	}
	pidfdLive(appFD, "orphan app after actual denied fetch")
	verifyOrphanAudit(ctx, launch.Process, f.Floor.Floor.Role.Scope, secretrelease.ID(grant))
	var status daemonStatus
	must(rpc(ctx, "native.release.status", struct{}{}, &status))
	if !status.Health.Ready || status.Socket.SecretPacketsWritten != expectedWrites || status.Socket.Denied != expectedDenials {
		panic("orphan denial caused extra write or global unavailability")
	}
	fmt.Println("VM_CHECK_PASS live_orphan_fresh_grant_zero_plaintext_no_authorization_write")
	killOwnedThirdGroup(f)
	pidfdDead(appFD, "owned orphan cleanup")
	joinAdopted(started.AppPID)
	appJoined = true
	empty := false
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		raw, e := os.ReadFile(f.Cgroups[2] + "/cgroup.events")
		must(e)
		if strings.Contains(string(raw), "populated 0") {
			empty = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !empty {
		panic("owned third cgroup cleanup left processes")
	}
	finished = true
	fmt.Println("VM_CHECK_PASS owned_orphan_app_joined_third_group_empty")
}
func control() {
	f, keys := provision()
	exeFD, xe := unix.Open("/usr/local/bin/vm-role-app", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	must(xe)
	_, xe = unix.Fgetxattr(exeFD, "security.capability", nil)
	unix.Close(exeFD)
	fmt.Printf("VM_FIXTURE_EXECUTABLE_CAP_XATTR=%v\n", xe)
	defer func() {
		for _, k := range keys {
			clear(k)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var mu sync.Mutex
	sequence := uint64(0)
	previous := ""
	approvals := localapi.NewServer("/run/fixture/approval.sock")
	approvals.RegisterHandler("approve", func(call context.Context, raw json.RawMessage) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		var req rolelauncher.ApprovalRequest
		if e := json.Unmarshal(raw, &req); e != nil {
			return nil, e
		}
		if secretrelease.ConfinementRoleFloorDigest(req.Floor.Floor) != secretrelease.ConfinementRoleFloorDigest(f.Floor.Floor) {
			return nil, fmt.Errorf("fixture authority refused changed floor")
		}
		var state secretrelease.ConfinementBindingState
		if e := rpc(call, "native.confinement.bindings", struct{}{}, &state); e != nil {
			return nil, e
		}
		sequence++
		now := time.Now().UTC()
		role := f.Floor.Floor.Role
		manifest, e := workloadidentity.Sign(workloadidentity.Manifest{NodeID: role.NodeID, BootID: role.BootID, Scope: role.Scope, Generation: role.Generation, DeploymentDigest: role.DeploymentDigest, Role: role.Scope.Role, Action: "bind", Sequence: sequence, PreviousHash: previous, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(10 * time.Minute), Processes: []workloadidentity.ProcessRef{req.Process}}, "deployer", keys["deployer"])
		if e != nil {
			return nil, e
		}
		previous = workloadidentity.Hash(manifest)
		binding, e := secretrelease.SignConfinementBinding(secretrelease.ConfinementBindingApproval{FloorDigest: secretrelease.ConfinementRoleFloorDigest(f.Floor.Floor), Binding: secretrelease.ConfinementBinding{NodeID: role.NodeID, BootID: role.BootID, Scope: role.Scope, Generation: role.Generation, DeploymentDigest: role.DeploymentDigest, ManifestHash: previous, UID: role.UID}, Process: req.Process, StartTicks: req.StartTicks, SessionNonce: req.SessionNonce, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(10 * time.Minute)}, "binding", keys["binding"])
		if e != nil {
			return nil, e
		}
		return rolelauncher.Approval{Manifest: manifest, Binding: binding}, nil
	})
	must(approvals.Start(ctx))
	defer approvals.Stop()
	log, e := os.Create("/var/log/xhelix-vm/daemon.log")
	must(e)
	defer log.Close()
	daemon := startGuestDaemon(log)
	defer func() { daemon.cleanup() }()
	defer func() {
		if p := recover(); p != nil {
			diagnostics()
			panic(p)
		}
	}()
	daemon.waitReady(ctx)
	fmt.Println("VM_CHECK_PASS actual_daemon_native_health_ready")
	var state nativecontrol.State
	must(rpc(ctx, "native.authority.inspect", struct{}{}, &state))
	now := time.Now().UTC()
	lease, e := nativecontrol.SignLease(nativecontrol.Lease{Target: f.Floor.Floor.Role.NodeID, BootID: f.Floor.Floor.Role.BootID, Resource: "db/reader", ObjectHash: f.ObjectHash, Controller: "xhelix", Instance: strings.Repeat("a", 32), Generation: 1, Epoch: state.Epoch, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(10 * time.Minute), Signer: "owner"}, keys["owner"])
	must(e)
	must(rpc(ctx, "native.authority.ownership", lease, &state))
	for index, mode := range []string{"watchdog-death", "parent-death"} {
		command := exec.Command("/usr/local/bin/vm-fixture", "parent")
		if index == 1 {
			command.Args = append(command.Args, "two")
		}
		input, e := command.StdinPipe()
		must(e)
		output, e := command.StdoutPipe()
		must(e)
		command.Stderr = os.Stdout
		must(command.Start())
		scan := bufio.NewScanner(output)
		scan.Buffer(make([]byte, 1024), 64<<10)
		if !scan.Scan() {
			panic("parent produced no launch result")
		}
		var started parentReply
		if e = json.Unmarshal(scan.Bytes(), &started); e != nil {
			fmt.Printf("PARENT_FIRST_LINE=%s\n", scan.Bytes())
			panic(e)
		}
		if started.Stage != "launched" {
			panic("real role launch failed: " + started.Error)
		}
		fmt.Printf("VM_CHECK_PASS measured_role_launch app=%d watchdog=%d parent=%d\n", started.AppPID, started.WatchdogPID, command.Process.Pid)
		var attr unix.Stat_t
		must(unix.Stat(fmt.Sprintf("/proc/%d/attr/apparmor/current", started.AppPID), &attr))
		fmt.Printf("VM_FIXTURE_KERNEL_ROLE_ATTR uid=%d gid=%d mode=%#o\n", attr.Uid, attr.Gid, attr.Mode&07777)
		appfd, e := unix.PidfdOpen(int(started.AppPID), 0)
		must(e)
		if started.Receipt.Launch.Evidence == nil || started.Receipt.Launch.Evidence.ParentProcess.PID != uint32(command.Process.Pid) || started.Receipt.Launch.Evidence.WatchdogProcess.PID != started.WatchdogPID {
			panic("receipt lacks actual measured parent/watchdog lifetimes")
		}
		before := []unix.PollFd{{Fd: int32(appfd), Events: unix.POLLIN}}
		n, pe := unix.Poll(before, 0)
		must(pe)
		if n != 0 {
			panic("application was already dead before supervision test")
		}
		if index == 0 {
			b := started.Receipt.Launch.Binding
			var nonce [16]byte
			_, e = rand.Read(nonce[:])
			must(e)
			grant, e := secretrelease.Sign(secretrelease.Grant{Version: 2, RoleFloorDigest: secretrelease.ConfinementRoleFloorDigest(f.Floor.Floor), Binding: secretrelease.Binding{NodeID: b.NodeID, BootID: b.BootID, Scope: b.Scope, Generation: b.Generation, DeploymentDigest: b.DeploymentDigest, ManifestHash: b.ManifestHash, UID: b.UID, SecretID: "db/reader", Purpose: "vm-query", ObjectHash: f.ObjectHash}, Process: started.Receipt.Launch.Process, Nonce: hex.EncodeToString(nonce[:]), IssuedAt: time.Now().UTC().Add(-time.Second), ExpiresAt: time.Now().UTC().Add(time.Minute)}, "grant", keys["grant"])
			must(e)
			for _, which := range []string{"success", "replay", "wrong-scope"} {
				send := grant
				if which == "wrong-scope" {
					send.Grant.Binding.Scope.Tenant = "other-tenant"
					_, e = rand.Read(nonce[:])
					must(e)
					send.Grant.Nonce = hex.EncodeToString(nonce[:])
					send, e = secretrelease.Sign(send.Grant, "grant", keys["grant"])
					must(e)
				}
				must(json.NewEncoder(input).Encode(send))
				if !scan.Scan() {
					panic("parent app reply missing")
				}
				var response parentReply
				must(json.Unmarshal(scan.Bytes(), &response))
				if response.Stage != "result" || response.Result["stage"] != "fetch" {
					panic("denial/success did not come from actual application fetch")
				}
				ok, _ := response.Result["ok"].(bool)
				if which == "success" {
					sum := sha256.Sum256(bytes.Repeat([]byte{0x5a}, 64<<10))
					if !ok || response.Result["bytes"] != float64(64<<10) || response.Result["sha256"] != hex.EncodeToString(sum[:]) {
						panic(fmt.Sprintf("actual 64KiB native release failed: %+v", response))
					}
				} else {
					if ok || response.Result["bytes"] != float64(0) || response.Result["error"] == nil {
						panic("native denial case returned plaintext or no actual denial: " + which)
					}
				}
				fmt.Println("VM_CHECK_PASS native_secret_" + which)
			}
			var observed daemonStatus
			must(rpc(ctx, "native.release.status", struct{}{}, &observed))
			if observed.Socket.SecretPacketsWritten != 1 || observed.Socket.Denied != 2 {
				panic(fmt.Sprintf("actual server delivery/denial counters differ: %+v", observed.Socket))
			}
			fmt.Println("VM_CHECK_PASS actual_server_one_delivery_two_denials")
			verifyTerminalAudits(ctx, started.AppPID, f.Floor.Floor.Role.Scope)
			restartWithoutApproval := func(phase string) {
				mu.Lock()
				savedSequence, savedPrevious := sequence, previous
				mu.Unlock()
				restartLiveDaemon(ctx, &daemon, log, started, appfd, phase)
				mu.Lock()
				unchanged := savedSequence == sequence && savedPrevious == previous
				mu.Unlock()
				if !unchanged {
					panic("clean restart silently reapproved or rebound existing live workload")
				}
			}
			restartWithoutApproval("active_binding")
			// Reuse the exact consumed signature/body from D0; no resigning.
			phaseFetch(ctx, input, scan, started, grant, "replay", 0, 1)
			freshAllowed := newGrant(grant, keys["grant"])
			phaseFetch(ctx, input, scan, started, freshAllowed, "success", 1, 1)
			fmt.Println("VM_CHECK_PASS active_restart_retained_replay_and_fresh_grant_usability")
			retireBinding(ctx, started, keys["binding"])
			pidfdLive(appfd, "live app after signed retirement")
			immediateRetired := newGrant(grant, keys["grant"])
			phaseFetch(ctx, input, scan, started, immediateRetired, "retired", 1, 2)
			fmt.Println("VM_CHECK_PASS durable_retired_binding_fresh_grant_operational_denial")
			fmt.Println("VM_CHECK_PASS retired_live_binding_fresh_grant_zero_plaintext_no_write")
			restartWithoutApproval("retired_binding")
			retainedRetired := newGrant(grant, keys["grant"])
			if secretrelease.ID(retainedRetired) == secretrelease.ID(immediateRetired) {
				panic("retained retirement proof reused prior denial request")
			}
			phaseFetch(ctx, input, scan, started, retainedRetired, "retired", 0, 1)
			pidfdLive(appfd, "live retired app after second restart denial")
			fmt.Println("VM_CHECK_PASS clean_restart_retained_signed_retirement_fresh_grant_denial")
			probeLive := []unix.PollFd{{Fd: int32(appfd), Events: unix.POLLIN}}
			alivePoll, aliveErr := unix.Poll(probeLive, 0)
			must(aliveErr)
			if alivePoll != 0 {
				panic("app died before watchdog was deliberately killed")
			}
			watchdogFD, err := unix.PidfdOpen(int(started.WatchdogPID), 0)
			must(err)
			must(unix.PidfdSendSignal(watchdogFD, unix.SIGKILL, nil, 0))
			unix.Close(watchdogFD)
		} else {
			must(command.Process.Kill())
		}
		poll := []unix.PollFd{{Fd: int32(appfd), Events: unix.POLLIN}}
		n, e = unix.Poll(poll, 10000)
		unix.Close(appfd)
		must(e)
		if n == 0 || poll[0].Revents&unix.POLLIN == 0 {
			panic("app survived supervision loss: " + mode)
		}
		empty := false
		for j := 0; j < 100; j++ {
			data, _ := os.ReadFile(f.Cgroups[index] + "/cgroup.events")
			if strings.Contains(string(data), "populated 0") {
				empty = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !empty {
			panic("exclusive role group remained populated")
		}
		fmt.Println("VM_CHECK_PASS " + mode + "_app_dead_group_empty")
		input.Close()
		if index == 0 {
			_ = command.Process.Kill()
		}
		_ = command.Wait()
	}
	orphanScenario(ctx, f, keys, 0, 2)
	daemon.stopClean("final")
	fmt.Println("VM_CHECK_PASS actual_daemon_clean_shutdown")
	fmt.Println("XHELIX_VM_FUNCTIONAL_RESULT=PASS")
}
