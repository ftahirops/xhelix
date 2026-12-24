//go:build linux && xhelix_vm

// Guest-only proof fixture: Docker containers as cage workloads.
//
// It needs a disposable guest with Docker (systemd cgroup driver), the real
// /usr/local/bin/xhelixctl, the xhelix daemon STOPPED (the fixture loads the
// same BPF programs and serves the daemon's cage.verify itself), and the
// workload "ctapp" (kind container, user 10001:10001) registered in
// /etc/xhelix/workloads.d. Run it as a child of systemd:
//
//	systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_CONTAINERS=1 /tmp/containers
//
// The policy source is the only fake (the same as tests/vm/cagesystemd/v6.go):
// a hand-sealed policy fed through the same cagearm.PolicySource interface the
// daemon backs with the real policy store. Containers are started ONLY through
// the real CLI (`xhelixctl cage run-container`) or the rendered systemd unit.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
)

const (
	cgRoot    = "/sys/fs/cgroup"
	probePath = "/opt/ct/probe"
	ctl       = "/usr/local/bin/xhelixctl"
	gateway   = "172.17.0.1" // docker0: where the container can reach the host
)

var failed int

func check(name string, ok bool, detail string) {
	state := "PASS"
	if !ok {
		state = "FAIL"
		failed++
	}
	fmt.Printf("CONTAINERS_CHECK %s=%s %s\n", name, state, detail)
}

func finish(code int) {
	fmt.Printf("CONTAINERS_SUMMARY failed=%d\n", failed)
	if code != 0 || failed != 0 {
		fmt.Println("XHELIX_VM_CONTAINERS_RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("XHELIX_VM_CONTAINERS_RESULT=PASS")
	os.Exit(0)
}

func fatal(msg string, err error) {
	fmt.Printf("CONTAINERS_FATAL %s: %v\n", msg, err)
	failed++
	finish(1)
}

func run(args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func dial(port string) string {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(gateway, port), 2*time.Second)
	if err == nil {
		c.Close()
		return "ok"
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return "denied"
	}
	return "err:" + strings.ReplaceAll(err.Error(), " ", "_")
}

// probe runs INSIDE the container: connect to the not-allowed port B first,
// then the allowed port A, print the result and stay alive so the host can
// read the container's cgroup.
func probe() {
	b := dial(os.Args[3])
	a := dial(os.Args[2])
	fmt.Printf("RESULT a=%s b=%s uid=%d\n", a, b, os.Getuid())
	time.Sleep(10 * time.Minute)
}

type cageReq struct {
	Workload string `json:"workload"`
}

type fixedPolicy struct{ p cagepolicy.Policy }

func (f fixedPolicy) ActivePolicy(key, sha string) (cagepolicy.Policy, error) {
	if key != f.p.Unit {
		return cagepolicy.Policy{}, errors.New("no active policy")
	}
	return f.p, nil
}

func listen() (net.Listener, string) {
	l, err := net.Listen("tcp4", gateway+":0")
	if err != nil {
		fatal("listen on "+gateway, err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return l, p
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "probe" {
		probe()
		return
	}
	if os.Getenv("XHELIX_DISPOSABLE_CONTAINERS") != "1" {
		fmt.Println("REFUSED: containers fixture requires the disposable guest")
		os.Exit(125)
	}
	reg, err := cageworkload.Load(cageworkload.DefaultDir)
	if err != nil {
		fatal("registry", err)
	}
	wl, ok := reg.ByName("ctapp")
	if !ok || wl.Kind != cageworkload.KindContainer {
		fatal("registry", errors.New("workload ctapp (kind container) is not registered"))
	}
	drv, _ := run("docker", "info", "--format", "{{.CgroupDriver}}")
	check("c0_docker_uses_systemd_cgroup_driver", drv == "systemd", drv)

	la, portA := listen()
	defer la.Close()
	lb, portB := listen()
	defer lb.Close()
	_ = lb

	// the probe is this very (static) binary, bind-mounted read-only
	if err := os.MkdirAll("/opt/ct", 0o755); err != nil {
		fatal("mkdir", err)
	}
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		fatal("read self", err)
	}
	if err := os.WriteFile(probePath, self, 0o755); err != nil {
		fatal("write probe", err)
	}

	// install the rendered slice unit and start the (empty) slice
	if err := os.WriteFile(cageworkload.SliceUnitPath(wl.Name), []byte(cageworkload.RenderSliceUnit(wl)), 0o644); err != nil {
		fatal("slice unit", err)
	}
	if out, err := run("systemctl", "daemon-reload"); err != nil {
		fatal("daemon-reload: "+out, err)
	}
	if out, err := run("systemctl", "start", wl.SliceUnit()); err != nil {
		fatal("start slice: "+out, err)
	}

	// the egress backend's custody lock directory (the daemon's unit creates it; it is stopped here)
	_ = os.MkdirAll("/run/xhelix-runtime", 0o755)
	_ = os.Chmod("/run/xhelix-runtime", 0o755)
	pa, _ := strconv.Atoi(portA)
	pol := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 9, Unit: wl.LearningKey(),
		SHA256: strings.Repeat("d", 64), Egress: []cagepolicy.EgressAllow{{IP: gateway, Port: uint16(pa), Proto: "tcp"}}}
	pol.Hash = pol.ComputeHash()
	backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, cgRoot+"/xhelix.slice")
	if name != "ebpf-cgroup-connect" {
		fatal("backend", errors.New(name))
	}
	guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	defer guard.Close()
	if r, ok := backend.(interface{ Reconcile() error }); ok {
		if err := r.Reconcile(); err != nil {
			fatal("reconcile kernel custody", err)
		}
	}
	inst, ok := guard.(cagearm.Installer)
	if !ok {
		fatal("guard", errors.New("the egress guard does not implement the workload-policy installer"))
	}
	armer := &cagearm.Armer{Dir: cagearm.DefaultDir, CgroupFS: cgRoot, Registry: func() *cageworkload.Registry { return reg },
		Policies: fixedPolicy{pol}, Guard: inst, BootID: func() string { return "boot-ct" },
		StartSlice: func(unit string) error { _, err := run("systemctl", "start", "--", unit); return err }}

	// The daemon's cage.verify, served on the real socket the gate dials.
	serve := func() *localapi.Server {
		if err := os.MkdirAll("/run/xhelix", 0o755); err != nil {
			fatal("run dir", err)
		}
		if _, err := localapi.RemoveStaleSocket("/run/xhelix/xhelix.sock"); err != nil {
			fatal("stale socket", err)
		}
		srv := localapi.NewServer("/run/xhelix/xhelix.sock", localapi.OptionAllowUIDs(0))
		srv.RegisterHandler("cage.verify", func(_ context.Context, raw json.RawMessage) (any, error) {
			var req cageReq
			_ = json.Unmarshal(raw, &req)
			return armer.Verify(req.Workload), nil
		})
		if err := srv.Start(context.Background()); err != nil {
			fatal("serve", err)
		}
		return srv
	}

	probeOpts := []string{"-d", "--entrypoint", probePath, "-v", probePath + ":" + probePath + ":ro"}
	// cli starts the probe container through the REAL CLI; it returns the CLI
	// output and the container's result line and host cgroup path.
	type outcome struct {
		cli, result, cgroup string
		err                 error
	}
	cli := func() outcome {
		_, _ = run("docker", "rm", "-f", wl.Name)
		args := append([]string{"cage", "run-container", wl.Name, "--"}, probeOpts...)
		args = append(args, "busybox", "probe", portA, portB)
		out, err := run(append([]string{ctl}, args...)...)
		o := outcome{cli: out, err: err}
		if err != nil {
			return o
		}
		for i := 0; i < 20; i++ {
			time.Sleep(500 * time.Millisecond)
			logs, _ := run("docker", "logs", wl.Name)
			if strings.Contains(logs, "RESULT") {
				o.result = logs
				break
			}
		}
		pid, _ := run("docker", "inspect", "-f", "{{.State.Pid}}", wl.Name)
		raw, _ := os.ReadFile("/proc/" + pid + "/cgroup")
		o.cgroup = strings.TrimPrefix(strings.TrimSpace(string(raw)), "0::")
		return o
	}
	inSlice := func(o outcome) bool {
		return strings.HasPrefix(o.cgroup, wl.SlicePath()+"/docker-") && strings.HasSuffix(o.cgroup, ".scope")
	}

	// ---- k1: enrolled, not armed: starts through the gate, uncaged, inside the slice ----
	armerSrv := serve()
	o := cli()
	check("k1_not_armed_container_starts_inside_the_slice", o.err == nil && inSlice(o) && strings.Contains(o.result, "a=ok b=ok uid=10001"), fmt.Sprintf("cli=%q result=%q cgroup=%s err=%v", o.cli, o.result, o.cgroup, o.err))

	// ---- k2: arm the (empty) slice AFTER the container ran; then start a container into it ----
	_, _ = run("docker", "rm", "-f", wl.Name)
	rec, err := armer.Arm(wl.Name, "")
	check("k2_arm_empty_slice_verified_by_the_kernel", err == nil && rec.Entries == 1 && armer.Verify(wl.Name).State == cagearm.StateArmed, fmt.Sprintf("rec=%+v err=%v", rec, err))
	o = cli()
	check("k3_armed_container_denied_b_allowed_a_non_root", o.err == nil && inSlice(o) && strings.Contains(o.result, "a=ok b=denied uid=10001"), fmt.Sprintf("cli=%q result=%q cgroup=%s err=%v", o.cli, o.result, o.cgroup, o.err))

	// ---- k4: every refusal, against the real CLI; no container may exist afterwards ----
	_, _ = run("docker", "rm", "-f", wl.Name)
	refusals := map[string][]string{
		"privileged":    {"--privileged"},
		"cap-add":       {"--cap-add", "NET_ADMIN"},
		"network-host":  {"--network", "host"},
		"pid-host":      {"--pid", "host"},
		"ipc-host":      {"--ipc", "host"},
		"userns-host":   {"--userns", "host"},
		"cgroup-parent": {"--cgroup-parent", "system.slice"},
		"device":        {"--device", "/dev/kmsg"},
		"user-root":     {"--user", "root"},
		"user-0":        {"-u", "0:0"},
		"sock":          {"-v", "/var/run/docker.sock:/var/run/docker.sock"},
		"sock-via-run":  {"-v", "/run:/hostrun"},
		"bind-root":     {"-v", "/:/host"},
		"bind-etc":      {"-v", "/etc:/host-etc:ro"},
		"bind-proc":     {"--mount", "type=bind,source=/proc,target=/hp"},
		"bind-sys":      {"-v", "/sys:/hs"},
		"unparseable":   {"--no-such-flag"},
		"security-opt":  {"--security-opt", "seccomp=unconfined"},
	}
	allRefused := true
	var leaked []string
	for label, opts := range refusals {
		args := append(append([]string{"cage", "run-container", wl.Name, "--", "-d"}, opts...), "busybox", "sleep", "60")
		out, err := run(append([]string{ctl}, args...)...)
		ps, _ := run("docker", "ps", "-aq", "--filter", "name="+wl.Name)
		if err == nil || ps != "" || !strings.Contains(out, "refused") {
			allRefused = false
			leaked = append(leaked, fmt.Sprintf("%s(err=%v ps=%q out=%q)", label, err, ps, out))
			_, _ = run("docker", "rm", "-f", wl.Name)
		}
	}
	check("k4_every_refusal_works_against_the_real_cli", allRefused, fmt.Sprintf("%d cases; failures=%v", len(refusals), leaked))

	// ---- k5: the rendered systemd unit: gate passes, container runs caged under the slice ----
	unit, err := cageworkload.RenderContainerUnit(wl, append(append([]string{}, probeOpts[1:]...), "busybox", "probe", portA, portB))
	if err != nil {
		fatal("render unit", err)
	}
	unitName := "xhelix-container-" + wl.Name + ".service"
	if err := os.WriteFile("/etc/systemd/system/"+unitName, []byte(unit), 0o644); err != nil {
		fatal("write unit", err)
	}
	_, _ = run("systemctl", "daemon-reload")
	_, _ = run("docker", "rm", "-f", wl.Name)
	out, err := run("systemctl", "start", unitName)
	var logs, cg string
	for i := 0; i < 20; i++ {
		time.Sleep(500 * time.Millisecond)
		logs, _ = run("docker", "logs", wl.Name)
		if strings.Contains(logs, "RESULT") {
			break
		}
	}
	pid, _ := run("docker", "inspect", "-f", "{{.State.Pid}}", wl.Name)
	raw, _ := os.ReadFile("/proc/" + pid + "/cgroup")
	cg = strings.TrimPrefix(strings.TrimSpace(string(raw)), "0::")
	check("k5_systemd_unit_starts_container_caged_in_slice", err == nil && strings.HasPrefix(cg, wl.SlicePath()+"/docker-") && strings.Contains(logs, "a=ok b=denied uid=10001"), fmt.Sprintf("start=%q cgroup=%s logs=%q", out, cg, logs))
	_, _ = run("systemctl", "stop", unitName)
	_, _ = run("docker", "rm", "-f", wl.Name)

	// ---- k6: daemon down while a receipt exists: the unit's ExecCondition refuses to start it ----
	_ = armerSrv.Shutdown(context.Background())
	out, err = run("systemctl", "start", unitName)
	ps, _ := run("docker", "ps", "-aq", "--filter", "name="+wl.Name)
	st, _ := run("systemctl", "show", "-p", "ExecCondition", "-p", "Result", "-p", "ActiveState", unitName)
	// systemd treats a failed ExecCondition as "skip": start returns success, the unit never becomes active.
	check("k6_daemon_down_unit_gate_refuses_no_container", ps == "" && strings.Contains(st, "ActiveState=inactive"), fmt.Sprintf("start=%q err=%v ps=%q show=%q", out, err, ps, strings.ReplaceAll(st, "\n", " ")))
	check("k6_no_container_exists", ps == "", ps)
	cout, cerr := run(ctl, "cage", "run-container", wl.Name, "--", "-d", "busybox", "sleep", "60")
	ps, _ = run("docker", "ps", "-aq", "--filter", "name="+wl.Name)
	check("k6_daemon_down_cli_gate_refuses", cerr != nil && ps == "" && strings.Contains(cout, "cannot confirm"), fmt.Sprintf("out=%q ps=%q", cout, ps))

	// ---- cleanup ----
	armerSrv = serve()
	_, _ = run("systemctl", "reset-failed", unitName)
	_ = os.Remove("/etc/systemd/system/" + unitName)
	derr := armer.Disarm(wl.Name)
	check("k7_disarm", derr == nil && armer.Verify(wl.Name).State == cagearm.StateUnarmed, fmt.Sprint(derr))
	_ = armerSrv.Shutdown(context.Background())
	finish(0)
}
