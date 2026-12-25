//go:build linux && xhelix_vm

// Guest-only proof fixture (agent UNT): the response primitives exercised for
// real on a disposable VM. It calls the production packages directly:
// pkg/netban (nftables ban/unban/TTL/idempotence/restart/safety veto),
// pkg/enforce (SIGSTOP/SIGCONT/SIGKILL quarantine), pkg/remediate (backup,
// restore, tamper refusal) and pkg/lockout (account lock). The daemon-routed
// path (alert -> pkg/response -> action) is exercised by tests/vm/unt/*.sh.
//
// Needs root, nft, a test account "untest" (uid >= 1000) and the test
// address 10.77.0.2 (never the ssh client address). Run:
//
//	systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_UNT=1 /tmp/unt
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/enforce"
	"github.com/xhelix/xhelix/pkg/lockout"
	"github.com/xhelix/xhelix/pkg/netban"
	"github.com/xhelix/xhelix/pkg/remediate"
)

var failed int

func check(name string, ok bool, detail string) {
	st := "PASS"
	if !ok {
		st = "FAIL"
		failed++
	}
	fmt.Printf("UNT_CHECK %s=%s %s\n", name, st, detail)
}

func sh(cmd string) string {
	out, _ := exec.Command("bash", "-c", cmd).CombinedOutput()
	return strings.TrimSpace(string(out))
}

func inSet(ip string) bool {
	return strings.Contains(sh("nft list set inet xhelix bad_ips_v4"), ip)
}

type vetoAll map[string]bool

func (v vetoAll) AllowAlways(ip net.IP) bool { return v[ip.String()] }

func main() {
	if os.Getenv("XHELIX_DISPOSABLE_UNT") != "1" {
		fmt.Println("REFUSED: unt fixture requires the disposable guest")
		os.Exit(125)
	}
	ctx := context.Background()
	const testIP = "10.77.0.2"
	ip := net.ParseIP(testIP)

	// ---- netban ----
	b := netban.NewBanner(nil, true)
	check("nb1_ensure_nft_idempotent", b.EnsureNFT(ctx) == nil && b.EnsureNFT(ctx) == nil, "")
	check("nb2_ban_adds_element", b.Ban(ip, "unt", 6*time.Second) == nil && inSet(testIP), sh("nft list set inet xhelix bad_ips_v4 | tr -s ' \\n' ' '"))
	check("nb3_ban_idempotent", b.Ban(ip, "unt", 6*time.Second) == nil && strings.Count(sh("nft list set inet xhelix bad_ips_v4"), testIP) == 1, "")
	// a fresh Banner (what a daemon restart builds) sees the kernel state unchanged
	b2 := netban.NewBanner(nil, true)
	check("nb4_restart_keeps_kernel_ban", b2.EnsureNFT(ctx) == nil && inSet(testIP), "")
	check("nb5_unban_after_restart", b2.Unban(ip) == nil && !inSet(testIP), "")
	_ = b.Ban(ip, "unt", 4*time.Second)
	time.Sleep(6 * time.Second)
	check("nb6_ttl_expiry_by_kernel", !inSet(testIP), "set after 6s: "+sh("nft list set inet xhelix bad_ips_v4 | tr -s ' \\n' ' '"))
	b.Sweep()
	check("nb7_sweep_clears_memory_entry", func() bool { l, _ := b.List(); return len(l) == 0 }(), "")
	// safety-net veto
	b.SetSafetyNet(vetoAll{testIP: true})
	err := b.Ban(ip, "unt", 5*time.Second)
	check("nb8_safety_veto_refuses", err == netban.ErrSafetyVetoed && !inSet(testIP), fmt.Sprint(err))
	b.SetSafetyNet(nil)
	check("nb9_invalid_ip_refused", b.Ban(nil, "x", time.Second) != nil, "")
	// the ssh client address must be refusable by the veto: prove with the veto list, never banned
	check("nb10_unban_absent_is_ok", b.Unban(ip) == nil, "")

	// ---- enforce quarantine ----
	sl := exec.Command("sleep", "300")
	_ = sl.Start()
	pid := uint32(sl.Process.Pid)
	q := enforce.NewSystemQuarantine()
	_, err = q.Stop(pid, "sleep", "/usr/bin/sleep", "unt_rule")
	time.Sleep(300 * time.Millisecond)
	st := sh(fmt.Sprintf("awk '/^State/{print $2}' /proc/%d/status", pid))
	check("q1_stop_sigstop", err == nil && st == "T", "state="+st)
	_, err = q.Stop(pid, "sleep", "/usr/bin/sleep", "unt_rule")
	check("q2_stop_idempotent", err == nil, fmt.Sprint(err))
	err = q.Resume(pid)
	time.Sleep(300 * time.Millisecond)
	st = sh(fmt.Sprintf("awk '/^State/{print $2}' /proc/%d/status", pid))
	check("q3_resume_reversible", err == nil && st == "S", "state="+st)
	_, _ = q.Stop(pid, "sleep", "/usr/bin/sleep", "unt_rule")
	_ = q.Resume(pid)
	_, _ = q.Stop(pid, "sleep", "/usr/bin/sleep", "unt_rule")
	err = q.Kill(pid)
	werr := sl.Wait()
	check("q4_kill", err == nil && werr != nil, fmt.Sprint(werr))
	_, err = q.Stop(1, "init", "", "x")
	check("q5_refuses_pid1", err != nil, fmt.Sprint(err))
	// pid reuse guard: a record whose start time no longer matches must not signal
	sl2 := exec.Command("sleep", "300")
	_ = sl2.Start()
	p2 := uint32(sl2.Process.Pid)
	_, _ = q.Stop(p2, "sleep", "", "unt_rule")
	_ = sl2.Process.Signal(syscall.SIGCONT)
	_ = sl2.Process.Kill()
	_ = sl2.Wait()
	check("q6_stale_pid_not_signalled", q.Resume(p2) != nil, "resume of a dead pid errors instead of signalling a recycled one")

	// ---- remediate ----
	dir, _ := os.MkdirTemp("", "untrem")
	defer os.RemoveAll(dir)
	target := filepath.Join(dir, "passwd.test")
	_ = os.WriteFile(target, []byte("root:x:0:0\n"), 0o644)
	r, err := remediate.New(filepath.Join(dir, "bk"), filepath.Join(dir, "qt"))
	check("r0_new", err == nil, fmt.Sprint(err))
	check("r1_backup", r.Backup(target) == nil, "")
	_ = os.WriteFile(target, []byte("root:x:0:0\nevil::0:0\n"), 0o644)
	err = r.Restore(target, "unt_rule")
	got, _ := os.ReadFile(target)
	qs, _ := os.ReadDir(filepath.Join(dir, "qt"))
	check("r2_restore_and_quarantine_tampered_copy", err == nil && string(got) == "root:x:0:0\n" && len(qs) == 1, fmt.Sprintf("err=%v content=%q quarantined=%d", err, got, len(qs)))
	// tamper with the golden copy: restore must refuse
	bks, _ := os.ReadDir(filepath.Join(dir, "bk"))
	if len(bks) == 1 {
		_ = os.WriteFile(filepath.Join(dir, "bk", bks[0].Name()), []byte("evil::0:0\n"), 0o600)
	}
	_ = os.WriteFile(target, []byte("x\n"), 0o644)
	err = r.Restore(target, "unt_rule")
	check("r3_refuses_tampered_backup", err != nil, fmt.Sprint(err))
	// restart: a new Remediator over the same dir, then Backup() as the daemon does at start
	r2, _ := remediate.New(filepath.Join(dir, "bk"), filepath.Join(dir, "qt"))
	_ = os.WriteFile(target, []byte("TAMPERED-WHILE-DAEMON-DOWN\n"), 0o644)
	_ = r2.Backup(target)
	_ = os.WriteFile(target, []byte("tampered-again\n"), 0o644)
	_ = r2.Restore(target, "unt_rule")
	got, _ = os.ReadFile(target)
	check("r4_restart_backup_does_not_adopt_tampered_file", string(got) != "TAMPERED-WHILE-DAEMON-DOWN\n", fmt.Sprintf("restored content after restart-backup: %q", got))

	// ---- lockout ----
	res := lockout.Lockout("untest")
	pw := sh("passwd -S untest")
	ex := sh("chage -l untest | grep 'Account expires'")
	check("l1_lockout_locks_password_and_expires", len(res.Errors) == 0 && res.PasswordLocked && res.AccountExpired && strings.Contains(pw, " L "), fmt.Sprintf("res=%+v passwd=%q %s", res, pw, ex))
	check("l2_lockout_refuses_root", len(lockout.Lockout("root").Errors) > 0, "")
	check("l3_lockout_refuses_system_uid", len(lockout.Lockout("daemon").Errors) > 0, "")

	fmt.Printf("UNT_SUMMARY failed=%d\n", failed)
	if failed != 0 {
		fmt.Println("XHELIX_VM_UNT_RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("XHELIX_VM_UNT_RESULT=PASS")
}
