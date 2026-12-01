//go:build linux && xhelix_vm

package main

// Proof item V7: can a caged process leave its cage by moving itself to
// another cgroup? Tested as an unprivileged user (must fail) and as root
// (expected to succeed: printed as CAGESLICE_GAP, the reason workloads must
// not run as root). Also observes what happens to a socket that was created
// inside the cage and is used after the process moved out.

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"golang.org/x/sys/unix"
)

func moveSelf(cgroupDir string) string {
	f, err := os.OpenFile(filepath.Join(cgroupDir, "cgroup.procs"), os.O_WRONLY, 0)
	if err != nil {
		return verdict(err)
	}
	defer f.Close()
	_, err = f.WriteString(strconv.Itoa(os.Getpid()))
	return verdict(err)
}

func connectFD(fd int, port uint16) string {
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 1})
	return verdict(unix.Connect(fd, &unix.SockaddrInet4{Port: int(port), Addr: [4]byte{127, 0, 0, 1}}))
}

func selfCgroup() string {
	b, _ := os.ReadFile("/proc/self/cgroup")
	return strings.TrimSpace(string(b))
}

// v7Probe runs INSIDE the caged cgroup.
func v7Probe() {
	denied := envPort("CAGESLICE_PORT_C")
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(denied)))
	// A socket created while caged, used only after the escape attempt.
	pre, preErr := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	fmt.Printf("V7 start_cgroup=%s\n", selfCgroup())
	fmt.Printf("V7 before_denied=%s\n", dialNet("tcp4", addr))
	if os.Getenv("CAGESLICE_V7") == "nobody" {
		if err := syscall.Setgroups(nil); err != nil {
			fmt.Printf("V7 drop_error=%v\n", err)
			os.Exit(5)
		}
		if err := syscall.Setgid(65534); err != nil {
			fmt.Printf("V7 drop_error=%v\n", err)
			os.Exit(5)
		}
		if err := syscall.Setuid(65534); err != nil {
			fmt.Printf("V7 drop_error=%v\n", err)
			os.Exit(5)
		}
	}
	fmt.Printf("V7 uid=%d\n", os.Getuid())
	fmt.Printf("V7 move_to_other_workload=%s\n", moveSelf(os.Getenv("CAGESLICE_OTHER")))
	fmt.Printf("V7 after_other_cgroup=%s\n", selfCgroup())
	fmt.Printf("V7 move_to_root=%s\n", moveSelf("/sys/fs/cgroup"))
	fmt.Printf("V7 end_cgroup=%s\n", selfCgroup())
	fmt.Printf("V7 after_denied_new_socket=%s\n", dialNet("tcp4", addr))
	if preErr == nil {
		fmt.Printf("V7 after_denied_precreated_socket=%s\n", connectFD(pre, denied))
		unix.Close(pre)
	}
}

func runV7Probe(unit, other, mode string, portC uint16) map[string]string {
	fd, err := unix.Open(unit, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		fatal("open "+unit, err)
	}
	defer unix.Close(fd)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "CAGESLICE_PROBE=v7", "CAGESLICE_V7="+mode, "CAGESLICE_OTHER="+other,
		"CAGESLICE_PORT_C="+strconv.Itoa(int(portC)))
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	out, runErr := cmd.CombinedOutput()
	res := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "V7 ") {
			continue
		}
		kv := strings.SplitN(strings.TrimPrefix(line, "V7 "), "=", 2)
		if len(kv) == 2 {
			res[kv[0]] = kv[1]
		}
		fmt.Printf("CAGESLICE_PROBE_OUT [%s] %s\n", mode, line)
	}
	if runErr != nil {
		fatal("v7 probe "+mode+": "+string(out), runErr)
	}
	return res
}

func runV7(backend egressguard.Backend, root string, portA uint16, otherUnit string) {
	tcpC, portC, err := countedTCP("tcp4", "127.0.0.1:0")
	if err != nil {
		fatal("v7 listen", err)
	}
	defer tcpC.l.Close()
	slice4 := filepath.Join(root, "xhelix-app4.slice")
	mkdir(slice4)
	if _, err := egressguard.InstallDefaultDenyPolicy(backend, cgroupID(slice4), []egressguard.Endpoint{{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: portA}}); err != nil {
		fatal("arm slice4", err)
	}
	unit4 := filepath.Join(slice4, "app4.service")
	mkdir(unit4)
	const inSlice = "/xhelix.slice/xhelix-app4.slice/app4.service"

	// Unprivileged workload: every move must be refused by the kernel.
	n := runV7Probe(unit4, otherUnit, "nobody", portC)
	time.Sleep(300 * time.Millisecond)
	check("v7a_nonroot_starts_caged", strings.Contains(n["start_cgroup"], inSlice) && n["before_denied"] == "denied" && n["uid"] == "65534", fmt.Sprintf("uid=%s before=%s", n["uid"], n["before_denied"]))
	check("v7b_nonroot_cannot_move_to_other_workload", n["move_to_other_workload"] == "denied" && strings.Contains(n["after_other_cgroup"], inSlice), n["move_to_other_workload"])
	check("v7c_nonroot_cannot_move_to_root_cgroup", n["move_to_root"] == "denied" && strings.Contains(n["end_cgroup"], inSlice), n["move_to_root"])
	check("v7d_nonroot_still_caged_after_attempts", n["after_denied_new_socket"] == "denied" && n["after_denied_precreated_socket"] == "denied" && tcpC.n.Load() == 0,
		fmt.Sprintf("new=%s pre=%s accepts=%d", n["after_denied_new_socket"], n["after_denied_precreated_socket"], tcpC.n.Load()))

	// Root workload: expected to be able to leave. Reported, not hidden.
	before := tcpC.n.Load()
	r := runV7Probe(unit4, otherUnit, "root", portC)
	time.Sleep(300 * time.Millisecond)
	check("v7e_root_starts_caged", strings.Contains(r["start_cgroup"], inSlice) && r["before_denied"] == "denied" && r["uid"] == "0", fmt.Sprintf("uid=%s before=%s", r["uid"], r["before_denied"]))
	escaped := r["move_to_root"] == "ok" && r["after_denied_new_socket"] == "ok"
	if escaped {
		fmt.Printf("CAGESLICE_GAP v7_root_escape move_to_root=%s end_cgroup=%s new_socket_to_denied=%s (a ROOT process inside the cage moved itself out and reached a non-allowed destination)\n", r["move_to_root"], r["end_cgroup"], r["after_denied_new_socket"])
	} else {
		fmt.Printf("CAGESLICE_OBSERVED v7_root_escape_not_reproduced move_to_root=%s new_socket=%s\n", r["move_to_root"], r["after_denied_new_socket"])
	}
	fmt.Printf("CAGESLICE_OBSERVED v7_root_move_to_other_workload=%s cgroup_after=%s\n", r["move_to_other_workload"], r["after_other_cgroup"])
	fmt.Printf("CAGESLICE_OBSERVED v7_root_precreated_socket_after_escape=%s (socket made inside the cage, connected after leaving)\n", r["after_denied_precreated_socket"])
	fmt.Printf("CAGESLICE_OBSERVED v7_denied_port_accepts_during_root_run=%d\n", tcpC.n.Load()-before)
}
