//go:build linux && xhelix_vm

// Guest-only adversarial proof of scoped collection: the seven findings of the
// independent review of the kernel scoped-collection code (new-slice blind
// window, flow bytes lost at close, flow identity, u32 clamp, one workload
// starving another, flow-table exhaustion, cgroup-move hook coverage) plus the
// cases the review found missing (socket closed by an out-of-scope process,
// threads in different cgroups, concurrent flooding).
//
// It loads the PRODUCTION xhelix-progs.o through the real sensor backend with
// scoped collection on. Run as the child of systemd with the xhelix daemon
// stopped (see tests/vm/scope/main.go):
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_SCOPE=1 /tmp/vm-scopehard
//
// Checks that need to look inside the kernel maps (forging a stale flow entry,
// reading the per-workload counters) open them by name through bpf(2) map ids.
// They read the entry layout from the map's value size and FAIL, never skip,
// when the object does not have the fields a fix introduced.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	cebpf "github.com/cilium/ebpf"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
	"github.com/xhelix/xhelix/sensors/ebpf"
	"golang.org/x/sys/unix"
)

var failed int

func check(name string, ok bool, detail string) {
	state := "PASS"
	if !ok {
		state = "FAIL"
		failed++
	}
	fmt.Printf("HARD_CHECK %s=%s %s\n", name, state, detail)
}

func fatal(msg string, err error) {
	fmt.Printf("HARD_FATAL %s: %v\n", msg, err)
	fmt.Println("XHELIX_VM_SCOPEHARD_RESULT=FAIL")
	os.Exit(1)
}

func mkdir(p string) {
	if err := os.MkdirAll(p, 0o755); err != nil {
		fatal("mkdir "+p, err)
	}
}

func cgID(p string) uint64 {
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return 0
	}
	return st.Ino
}

// ---------------------------------------------------------------- guest workers

func openCgroup(dir string) (int, error) {
	return unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// startIn starts this binary as a worker directly inside cgroup dir (clone3
// with CLONE_INTO_CGROUP: the child is in the cgroup before its first
// instruction), with the given environment.
func startIn(dir string, env ...string) (*exec.Cmd, error) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), append([]string{"SCOPE_WORKER=1"}, env...)...)
	if dir != "" {
		fd, err := openCgroup(dir)
		if err != nil {
			return nil, err
		}
		// the descriptor must stay open until the child is started; it is
		// close-on-exec and the fixture is short-lived, so it is simply kept
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	}
	return cmd, nil
}

func runIn(dir string, env ...string) error {
	cmd, err := startIn(dir, env...)
	if err != nil {
		return err
	}
	return cmd.Run()
}

func worker() {
	if v := os.Getenv("SCOPE_EXECS"); v != "" || os.Getenv("SCOPE_CONNECTS") != "" {
		n, _ := strconv.Atoi(v)
		c, _ := strconv.Atoi(os.Getenv("SCOPE_CONNECTS"))
		pace, _ := strconv.Atoi(os.Getenv("SCOPE_PACE_MS"))
		for i := 0; i < n; i++ {
			_ = exec.Command("/bin/true").Run()
			if pace > 0 {
				time.Sleep(time.Duration(pace) * time.Millisecond)
			}
		}
		for i := 0; i < c; i++ {
			if conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+os.Getenv("SCOPE_PORT"), time.Second); err == nil {
				conn.Close()
			}
		}
		return
	}
	if dst := os.Getenv("SCOPE_MOVE_TO"); dst != "" {
		if err := os.WriteFile(filepath.Join(dst, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o200); err != nil {
			os.Exit(9)
		}
		fmt.Printf("MOVED pid=%d\n", os.Getpid())
		return
	}
	if dst := os.Getenv("SCOPE_MOVE_CHILD_TO"); dst != "" {
		c := exec.Command("/bin/sleep", "5")
		if err := c.Start(); err != nil {
			os.Exit(11)
		}
		time.Sleep(100 * time.Millisecond)
		if err := os.WriteFile(filepath.Join(dst, "cgroup.procs"), []byte(strconv.Itoa(c.Process.Pid)), 0o200); err != nil {
			os.Exit(9)
		}
		fmt.Printf("MOVED pid=%d\n", c.Process.Pid)
		_ = c.Process.Kill()
		_ = c.Wait()
		return
	}
	if dst := os.Getenv("SCOPE_THREAD_TO"); dst != "" {
		threadWorker(dst)
		return
	}
	if os.Getenv("SCOPE_CLOSER") == "1" {
		closerWorker()
		return
	}
	if port := os.Getenv("SCOPE_HOLD_PORT"); port != "" {
		holdWorker(port)
		return
	}
	if n, _ := strconv.Atoi(os.Getenv("SCOPE_MANY")); n > 0 {
		manyWorker(n)
		return
	}
}

// threadWorker puts ONE thread of this process into the threaded cgroup dst
// (cgroup.threads), then does exec and connect work FROM that thread only.
func threadWorker(dst string) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		tid := unix.Gettid()
		if err := os.WriteFile(filepath.Join(dst, "cgroup.threads"), []byte(strconv.Itoa(tid)), 0o200); err != nil {
			fmt.Printf("THREAD_MOVE_FAILED %v\n", err)
			return
		}
		fmt.Printf("THREAD_MOVED tid=%d tgid=%d\n", tid, os.Getpid())
		for i := 0; i < 5; i++ {
			_ = exec.Command("/bin/true").Run()
		}
		for i := 0; i < 3; i++ {
			if c, err := net.DialTimeout("tcp4", "127.0.0.1:"+os.Getenv("SCOPE_PORT"), time.Second); err == nil {
				c.Close()
			}
		}
	}()
	<-done
}

// closerWorker receives a socket on fd 3 (SCM_RIGHTS), says READY, and closes
// it when told. It runs OUTSIDE every workload: the sensor's own process cannot
// be the closer, the kernel ignores events of the sensor's own pid.
func closerWorker() {
	buf, oob := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(3, buf, oob, 0)
	if err != nil {
		os.Exit(9)
	}
	msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
	fds, _ := unix.ParseUnixRights(&msgs[0])
	fmt.Println("READY")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if sc.Text() == "close" {
			unix.Close(fds[0])
			fmt.Println("CLOSED")
			return
		}
	}
}

// holdWorker opens one TCP connection to the port, sends 1 byte and then
// SCOPE_HOLD_BYTES-1 more (the first activity is reported at once, the rest
// stays pending in the kernel), prints READY, then obeys lines on stdin:
//
//	close      close the connection
//	poke N     write N more bytes
//	pass       send the socket to the parent over fd 3 and close this copy
//	exit       exit
func holdWorker(port string) {
	total, _ := strconv.Atoi(os.Getenv("SCOPE_HOLD_BYTES"))
	conn, err := net.Dial("tcp4", "127.0.0.1:"+port)
	if err != nil {
		os.Exit(7)
	}
	tc := conn.(*net.TCPConn)
	if _, err := conn.Write([]byte{1}); err != nil {
		os.Exit(8)
	}
	if total > 1 {
		if _, err := conn.Write(make([]byte, total-1)); err != nil {
			os.Exit(8)
		}
	}
	fmt.Printf("READY local=%d\n", conn.LocalAddr().(*net.TCPAddr).Port)
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "close":
			conn.Close()
			fmt.Println("CLOSED")
		case strings.HasPrefix(line, "poke "):
			n, _ := strconv.Atoi(strings.TrimPrefix(line, "poke "))
			_, _ = conn.Write(make([]byte, n))
			fmt.Println("POKED")
		case line == "pass":
			f, err := tc.File()
			if err != nil {
				os.Exit(9)
			}
			if err := unix.Sendmsg(3, []byte{0}, unix.UnixRights(int(f.Fd())), nil, 0); err != nil {
				os.Exit(10)
			}
			f.Close()
			conn.Close()
			fmt.Println("PASSED")
		case line == "exit":
			return
		}
	}
}

// manyWorker opens n TCP connections to the port, writes one byte on each and
// keeps them open until told to exit.
func manyWorker(n int) {
	_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 200000, Max: 200000})
	conns := make([]net.Conn, 0, n)
	for i := 0; i < n; i++ {
		c, err := net.Dial("tcp4", "127.0.0.1:"+os.Getenv("SCOPE_PORT"))
		if err != nil {
			fmt.Printf("DIAL_FAILED at %d: %v\n", i, err)
			os.Exit(7)
		}
		_, _ = c.Write([]byte{1})
		conns = append(conns, c)
	}
	fmt.Printf("READY %d\n", len(conns))
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if sc.Text() == "exit" {
			return
		}
	}
}

// holder is a running holdWorker.
type holder struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	out   *bufio.Reader
	local string
}

func startHolder(dir, port string, bytes int, extra []*os.File) *holder {
	cmd, err := startIn(dir, "SCOPE_HOLD_PORT="+port, "SCOPE_HOLD_BYTES="+strconv.Itoa(bytes))
	if err != nil {
		fatal("holder start", err)
	}
	cmd.ExtraFiles = extra
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		fatal("holder start", err)
	}
	h := &holder{cmd: cmd, in: in, out: bufio.NewReader(out)}
	line, err := h.out.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "READY") {
		fatal("holder not ready: "+line, err)
	}
	h.local = strings.TrimSpace(strings.TrimPrefix(line, "READY local="))
	return h
}

// do sends one command and waits for the worker's acknowledgement.
func (h *holder) do(cmd string) {
	if _, err := fmt.Fprintln(h.in, cmd); err != nil {
		fatal("holder command "+cmd, err)
	}
	if cmd == "exit" {
		return
	}
	if _, err := h.out.ReadString('\n'); err != nil {
		fatal("holder ack "+cmd, err)
	}
}

func (h *holder) finish() {
	h.do("exit")
	_ = h.cmd.Wait()
}

// ---------------------------------------------------------------- event tally

type sensorHealth = sensors.Health

type tally struct {
	mu      sync.Mutex
	spawn   map[uint64]int      // proc_spawn per cgroup id
	connect map[uint64]int      // net_connect per cgroup id
	ports   map[string]uint64   // net_bytes dir=out bytes per dst port
	portEv  map[string]int      // ... events
	moves   []map[string]string // cgroup_move
	events  map[uint64]int      // all events per cgroup id
	total   int
	kinds   map[string]int
}

func newTally() *tally {
	t := &tally{}
	t.reset()
	return t
}

func (t *tally) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.spawn, t.connect, t.events = map[uint64]int{}, map[uint64]int{}, map[uint64]int{}
	t.ports, t.portEv = map[string]uint64{}, map[string]int{}
	t.kinds = map[string]int{}
	t.moves = nil
	t.total = 0
}

func (t *tally) add(ev model.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := ev.Tags["kind"]
	t.total++
	t.kinds[k]++
	t.events[ev.CGroupID]++
	switch k {
	case "proc_spawn":
		t.spawn[ev.CGroupID]++
	case "net_connect":
		t.connect[ev.CGroupID]++
	case "net_bytes":
		if os.Getenv("HARD_DEBUG") != "" {
			fmt.Printf("HARD_DEBUG %s net_bytes bytes=%s dst_port=%s src_port=%s cg=%d\n", time.Now().Format("05.000"), ev.Tags["bytes"], ev.Tags["dst_port"], ev.Tags["src_port"], ev.CGroupID)
		}
		if ev.Tags["dir"] == "out" {
			n, _ := strconv.ParseUint(ev.Tags["bytes"], 10, 64)
			p := ev.Tags["dst_port"]
			t.ports[p] += n
			t.portEv[p]++
		}
	case "cgroup_move":
		t.moves = append(t.moves, map[string]string{"target_pid": ev.Tags["target_pid"], "src_slice_id": ev.Tags["src_slice_id"], "dst_cgroup_id": ev.Tags["dst_cgroup_id"], "sensor": ev.Sensor})
	}
}

func (t *tally) port(p string) (bytes uint64, events int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ports[p], t.portEv[p]
}

func (t *tally) takeMoves() []map[string]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.moves
	t.moves = nil
	return m
}

func (t *tally) spawnOf(id uint64) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.spawn[id]
}

func (t *tally) connectOf(id uint64) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.connect[id]
}

// ---------------------------------------------------------------- kernel maps

func findMap(name string) *cebpf.Map {
	var id cebpf.MapID
	for {
		next, err := cebpf.MapGetNextID(id)
		if err != nil {
			return nil
		}
		id = next
		m, err := cebpf.NewMapFromID(id)
		if err != nil {
			continue
		}
		// the kernel truncates map names to 15 characters
		if info, err := m.Info(); err == nil && (info.Name == name || (len(name) > 15 && info.Name == name[:15])) {
			return m
		}
		m.Close()
	}
}

// flowEntry is struct xh_flow_agg (152 bytes) as raw bytes; offsets mirror
// all.bpf.c. A 24-byte value is the layout before the identity snapshot.
type flowEntry struct {
	key [2]uint64 // sk, dir
	val []byte
}

const flowAggSize = 152

func (f flowEntry) pending() uint64     { return binary.LittleEndian.Uint64(f.val[0:]) }
func (f flowEntry) slice() uint64       { return binary.LittleEndian.Uint64(f.val[16:]) }
func (f flowEntry) sport() uint16       { return binary.LittleEndian.Uint16(f.val[28:]) }
func (f flowEntry) dport() uint16       { return binary.LittleEndian.Uint16(f.val[30:]) }
func (f flowEntry) setPending(v uint64) { binary.LittleEndian.PutUint64(f.val[0:], v) }
func (f flowEntry) setLast(v uint64)    { binary.LittleEndian.PutUint64(f.val[8:], v) }
func (f flowEntry) setSlice(v uint64)   { binary.LittleEndian.PutUint64(f.val[16:], v) }
func (f flowEntry) setDport(v uint16)   { binary.LittleEndian.PutUint16(f.val[30:], v) }

// findFlow returns the out-direction entry (direction 0 = send) whose recorded
// LOCAL port is sport (each holder has its own).
func findFlow(m *cebpf.Map, sport uint16) (flowEntry, bool, string) {
	if m == nil {
		return flowEntry{}, false, "xh_flow_agg map not found"
	}
	if m.ValueSize() != flowAggSize {
		return flowEntry{}, false, fmt.Sprintf("xh_flow_agg value is %d bytes: the entry carries no flow identity (want %d)", m.ValueSize(), flowAggSize)
	}
	var k [2]uint64
	v := make([]byte, m.ValueSize())
	it := m.Iterate()
	for it.Next(&k, &v) {
		e := flowEntry{key: k, val: append([]byte(nil), v...)}
		if k[1] == 0 && e.sport() == sport {
			return e, true, ""
		}
	}
	return flowEntry{}, false, "no entry with that destination port"
}

// acct is struct xh_scope_acct as raw bytes (48 bytes; 16 before the fixes).
type acct struct{ b []byte }

func readAcct(m *cebpf.Map, slice uint64) (acct, bool) {
	if m == nil {
		return acct{}, false
	}
	v := make([]byte, m.ValueSize())
	if err := m.Lookup(slice, &v); err != nil {
		return acct{}, false
	}
	return acct{v}, true
}

func (a acct) field(off int) (uint64, bool) {
	if a.b == nil || len(a.b) < off+8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(a.b[off:]), true
}
func (a acct) emitted() uint64           { v, _ := a.field(0); return v }
func (a acct) lost() uint64              { v, _ := a.field(8); return v }
func (a acct) lostBytes() (uint64, bool) { return a.field(16) }
func (a acct) fallback() (uint64, bool)  { return a.field(24) }
func (a acct) flows() (uint32, bool) {
	if len(a.b) < 44 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(a.b[40:]), true
}

// reserveStat sums one index of the per-CPU xh_reserve_stats array.
func reserveStat(m *cebpf.Map, idx uint32) uint64 {
	if m == nil {
		return 0
	}
	var per []uint64
	if err := m.Lookup(idx, &per); err != nil {
		return 0
	}
	var sum uint64
	for _, v := range per {
		sum += v
	}
	return sum
}

func scopeStat(m *cebpf.Map, idx uint32) uint64 { return reserveStat(m, idx) }

// ---------------------------------------------------------------- main

func main() {
	if os.Getenv("SCOPE_WORKER") == "1" {
		worker()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_SCOPE") != "1" {
		fmt.Println("REFUSED: scopehard fixture requires disposable guest init parent")
		os.Exit(125)
	}
	_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 200000, Max: 200000})

	// A peer that accepts, reads and closes (out of scope: the fixture itself is
	// in the root cgroup).
	drain, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fatal("listen", err)
	}
	go func() {
		for {
			c, err := drain.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	port := strconv.Itoa(drain.Addr().(*net.TCPAddr).Port)
	portNum := uint16(drain.Addr().(*net.TCPAddr).Port)

	const root = "/sys/fs/cgroup/xhelix.slice"
	sliceA, sliceB := root+"/xhelix-hardA.slice", root+"/xhelix-hardB.slice"
	unitA, unitB := sliceA+"/a.service", sliceB+"/b.service"
	ghost := root + "/xhelix-hardghost.slice/g.service" // NOT registered
	// A previous run leaves its slices behind. The fresh-slice checks are only
	// meaningful if those slices do NOT exist at sensor start (a slice that exists
	// is loaded at start, which hides the blind window), so remove them first.
	_ = unix.Rmdir(unitA + "/th")
	for i := 0; i < 40; i++ {
		p := fmt.Sprintf("%s/xhelix-hardfresh%d.slice", root, i)
		_ = unix.Rmdir(p + "/f.service")
		_ = unix.Rmdir(p)
	}
	for _, d := range []string{unitA, unitB, ghost} {
		mkdir(d)
	}
	const freshN = 40
	registered := []string{sliceA, sliceB}
	var fresh []string // slices registered by NAME that do not exist yet
	for i := 0; i < freshN; i++ {
		p := fmt.Sprintf("%s/xhelix-hardfresh%d.slice", root, i)
		fresh = append(fresh, p)
		registered = append(registered, p)
	}

	// A 1 MiB ring so an overload can be forced. The userspace refresh is 5 s:
	// the fresh-slice check runs within one interval, so only the kernel hook
	// can bring a new slice in scope in time.
	sensor := ebpf.New(ebpf.Config{ObjectPath: "/usr/lib/xhelix/xhelix-progs.o", ScopeRefresh: 5 * time.Second, RingbufSizeMB: 1,
		ScopeSlices: func() []string { return append([]string(nil), registered...) }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan model.Event, 1024)
	if err := sensor.Start(ctx, out); err != nil {
		fatal("sensor start", err)
	}
	t := newTally()
	var gate sync.Mutex // held by main to stall the consumer
	go func() {
		for ev := range out {
			gate.Lock()
			gate.Unlock()
			t.add(ev)
		}
	}()
	settle := func() { time.Sleep(1500 * time.Millisecond) }

	flowMap := findMap("xh_flow_agg")
	acctMap := findMap("xh_scope_acct")
	statMap := findMap("xh_reserve_stats")
	scopeStats := findMap("xh_scope_stats")
	idA, idB := cgID(sliceA), cgID(sliceB)
	workload := func(slice string) (emitted, lost uint64) {
		for _, w := range sensor.Health().ScopeWorkloads {
			if w.Slice == slice {
				return w.Emitted, w.Lost
			}
		}
		return 0, 0
	}
	settle()

	// ===== 1. new-slice blind window =====
	// Create a registered slice and put a process in it IMMEDIATELY (clone3 with
	// CLONE_INTO_CGROUP: the child is in the new cgroup before its first
	// instruction), microseconds after mkdir returns. Every exec and connect
	// must be seen. The fixture's userspace refresh is 5 s, so only the kernel
	// can have put the new slice in scope.
	t.reset()
	type ran struct {
		unit string
		took time.Duration
	}
	var runs []ran
	startFresh := time.Now()
	for i := 0; i < freshN/2; i++ {
		unit := fresh[i] + "/f.service"
		t0 := time.Now()
		mkdir(unit) // creates the slice, then the unit below it
		if err := runIn(unit, "SCOPE_EXECS=3", "SCOPE_CONNECTS=2", "SCOPE_PORT="+port); err != nil {
			fatal("fresh worker", err)
		}
		runs = append(runs, ran{unit, time.Since(t0)})
	}
	freshWall := time.Since(startFresh)
	settle()
	missed, seenAll := 0, 0
	for _, r := range runs {
		id := cgID(r.unit)
		if t.spawnOf(id) == 4 && t.connectOf(id) >= 2 {
			seenAll++
		} else {
			missed++
		}
	}
	check("h1_new_slice_first_process_fully_seen", missed == 0 && freshWall < 5*time.Second,
		fmt.Sprintf("%d fresh slices, processes started right after mkdir: fully seen=%d missed=%d (wall %s, < the 5s userspace refresh)", len(runs), seenAll, missed, freshWall.Round(time.Millisecond)))
	// recreated slice: new cgroup id, again immediately
	missedRe := 0
	var reRuns []string
	startRe := time.Now()
	for i := 0; i < freshN/2; i++ {
		slice := fresh[i]
		unit := slice + "/f.service"
		for _, d := range []string{unit, slice} {
			if err := unix.Rmdir(d); err != nil {
				fatal("rmdir "+d, err)
			}
		}
		mkdir(unit)
		if err := runIn(unit, "SCOPE_EXECS=3", "SCOPE_CONNECTS=2", "SCOPE_PORT="+port); err != nil {
			fatal("recreated worker", err)
		}
		reRuns = append(reRuns, unit)
	}
	reWall := time.Since(startRe)
	settle()
	for _, u := range reRuns {
		id := cgID(u)
		if !(t.spawnOf(id) == 4 && t.connectOf(id) >= 2) {
			missedRe++
		}
	}
	check("h1_recreated_slice_first_process_fully_seen", missedRe == 0 && reWall < 5*time.Second,
		fmt.Sprintf("%d slices removed and recreated, process started right after mkdir: missed=%d (wall %s)", len(reRuns), missedRe, reWall.Round(time.Millisecond)))
	// An unregistered slice created the same way stays out of scope.
	t.reset()
	_ = runIn(ghost, "SCOPE_EXECS=5", "SCOPE_CONNECTS=1", "SCOPE_PORT="+port)
	settle()
	check("h1_unregistered_slice_stays_out_of_scope", t.total == 0, fmt.Sprintf("events=%d", t.total))
	fmt.Printf("HARD_OBSERVED slices_put_in_scope_by_cgroup_mkdir=%d\n", scopeStat(scopeStats, 2))
	// let the userspace refresh adopt what the kernel registered, then check it
	// neither leaks nor loses accounting
	time.Sleep(6 * time.Second)
	hh := sensor.Health()
	freshWorkloads := 0
	for _, w := range hh.ScopeWorkloads {
		if strings.Contains(w.Slice, "hardfresh") && w.Emitted > 0 {
			freshWorkloads++
		}
	}
	check("h1_kernel_registered_slices_are_accounted", freshWorkloads == freshN/2 && hh.ScopeSlices == 2+freshN/2,
		fmt.Sprintf("fresh workloads with events in Health=%d (want %d) slices_in_scope=%d (want %d)", freshWorkloads, freshN/2, hh.ScopeSlices, 2+freshN/2))

	// ===== 7. cgroup-move hook =====
	var moveProg []string
	for _, p := range hh.Programs {
		if strings.Contains(p.Hook, "cgroup_attach_task") || strings.Contains(p.Hook, "cgroup_mkdir") || strings.Contains(p.Hook, "cgroup_post_fork") {
			moveProg = append(moveProg, p.Hook+"="+p.State)
		}
	}
	fmt.Printf("HARD_OBSERVED cgroup_hooks=%v skipped_programs=%d\n", moveProg, hh.SkippedPrograms)
	hookState := func(h sensorHealth, hook string) string {
		for _, p := range h.Programs {
			if p.Hook == hook {
				return p.State
			}
		}
		return ""
	}
	check("h7_kprobe_is_the_primary_move_hook", hookState(hh, "kprobe/cgroup_attach_task") == "attached" && hookState(hh, "tp/cgroup/cgroup_attach_task") == "not_loaded",
		fmt.Sprintf("kprobe=%q tracepoint=%q (only one of the two is ever attached: no double reporting)", hookState(hh, "kprobe/cgroup_attach_task"), hookState(hh, "tp/cgroup/cgroup_attach_task")))
	t.reset()
	moveOut := func(dir, dst string) (string, error) {
		cmd, err := startIn(dir, "SCOPE_MOVE_TO="+dst)
		if err != nil {
			return "", err
		}
		o, err := cmd.Output()
		pid := ""
		fmt.Sscanf(string(o), "MOVED pid=%s", &pid)
		return pid, err
	}
	sliceIDA := strconv.FormatUint(idA, 10)
	pidOut, err := moveOut(unitA, "/sys/fs/cgroup")
	settle()
	got := t.takeMoves()
	check("h7_leaving_the_slice_reported_exactly_once", err == nil && len(got) == 1 && got[0]["target_pid"] == pidOut && got[0]["src_slice_id"] == sliceIDA && got[0]["dst_cgroup_id"] == "1",
		fmt.Sprintf("events=%v mover_pid=%s", got, pidOut))
	childOut := func(dir, dst string) (string, error) {
		cmd, err := startIn(dir, "SCOPE_MOVE_CHILD_TO="+dst)
		if err != nil {
			return "", err
		}
		o, err := cmd.Output()
		pid := ""
		fmt.Sscanf(string(o), "MOVED pid=%s", &pid)
		return pid, err
	}
	childPid, err := childOut(unitA, "/sys/fs/cgroup")
	settle()
	got = t.takeMoves()
	check("h7_workload_moving_another_task_reported", err == nil && len(got) == 1 && got[0]["target_pid"] == childPid && got[0]["src_slice_id"] == sliceIDA,
		fmt.Sprintf("events=%v moved child pid=%s", got, childPid))
	_, err = moveOut(ghost, "/sys/fs/cgroup")
	settle()
	got = t.takeMoves()
	check("h7_out_of_scope_move_not_reported", err == nil && len(got) == 0, fmt.Sprintf("events=%v", got))

	// ===== threads of one process in different cgroups (cgroup.threads) =====
	threaded := unitA + "/th"
	mkdir(threaded)
	if err := os.WriteFile(threaded+"/cgroup.type", []byte("threaded"), 0o644); err != nil {
		fatal("make threaded cgroup", err)
	}
	t.reset()
	cmd, err := startIn(unitA, "SCOPE_THREAD_TO="+threaded, "SCOPE_PORT="+port)
	if err != nil {
		fatal("thread worker", err)
	}
	tout, _ := cmd.Output()
	settle()
	var tid, tgid string
	fmt.Sscanf(string(tout), "THREAD_MOVED tid=%s tgid=%s", &tid, &tgid)
	tgid = strings.TrimPrefix(tgid, "tgid=")
	tid = strings.TrimSuffix(strings.TrimPrefix(tid, "tid="), " ")
	idTh := cgID(threaded)
	got = t.takeMoves()
	// the exec'd children and the connects run from the moved thread: its
	// cgroup is below the slice, so they are in scope
	check("h_thread_in_other_cgroup_events_seen", t.spawnOf(idTh) == 5 && t.connectOf(idTh) >= 3,
		fmt.Sprintf("moved thread's execs seen=%d (want 5) connects seen=%d (want >=3) out=%q", t.spawnOf(idTh), t.connectOf(idTh), strings.TrimSpace(string(tout))))
	moveOK := len(got) == 1 && got[0]["src_slice_id"] == sliceIDA && got[0]["dst_cgroup_id"] == strconv.FormatUint(idTh, 10) && (got[0]["target_pid"] == tid || got[0]["target_pid"] == tgid)
	check("h_thread_move_is_reported", moveOK, fmt.Sprintf("events=%v tid=%s tgid=%s (the tracepoint reports the thread id, the kprobe the thread-group id)", got, tid, tgid))

	// ===== 2. flow bytes at close =====
	// (a) the LAST close of a workload's socket is done by a process outside
	// every workload.
	t.reset()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		fatal("socketpair", err)
	}
	holderEnd, closerEnd := os.NewFile(uintptr(pair[1]), "holder"), os.NewFile(uintptr(pair[0]), "closer")
	// the closer runs in the fixture's own cgroup (no workload)
	ccmd, _ := startIn("", "SCOPE_CLOSER=1")
	ccmd.ExtraFiles = []*os.File{closerEnd}
	cin, _ := ccmd.StdinPipe()
	cout, _ := ccmd.StdoutPipe()
	if err := ccmd.Start(); err != nil {
		fatal("closer start", err)
	}
	h := startHolder(unitA, port, 5001, []*os.File{holderEnd})
	holderEnd.Close()
	closerEnd.Close()
	h.do("pass") // the workload hands its socket to the outsider and drops its own copy
	crd := bufio.NewReader(cout)
	if line, err := crd.ReadString('\n'); err != nil || !strings.HasPrefix(line, "READY") {
		fatal("closer not ready: "+line, err)
	}
	h.finish()
	time.Sleep(300 * time.Millisecond)
	before, _ := t.port(port)
	fmt.Fprintln(cin, "close") // the last reference: tcp_close runs in the OUTSIDE process
	if _, err := crd.ReadString('\n'); err != nil {
		fatal("closer ack", err)
	}
	_ = ccmd.Wait()
	settle()
	after, ev := t.port(port)
	check("h2_close_by_out_of_scope_process_keeps_the_bytes", after == 5001,
		fmt.Sprintf("bytes reported before close=%d after close=%d want 5001 (%d events)", before, after, ev))

	// (b) the ring is more than half full at close. Stall the consumer, fill the
	// ring from the other workload until the kernel starts shedding LOW events,
	// then close the held flow.
	t.reset()
	h = startHolder(unitA, port, 5001, nil)
	low0 := reserveStat(statMap, 5)
	gate.Lock()
	rounds := 0
	// Keep going until the kernel has shed LOW events in several consecutive
	// rounds: the reader is blocked and the ring really is more than half full
	// (a single shed could be a transient while the reader still drains).
	for consecutive := 0; consecutive < 4 && rounds < 400; rounds++ {
		prev := reserveStat(statMap, 5)
		_ = runIn(unitB, "SCOPE_CONNECTS=20", "SCOPE_PORT="+port)
		if reserveStat(statMap, 5) > prev {
			consecutive++
		} else {
			consecutive = 0
		}
	}
	for i := 0; i < 20; i++ { // margin: well past half full, below full
		_ = runIn(unitB, "SCOPE_CONNECTS=20", "SCOPE_PORT="+port)
	}
	shed := reserveStat(statMap, 5) - low0
	shedBefore := reserveStat(statMap, 5)
	if os.Getenv("HARD_DEBUG") != "" {
		fmt.Printf("HARD_DEBUG %s CLOSE ISSUED local_port=%s\n", time.Now().Format("05.000"), h.local)
	}
	h.do("close")
	shedAtClose := reserveStat(statMap, 5) - shedBefore
	gate.Unlock()
	h.finish()
	settle()
	settle()
	got5, ev5 := t.port(port)
	fmt.Printf("HARD_OBSERVED LOW events shed by the close itself (flow report + close record)=%d\n", shedAtClose)
	check("h2_close_with_ring_over_half_full_keeps_the_bytes", shed > 0 && got5 >= 5001,
		fmt.Sprintf("LOW events shed by the kernel before the close=%d (ring >50%% full, %d fill rounds); flow bytes reported=%d want >=5001 (%d events)", shed, rounds, got5, ev5))
	_, lostA := workload(sliceA)
	_, lostB := workload(sliceB)
	fmt.Printf("HARD_OBSERVED after_ring_fill kernel_lost A=%d B=%d\n", lostA, lostB)
	settle()

	// ===== 3. flow identity =====
	t.reset()
	h = startHolder(unitA, port, 5001, nil)
	e, ok, why := findFlow(flowMap, mustPort(h.local))
	if !ok {
		check("h3_entry_records_the_flow_identity", false, why)
	} else {
		check("h3_entry_records_the_flow_identity", e.slice() == idA && e.dport() == portNum, fmt.Sprintf("owner=%d (slice %d) dport=%d (peer %d) pending=%d", e.slice(), idA, e.dport(), portNum, e.pending()))
		// forge: this entry now looks like it was left behind by ANOTHER flow
		// (port 7777) on a reused socket address
		e.setDport(7777)
		if err := flowMap.Update(e.key, e.val, cebpf.UpdateExist); err != nil {
			fatal("forge entry", err)
		}
		h.do("poke 100")
		settle()
		stale, _ := t.port("7777")
		mine, _ := t.port(port)
		check("h3_stale_entry_is_reported_as_the_old_flow", stale == 5000 && mine == 101,
			fmt.Sprintf("old flow's pending reported as port 7777: %d (want 5000); this flow so far: %d (want 1+100)", stale, mine))
		h.do("close")
		settle()
		mine, _ = t.port(port)
		check("h3_new_flow_not_polluted_by_the_old_bytes", mine == 101, fmt.Sprintf("this flow total=%d want 101 (a merged entry would report 5101)", mine))
	}
	h.finish()

	// a second workload using the same socket address: the entry's owner differs
	t.reset()
	h = startHolder(unitA, port, 5001, nil)
	e, ok, why = findFlow(flowMap, mustPort(h.local))
	if !ok {
		check("h3_other_workload_on_entry_charged_to_owner", false, why)
	} else {
		eBefore, _ := readAcct(acctMap, idB)
		aBefore, _ := readAcct(acctMap, idA)
		e.setSlice(idB) // the entry says workload B owns it
		if err := flowMap.Update(e.key, e.val, cebpf.UpdateExist); err != nil {
			fatal("forge owner", err)
		}
		h.do("poke 100") // A touches it: the stale B-owned 5000 bytes are reported, charged to B
		settle()
		eAfter, _ := readAcct(acctMap, idB)
		aAfter, _ := readAcct(acctMap, idA)
		stale, _ := t.port(port)
		check("h3_other_workload_on_entry_charged_to_owner", eAfter.emitted() > eBefore.emitted() && stale == 5101,
			fmt.Sprintf("workload B (stored owner) emitted %d -> %d (want +1); A emitted %d -> %d; flow bytes=%d want 5101", eBefore.emitted(), eAfter.emitted(), aBefore.emitted(), aAfter.emitted(), stale))
	}
	h.do("close")
	h.finish()
	settle()

	// socket churn: many short flows, none may take another's bytes or lose its own
	t.reset()
	const churn = 1500
	var churnWG sync.WaitGroup
	for g := 0; g < 3; g++ {
		churnWG.Add(1)
		go func() {
			defer churnWG.Done()
			for i := 0; i < churn/3; i++ {
				hh := startHolder(unitA, port, 7, nil)
				hh.do("close")
				hh.finish()
			}
		}()
	}
	churnWG.Wait()
	settle()
	cb, _ := t.port(port)
	check("h3_socket_churn_exact_bytes", cb == uint64(churn)*7, fmt.Sprintf("sum over %d short flows=%d want %d (address reuse across %d sockets; the forged-entry checks above are the deterministic reuse proof)", churn, cb, churn*7, churn))

	// ===== 4. u32 clamp =====
	t.reset()
	h = startHolder(unitA, port, 5001, nil)
	e, ok, why = findFlow(flowMap, mustPort(h.local))
	if !ok {
		check("h4_pending_above_4gib_is_reported_not_dropped", false, why)
		check("h4_unreportable_remainder_is_counted", false, why)
	} else {
		const six = uint64(6) << 30
		e.setPending(six)
		e.setLast(0) // due now
		if err := flowMap.Update(e.key, e.val, cebpf.UpdateExist); err != nil {
			fatal("forge pending", err)
		}
		h.do("poke 1")
		settle()
		sum, ev := t.port(port)
		check("h4_pending_above_4gib_is_reported_not_dropped", sum == 1+six+1, fmt.Sprintf("reported=%d want %d (%d events)", sum, 1+six+1, ev))
		// beyond what two u32 reports can carry, at close: counted as lost bytes
		e2, ok2, _ := findFlow(flowMap, mustPort(h.local))
		if ok2 {
			const nine = uint64(9) << 30
			e2.setPending(nine)
			if err := flowMap.Update(e2.key, e2.val, cebpf.UpdateExist); err != nil {
				fatal("forge pending 9GiB", err)
			}
			a0, _ := readAcct(acctMap, idA)
			lb0, _ := a0.lostBytes()
			h.do("close")
			settle()
			a1, _ := readAcct(acctMap, idA)
			lb1, has := a1.lostBytes()
			want := nine - 2*0xffffffff
			check("h4_unreportable_remainder_is_counted", has && lb1-lb0 == want, fmt.Sprintf("lost_bytes +%d want +%d (9GiB held, two 4GiB-1 reports written)", lb1-lb0, want))
		}
	}
	h.finish()
	settle()

	// ===== 5. one workload floods, the other keeps working =====
	// The consumer is stalled (a slow pipeline), A floods the ring with execs
	// while B runs a modest paced workload at the same time.
	settle()
	aE0, aL0 := workload(sliceA)
	bE0, bL0 := workload(sliceB)
	t.reset()
	gate.Lock()
	var fw sync.WaitGroup
	fw.Add(2)
	go func() { defer fw.Done(); _ = runIn(unitA, "SCOPE_EXECS=6000") }()
	go func() { defer fw.Done(); _ = runIn(unitB, "SCOPE_EXECS=150", "SCOPE_PACE_MS=20") }()
	fw.Wait()
	gate.Unlock()
	settle()
	settle()
	aE1, aL1 := workload(sliceA)
	bE1, bL1 := workload(sliceB)
	fmt.Printf("HARD_OBSERVED concurrent_flood A: emitted+%d lost+%d | B: emitted+%d lost+%d\n", aE1-aE0, aL1-aL0, bE1-bE0, bL1-bL0)
	check("h5_flooder_loses_events", aL1-aL0 > 0, fmt.Sprintf("A lost %d of %d", aL1-aL0, aL1-aL0+aE1-aE0))
	check("h5_other_workload_loses_nothing_during_the_flood", bL1 == bL0 && bE1-bE0 >= 450,
		fmt.Sprintf("B lost %d, emitted %d (150 execs = 450 events at least)", bL1-bL0, bE1-bE0))

	// ===== 6. flow-table exhaustion by one workload =====
	settle()
	t.reset()
	a0, _ := readAcct(acctMap, idA)
	fb0, hasFB := a0.fallback()
	flowsStart, _ := a0.flows() // the forged-owner checks above leave this off by one: compare against it
	b0, _ := readAcct(acctMap, idB)
	bfb0, _ := b0.fallback()
	const many = 17000
	mcmd, err := startIn(unitA, "SCOPE_MANY="+strconv.Itoa(many), "SCOPE_PORT="+port)
	if err != nil {
		fatal("many worker", err)
	}
	mIn, _ := mcmd.StdinPipe()
	mout, _ := mcmd.StdoutPipe()
	if err := mcmd.Start(); err != nil {
		fatal("many worker start", err)
	}
	mrd := bufio.NewReader(mout)
	line, err := mrd.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "READY") {
		fatal("many worker not ready: "+line, err)
	}
	settle()
	hb := startHolder(unitB, port, 5001, nil) // the other workload meanwhile
	hb.do("close")
	hb.finish()
	settle()
	a1, _ := readAcct(acctMap, idA)
	fb1, _ := a1.fallback()
	flowsA, hasFlows := a1.flows()
	b1, _ := readAcct(acctMap, idB)
	bfb1, _ := b1.fallback()
	want := uint64(many - 16384)
	check("h6_fallback_is_counted_and_bounded_per_workload", hasFB && hasFlows && fb1-fb0 >= want-50 && fb1-fb0 <= want+50 && flowsA <= 16384,
		fmt.Sprintf("workload A opened %d sockets: flow_fallback +%d (want ~%d) live flow entries=%d (cap 16384)", many, fb1-fb0, want, flowsA))
	check("h6_other_workload_not_pushed_onto_the_per_call_path", bfb1 == bfb0 && hasFB,
		fmt.Sprintf("workload B flow_fallback %d -> %d", bfb0, bfb1))
	var health6 uint64
	var seen6 []string
	for _, w := range sensor.Health().ScopeWorkloads {
		if strings.HasSuffix(w.Slice, "hardA.slice") || strings.HasSuffix(w.Slice, "hardB.slice") {
			seen6 = append(seen6, fmt.Sprintf("%s=%+v", filepath.Base(w.Slice), w))
		}
		if w.Slice == sliceA {
			health6 = healthFlowFallback(w)
		}
	}
	fmt.Printf("HARD_OBSERVED health workloads: %v\n", seen6)
	check("h6_counter_exposed_in_sensor_health", health6 >= want-50, fmt.Sprintf("Health().ScopeWorkloads[A].FlowFallback=%d (kernel map says %d)", health6, fb1))
	fmt.Fprintln(mIn, "exit")
	_ = mcmd.Wait()
	settle()
	a2, _ := readAcct(acctMap, idA)
	flowsEnd, _ := a2.flows()
	check("h6_entries_released_when_sockets_close", flowsEnd <= flowsStart, fmt.Sprintf("live flow entries: %d before the 17000 sockets, %d after they closed", flowsStart, flowsEnd))

	// ===== 7b. the tracepoint fallback =====
	// A second sensor with the cgroup_attach_task kprobe made unavailable (as it
	// would be on a kernel that inlined the function): the loader must take the
	// tracepoint, and report the degraded coverage instead of staying silent.
	_ = sensor.Stop(context.Background())
	t.reset()
	sensor2 := ebpf.New(ebpf.Config{ObjectPath: "/usr/lib/xhelix/xhelix-progs.o", ScopeRefresh: 5 * time.Second, RingbufSizeMB: 1, NoCgroupMoveKprobe: true,
		ScopeSlices: func() []string { return []string{sliceA, sliceB} }})
	out2 := make(chan model.Event, 1024)
	if err := sensor2.Start(ctx, out2); err != nil {
		fatal("sensor2 start", err)
	}
	go func() {
		for ev := range out2 {
			t.add(ev)
		}
	}()
	settle()
	h2s := sensor2.Health()
	check("h7b_kprobe_failure_is_reported_as_degraded_coverage",
		hookState(h2s, "kprobe/cgroup_attach_task") == "skipped" && hookState(h2s, "tp/cgroup/cgroup_attach_task") == "attached" && h2s.SkippedPrograms == 1 && strings.Contains(h2s.Reason, "partial coverage"),
		fmt.Sprintf("kprobe=%q tracepoint=%q skipped_programs=%d reason=%q", hookState(h2s, "kprobe/cgroup_attach_task"), hookState(h2s, "tp/cgroup/cgroup_attach_task"), h2s.SkippedPrograms, h2s.Reason))
	childPid, err = childOut(unitA, "/sys/fs/cgroup")
	settle()
	got = t.takeMoves()
	check("h7b_fallback_reports_a_workload_moving_another_task", err == nil && len(got) == 1 && got[0]["target_pid"] == childPid && got[0]["src_slice_id"] == sliceIDA && got[0]["dst_cgroup_id"] == "1",
		fmt.Sprintf("events=%v moved child pid=%s", got, childPid))
	pidIn, err := moveOut(unitA, threaded) // a move inside the slice by the process itself (stays in scope)
	settle()
	got = t.takeMoves()
	check("h7b_fallback_reports_a_move_inside_the_slice", err == nil && len(got) == 1 && got[0]["target_pid"] == pidIn && got[0]["dst_cgroup_id"] == strconv.FormatUint(idTh, 10),
		fmt.Sprintf("events=%v mover pid=%s", got, pidIn))
	pidSelf, err := moveOut(unitA, "/sys/fs/cgroup") // the case the fallback cannot see
	settle()
	got = t.takeMoves()
	fmt.Printf("HARD_OBSERVED fallback_known_limit: a process moving ITSELF out of its slice: events=%d (pid %s, err=%v); the kprobe primary reports it (h7_leaving_the_slice_reported_exactly_once)\n", len(got), pidSelf, err)

	// leave the cgroup tree as found
	_ = unix.Rmdir(unitA + "/th")
	for i := 0; i < freshN; i++ {
		_ = unix.Rmdir(fresh[i] + "/f.service")
		_ = unix.Rmdir(fresh[i])
	}

	if failed != 0 {
		fmt.Printf("HARD_SUMMARY failed=%d\n", failed)
		fmt.Println("XHELIX_VM_SCOPEHARD_RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("HARD_SUMMARY failed=0")
	fmt.Println("XHELIX_VM_SCOPEHARD_RESULT=PASS")
}

func mustPort(s string) uint16 {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		fatal("port "+s, err)
	}
	return uint16(n)
}
