//go:build linux && xhelix_vm

// P2b-F cross-process hops (docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_2026-11-29.md
// §8.1 row F, §8.9). The guest has no nginx / php-fpm / mysqld, so each tier is
// a fixture speaking the REAL wire protocols over REAL kernel sockets; every
// root, ingress tag and client_request_id below is produced by the production
// sensor (unix_stream_{send,recv}msg kprobes, inet_csk_accept, tcp_*) and the
// production pipeline.Handle. The fixtures only record ground truth.
//
//	hpnginx     ONE event-driven process (goroutines): accepts real TCP clients on
//	            127.0.0.1:hpNginxPort and forwards each request as framed FastCGI
//	            (padded records, writev, FCGI_KEEP_CONN) over a pool of 2 reused
//	            upstream AF_UNIX connections to the pool; REMOTE_ADDR/PORT come from
//	            the accepted socket exactly as nginx sets them. Client-supplied
//	            headers (a forged X-Forwarded-For) ride along as HTTP_* params.
//	hpfpm       the php-fpm master: binds the unix listener (a pathname socket),
//	            spawns 2 pool workers sharing it.
//	hpphp       php-fpm-like SERIAL worker. Per request (X_MODE): exec (child
//	            hp-exec-N), connect (loopback 30000+N), db (a query of 100+N bytes
//	            on a PERSISTENT connection to the mysqld fixture).
//	hpmysqld    a TCP listener on 127.0.0.1:3306 reading queries.
//	hpattacker  a local process that connects to the unix socket itself and sends
//	            forged FastCGI (REMOTE_ADDR:PORT naming a live nginx-accepted
//	            connection; a split BEGIN/PARAMS write; a tuple nobody accepted).
//	hpevil      a process that LISTENS, ACCEPTS ITS OWN connection (self-connect
//	            from a chosen source port) and forges PARAMS naming it, so every
//	            join proof except "the writer is a web server" holds. Run from a
//	            copy at /tmp/hp-evil/nginx (not allowlisted: refused) and, as the
//	            control, from an allowlisted copy (joins: the documented residual).
//
// Web-server identity: the join only accepts a writer whose kernel-observed exec
// path is in the client allowlist (sensors.fcgi.client_exes). The guest has one
// fixture binary, so each "web server" is a COPY of it exec'd from its own path;
// hpClientExes() is the allowlist handed to the tracker.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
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

	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/sensors/ebpf"
)

const (
	hpSockSlow  = "/tmp/xh-fpm-slow.sock"  // worker reads >= 8.5 s after the client wrote
	hpSockStale = "/tmp/xh-fpm-stale.sock" // single worker that abandons requests mid-record
	hpSlowPort  = 18082
	hpEvilPort  = 18090
	hpOKDir     = "/tmp/hp-ok"
	hpEvilDir   = "/tmp/hp-evil"
	hpFpmBin    = hpOKDir + "/php-fpm" // matches the worker-exe refresh trigger
	hpNginxBin  = hpOKDir + "/nginx"   // allowlisted web server
	hpNginx2Bin = hpOKDir + "/nginx2"  // allowlisted: a second process of a web-server exe
	hpNginx3Bin = hpOKDir + "/nginx3"  // allowlisted: the slow-pool web server
	hpEvilBin   = hpEvilDir + "/nginx" // NOT allowlisted: a copied binary named like a web server
	hpSock      = "/tmp/xh-fpm.sock"
	hpNginxPort = 18080
	hpDBPort    = 3306
	hpConnBase  = 30000
	hpClients   = 4
	hpPerClient = 10
	hpPool      = 2 // upstream (nginx -> unix) connections, hence workers busy with nginx
	hpWorkers   = 3 // + one spare worker that serves the attacker's own connections
)

// ------------------------------------------------------------- wire helpers

// hpRec is one FastCGI record padded to a multiple of 8 (as nginx does).
func hpRec(typ byte, id uint16, content []byte) []byte {
	pad := (8 - len(content)%8) % 8
	b := make([]byte, 8, 8+len(content)+pad)
	b[0], b[1] = 1, typ
	binary.BigEndian.PutUint16(b[2:], id)
	binary.BigEndian.PutUint16(b[4:], uint16(len(content)))
	b[6] = byte(pad)
	b = append(b, content...)
	return append(b, make([]byte, pad)...)
}

// hpRequest returns the head of a request (BEGIN + PARAMS + empty PARAMS) and
// the STDIN terminator, as nginx's two buffers (written with ONE writev).
func hpRequest(kv [][2]string) (head, tail []byte) {
	head = hpRec(fcgiBegin, 1, []byte{0, 1, fcgiKeepConn, 0, 0, 0, 0, 0})
	head = append(head, hpRec(fcgiParams, 1, fcgiParamBlock(kv))...)
	head = append(head, hpRec(fcgiParams, 1, nil)...)
	return head, hpRec(fcgiStdin, 1, nil)
}

func hpUnixListen(path string) (int, error) {
	_ = os.Remove(path)
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		return -1, err
	}
	_ = os.Chmod(path, 0o666)
	return fd, syscall.Listen(fd, 16)
}

func hpUnixDial(path string) (int, error) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	if err := syscall.Connect(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	// a wedged fixture must fail the check, never hang the whole VM run
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 30})
	return fd, nil
}

// hpClientExes is the web-server allowlist the tracker is built with.
func hpClientExes() []string { return []string{hpNginxBin, hpNginx2Bin, hpNginx3Bin} }

func hpEnvInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

func hpSockPath() string {
	if v := os.Getenv("HP_SOCK"); v != "" {
		return v
	}
	return hpSock
}

// hpInstall copies the fixture binary to dst (once) so it can be exec'd from its
// own canonical path.
func hpInstall(dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	src, err := os.Open(os.Args[0])
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, src); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// hpStartAt starts a fixture role from its own binary path with extra env.
func hpStartAt(role, exe string, env ...string) (*exec.Cmd, int) {
	if err := hpInstall(exe); err != nil {
		fmt.Printf("HP_ERR=install %s: %v\n", exe, err)
		return nil, 0
	}
	c := exec.Command(exe)
	c.Env = append(scEnvRole(role), env...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Start(); err != nil {
		return nil, 0
	}
	return c, c.Process.Pid
}

func hpParams(n int, mode, clientAddr, clientPort, xff string) [][2]string {
	kv := [][2]string{
		{"REQUEST_METHOD", "GET"}, {"REQUEST_URI", "/h/" + strconv.Itoa(n) + "?token=secret"},
		{"SERVER_NAME", "hp.test"}, {"HTTP_HOST", "claimed.example"}, {"SCRIPT_FILENAME", "/var/www/index.php"},
		{"SERVER_PORT", strconv.Itoa(hpEnvInt("HP_NGINX_PORT", hpNginxPort))},
		{"REMOTE_ADDR", clientAddr}, {"REMOTE_PORT", clientPort},
		{"X_N", strconv.Itoa(n)}, {"X_MODE", mode},
	}
	if xff != "" {
		kv = append(kv, [2]string{"HTTP_X_FORWARDED_FOR", xff}, [2]string{"HTTP_X_REAL_IP", xff})
	}
	return kv
}

// ------------------------------------------------------------------- roles

func hopRole(role string) {
	switch role {
	case "hpfpm":
		hpFpmRole()
	case "hpphp":
		hpPhpRole()
	case "hpnginx":
		hpNginxRole()
	case "hpmysqld":
		hpMysqldRole()
	case "hpattacker":
		hpAttackerRole()
	case "hpevil":
		hpEvilRole()
	case "hpexec":
		time.Sleep(rqExecSleep)
	}
}

func hpFpmRole() {
	lfd, err := hpUnixListen(hpSockPath())
	if err != nil {
		fmt.Printf("HP_ERR=listen %v\n", err)
		return
	}
	f := os.NewFile(uintptr(lfd), "fpm-listener")
	var cmds []*exec.Cmd
	for i := 0; i < hpEnvInt("HP_WORKERS", hpWorkers); i++ {
		c := scRole("hpphp")
		c.ExtraFiles = []*os.File{f}
		if err := c.Start(); err != nil {
			fmt.Printf("HP_ERR=worker %v\n", err)
			return
		}
		cmds = append(cmds, c)
	}
	fmt.Println("HP_FPM_READY=1")
	for _, c := range cmds {
		_ = c.Wait()
	}
}

func hpPhpRole() {
	runtime.LockOSThread()
	lfd := 3 // the inherited listener
	dbfd := -1
	for {
		cfd, _, err := syscall.Accept(lfd)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		if d := hpEnvInt("HP_READ_DELAY_MS", 0); d > 0 {
			// queue time: the web server already wrote, this worker was busy
			time.Sleep(time.Duration(d) * time.Millisecond)
		}
		hpServe(cfd, &dbfd)
		_ = syscall.Close(cfd)
	}
}

func hpServe(cfd int, dbfd *int) {
	params := map[string]string{}
	var reqID uint16
	keep := false
	for {
		h, err := rqReadN(cfd, 8)
		if err != nil {
			return
		}
		typ, id := h[1], binary.BigEndian.Uint16(h[2:])
		clen, pad := int(binary.BigEndian.Uint16(h[4:])), int(h[6])
		if typ == fcgiStdin && clen > 600 && params["X_MODE"] == "stale" {
			// abandon the request mid-record (as a killed/timed-out php-fpm child
			// does): read part of the STDIN record and close with NO final recv
			// returning 0, leaving the kernel framing state mid-record.
			_, _ = rqReadN(cfd, 600)
			return
		}
		var content []byte
		if clen+pad > 0 {
			// php-fpm reads content AND padding in one recv
			c, err := rqReadN(cfd, clen+pad)
			if err != nil {
				return
			}
			content = c[:clen]
		}
		switch typ {
		case fcgiBegin:
			reqID, params, keep = id, map[string]string{}, len(content) > 2 && content[2]&fcgiKeepConn != 0
		case fcgiParams:
			rqParseParams(content, params)
		case fcgiStdin:
			if clen > 0 {
				continue
			}
			n, _ := strconv.Atoi(params["X_N"])
			switch params["X_MODE"] {
			case "exec":
				c := rqChild("hpexec", n, "hp-exec-"+strconv.Itoa(n))
				if err := c.Start(); err != nil {
					fmt.Printf("FIXTURE_CHILD_START_ERR role=hpexec n=%d err=%v\n", n, err)
				} else {
					_ = c.Wait()
				}
			case "connect":
				rqConnect(hpConnBase + n)
			case "db":
				if *dbfd < 0 {
					fd, err := rqDial(hpDBPort)
					if err != nil {
						fmt.Printf("HP_ERR=db dial %v\n", err)
						return
					}
					*dbfd = fd
				}
				hpDBQuery(*dbfd, n)
			}
			resp := hpRec(fcgiStdout, reqID, []byte("ok"))
			resp = append(resp, hpRec(fcgiStdout, reqID, nil)...)
			resp = append(resp, fcgiEndRec(reqID)...)
			if _, err := syscall.Write(cfd, resp); err != nil {
				return
			}
			if !keep {
				return
			}
		}
	}
}

// hpDBQuery sends a COM_QUERY packet of EXACTLY 100+n bytes (the server-side
// ground truth: mysqld's received-bytes record carries that length) and waits
// for the 1-byte ack so queries of successive requests never coalesce.
func hpDBQuery(fd, n int) {
	size := 100 + n
	pkt := make([]byte, size)
	for i := range pkt {
		pkt[i] = ' '
	}
	pkt[0], pkt[1], pkt[2], pkt[3], pkt[4] = byte(size-4), byte((size-4)>>8), 0, 0, 0x03
	copy(pkt[5:], "SELECT * FROM t"+strconv.Itoa(n)+" WHERE x=1")
	_, _ = syscall.Write(fd, pkt)
	b := make([]byte, 1)
	_, _ = syscall.Read(fd, b)
}

func hpMysqldRole() {
	lfd, err := rqListen(hpDBPort)
	if err != nil {
		fmt.Printf("HP_ERR=mysqld listen %v\n", err)
		return
	}
	fmt.Println("HP_MYSQLD_READY=1")
	for {
		cfd, _, err := syscall.Accept(lfd)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		go func(fd int) {
			buf := make([]byte, 4096)
			for {
				n, err := syscall.Read(fd, buf)
				if n <= 0 || (err != nil && err != syscall.EINTR) {
					_ = syscall.Close(fd)
					return
				}
				_, _ = syscall.Write(fd, []byte{0})
			}
		}(cfd)
	}
}

// hpNginxRole: a single event-driven process. Client protocol (line based):
// "<n> <mode> <xff>\n" -> "OK <n>\n".
func hpNginxRole() {
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(hpEnvInt("HP_NGINX_PORT", hpNginxPort)))
	if err != nil {
		fmt.Printf("HP_ERR=nginx listen %v\n", err)
		return
	}
	fmt.Println("HP_NGINX_READY=1")
	idle := make(chan int, hpPool)
	var mu sync.Mutex
	dialed := 0
	getUpstream := func() int {
		for {
			select {
			case fd := <-idle:
				return fd
			default:
			}
			mu.Lock()
			if dialed < hpPool {
				dialed++
				mu.Unlock()
				fd, err := hpUnixDial(hpSockPath())
				if err != nil {
					mu.Lock()
					dialed--
					mu.Unlock()
					time.Sleep(20 * time.Millisecond)
					continue
				}
				return fd
			}
			mu.Unlock()
			select {
			case fd := <-idle:
				return fd
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			host, port, _ := net.SplitHostPort(c.RemoteAddr().String()) // from the accepted socket, as nginx does
			buf := make([]byte, 0, 256)
			one := make([]byte, 1)
			for {
				buf = buf[:0]
				for {
					if _, err := c.Read(one); err != nil {
						return
					}
					if one[0] == '\n' {
						break
					}
					buf = append(buf, one[0])
				}
				f := strings.Fields(string(buf))
				if len(f) < 2 {
					return
				}
				n, _ := strconv.Atoi(f[0])
				xff := ""
				if len(f) > 2 {
					xff = f[2]
				}
				head, tail := hpRequest(hpParams(n, f[1], host, port, xff))
				fd := getUpstream()
				if _, err := unix.Writev(fd, [][]byte{head, tail}); err != nil {
					_ = syscall.Close(fd)
					mu.Lock()
					dialed--
					mu.Unlock()
					_, _ = c.Write([]byte("ERR " + f[0] + "\n"))
					continue
				}
				ok := rqAwaitEnd(fd)
				if ok {
					idle <- fd // fastcgi keepalive: the upstream connection is reused
				} else {
					_ = syscall.Close(fd)
					mu.Lock()
					dialed--
					mu.Unlock()
				}
				_, _ = c.Write([]byte("OK " + f[0] + "\n"))
			}
		}(c)
	}
}

// hpAttackerRole: a local process (not nginx) talking to the FastCGI socket.
func hpAttackerRole() {
	runtime.LockOSThread()
	victim := os.Getenv("HP_VICTIM_PORT")
	send := func(n int, split bool, rport string) {
		fd, err := hpUnixDial(hpSock)
		if err != nil {
			fmt.Printf("HP_ERR=attacker dial %v\n", err)
			return
		}
		defer syscall.Close(fd)
		kv := hpParams(n, "exec", "127.0.0.1", rport, "")
		head, tail := hpRequest(kv)
		if split {
			begin := head[:16] // BEGIN alone in its own write, PARAMS in the next
			_, _ = syscall.Write(fd, begin)
			time.Sleep(50 * time.Millisecond)
			_, _ = syscall.Write(fd, append(head[16:], tail...))
		} else {
			_, _ = unix.Writev(fd, [][]byte{head, tail})
		}
		rqAwaitEnd(fd)
	}
	send(900, false, victim) // forged: names a LIVE nginx-accepted connection
	send(901, true, victim)  // split write: no client-side BEGIN+PARAMS framing
	send(902, false, "1")    // names a tuple nobody accepted
}

// hpEvilRole: LISTEN, ACCEPT OUR OWN connection (a self-connect from a chosen
// source port), then write BEGIN+PARAMS to the FastCGI socket naming it. The
// accept, the process generation, the unix pair and the payload hash all line
// up; only "is the writer a web server" can tell it from nginx.
func hpEvilRole() {
	runtime.LockOSThread()
	srcPort := hpEnvInt("HP_EVIL_SRC", 19999)
	n := hpEnvInt("HP_EVIL_N", 910)
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(hpEvilPort))
	if err != nil {
		fmt.Printf("HP_ERR=evil listen %v\n", err)
		return
	}
	defer ln.Close()
	done := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			done <- c
		}
	}()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: srcPort}, Timeout: 3 * time.Second}
	self, err := d.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(hpEvilPort))
	if err != nil {
		fmt.Printf("HP_ERR=evil self-connect %v\n", err)
		return
	}
	defer self.Close()
	acc := <-done
	defer acc.Close()
	time.Sleep(200 * time.Millisecond) // let the accept record reach the pipeline
	fd, err := hpUnixDial(hpSock)
	if err != nil {
		fmt.Printf("HP_ERR=evil dial %v\n", err)
		return
	}
	defer syscall.Close(fd)
	kv := hpParams(n, "exec", "127.0.0.1", strconv.Itoa(srcPort), "")
	for i := range kv {
		if kv[i][0] == "SERVER_PORT" {
			kv[i][1] = strconv.Itoa(hpEvilPort)
		}
	}
	head, tail := hpRequest(kv)
	_, _ = unix.Writev(fd, [][]byte{head, tail})
	rqAwaitEnd(fd)
}

// ------------------------------------------------------------------ harness

func hpStart(role string) (*exec.Cmd, int) {
	c := scRole(role)
	if err := c.Start(); err != nil {
		return nil, 0
	}
	return c, c.Process.Pid
}

func hpAwaitTCP(port int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond); err == nil {
			c.Close()
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func runHops(col *collector, p *pipeline.Pipeline, sensor *ebpf.Sensor, failed *bool) {
	chk := func(name string, ok bool, detail string) { check("hop_"+name, ok, detail, failed) }

	base := p.HopStats().Stats // the REQUEST suite already counted tcp requests on this pipeline
	mc, mpid := hpStart("hpmysqld")
	if mc == nil {
		chk("setup", false, "cannot start mysqld fixture")
		return
	}
	defer func() { _ = mc.Process.Kill(); _, _ = mc.Process.Wait() }()
	// P2b-F review: with no FastCGI listener on the host the unix probes must not
	// be attached at all (dbus/systemd/docker.sock run no xhelix program).
	if k := sensor.Health().FCGI; k != nil {
		chk("unix_probes_lazy_until_listener", k.UnixProbes == "lazy_pending",
			fmt.Sprintf("unix_probes=%q before any listener exists (want lazy_pending); %s", k.UnixProbes, hpUnixProgramStates(sensor)))
	}
	t0 := time.Now()
	// three php-fpm masters from a copy whose exec path matches the worker-exe
	// refresh trigger: the main pool, a slow pool (workers read 8.5 s late) and a
	// single worker that abandons requests mid-record (stale framing state)
	fc, _ := hpStartAt("hpfpm", hpFpmBin)
	if fc == nil {
		chk("setup", false, "cannot start fpm master")
		return
	}
	defer func() { _ = fc.Process.Kill(); _, _ = fc.Process.Wait() }()
	slowFpm, _ := hpStartAt("hpfpm", hpFpmBin, "HP_SOCK="+hpSockSlow, "HP_WORKERS=1", "HP_READ_DELAY_MS=8500")
	staleFpm, _ := hpStartAt("hpfpm", hpFpmBin, "HP_SOCK="+hpSockStale, "HP_WORKERS=1")
	if slowFpm == nil || staleFpm == nil {
		chk("setup", false, "cannot start the slow/stale fpm masters")
		return
	}
	defer func() {
		_ = slowFpm.Process.Kill()
		_, _ = slowFpm.Process.Wait()
		_ = staleFpm.Process.Kill()
		_, _ = staleFpm.Process.Wait()
	}()
	// the listeners appear AFTER the sensor started: the exec-triggered refresh
	// (timer is 5 s here) must arm them
	armedAll := func() bool {
		k := sensor.Health().FCGI
		if k == nil {
			return false
		}
		got := map[string]bool{}
		for _, u := range k.UnixPaths {
			if u.Armed {
				got[u.Path] = true
			}
		}
		return got[hpSock] && got[hpSockSlow] && got[hpSockStale]
	}
	armed := false
	for i := 0; i < 120 && !armed; i++ {
		armed = armedAll()
		if !armed {
			time.Sleep(100 * time.Millisecond)
		}
	}
	armedAfter := time.Since(t0)
	chk("unix_listener_armed_by_refresh", armed, fmt.Sprintf("path %s armed=%v unix_paths=%+v", hpSock, armed, sensor.Health().FCGI.UnixPaths))
	if !armed {
		return
	}
	k0 := sensor.Health().FCGI
	chk("worker_exec_triggers_refresh_before_timer", armedAfter < 4500*time.Millisecond && k0.UnixRefreshTriggers >= 1,
		fmt.Sprintf("3 listeners armed %s after the masters were exec'd (timer period 5s); refresh_triggers=%d suppressed=%d refreshes=%d", armedAfter.Round(time.Millisecond), k0.UnixRefreshTriggers, k0.UnixRefreshTriggersSuppressed, k0.UnixRefreshes))
	chk("unix_probes_attached_on_first_listener", k0.UnixProbes == "lazy_attached", fmt.Sprintf("unix_probes=%q %s", k0.UnixProbes, hpUnixProgramStates(sensor)))
	nc, npid := hpStartAt("hpnginx", hpNginxBin)
	if nc == nil || !hpAwaitTCP(hpNginxPort, 8*time.Second) || !hpAwaitTCP(hpDBPort, 4*time.Second) {
		chk("setup", false, "nginx/mysqld fixtures not listening")
		return
	}
	defer func() { _ = nc.Process.Kill(); _, _ = nc.Process.Wait() }()
	time.Sleep(300 * time.Millisecond)

	// ------------------------------------------- the load: 4 client connections
	// each sending 10 sequential requests through ONE nginx process (event driven)
	// onto a pool of 2 reused upstream unix connections.
	type clientRec struct {
		port int
		reqs []int
	}
	modes := []string{"exec", "connect", "db", "exec", "db"}
	modeOf := func(n int) string { return modes[n%len(modes)] }
	// a victim connection that stays idle: an attacker will name it
	victim, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(hpNginxPort))
	if err != nil {
		chk("setup", false, err.Error())
		return
	}
	defer victim.Close()
	victimPort := victim.LocalAddr().(*net.TCPAddr).Port

	clients := make([]*clientRec, hpClients)
	portOf := map[int]int{} // request n -> client port (ground truth)
	var pmu sync.Mutex
	var wg sync.WaitGroup
	clientErrs := 0
	for ci := 0; ci < hpClients; ci++ {
		cr := &clientRec{}
		clients[ci] = cr
		conn, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(hpNginxPort))
		if err != nil {
			chk("setup", false, err.Error())
			return
		}
		cr.port = conn.LocalAddr().(*net.TCPAddr).Port
		wg.Add(1)
		go func(ci int, conn net.Conn, cr *clientRec) {
			defer wg.Done()
			defer conn.Close()
			buf := make([]byte, 64)
			for k := 0; k < hpPerClient; k++ {
				n := ci*hpPerClient + k
				xff := ""
				if k%3 == 0 { // a forged X-Forwarded-For naming ANOTHER real connection
					xff = "127.0.0.1:" + strconv.Itoa(victimPort)
				}
				pmu.Lock()
				portOf[n] = cr.port
				cr.reqs = append(cr.reqs, n)
				pmu.Unlock()
				_, _ = fmt.Fprintf(conn, "%d %s %s\n", n, modeOf(n), xff)
				_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
				m, err := conn.Read(buf)
				if err != nil || !strings.HasPrefix(string(buf[:m]), "OK") {
					pmu.Lock()
					clientErrs++
					pmu.Unlock()
					return
				}
			}
		}(ci, conn, cr)
	}
	wg.Wait()
	total := hpClients * hpPerClient
	chk("load_answered", clientErrs == 0, fmt.Sprintf("%d requests over %d client connections, errors=%d", total, hpClients, clientErrs))

	// attacker: forged PARAMS naming the victim's live connection, a split
	// BEGIN/PARAMS write, and a tuple nobody accepted
	// (a process of an allowlisted web-server exe that is NOT the acceptor: it
	// reaches the connection-ownership proof, which is what these negatives test)
	if ac, _ := hpStartAt("hpattacker", hpNginx2Bin, "HP_VICTIM_PORT="+strconv.Itoa(victimPort)); ac != nil {
		_ = ac.Wait()
	}
	// self-accept forgery: a copy at /tmp/hp-evil/nginx (not allowlisted), then the
	// SAME role from an allowlisted exe as the control (every other proof holds)
	if ec, _ := hpStartAt("hpevil", hpEvilBin, "HP_EVIL_SRC=19999", "HP_EVIL_N=910"); ec != nil {
		_ = ec.Wait()
	}
	if ec, _ := hpStartAt("hpevil", hpNginx2Bin, "HP_EVIL_SRC=19998", "HP_EVIL_N=911"); ec != nil {
		_ = ec.Wait()
	}
	// delayed read: the web server writes now, the (only) worker of the slow pool
	// reads 8.5 s later -- beyond the old 5 s window
	slowN := 930
	slowPort := 0
	slowOK := false
	var slowErr string
	if sc, _ := hpStartAt("hpnginx", hpNginx3Bin, "HP_SOCK="+hpSockSlow, "HP_NGINX_PORT="+strconv.Itoa(hpSlowPort)); sc != nil {
		if hpAwaitTCP(hpSlowPort, 8*time.Second) {
			conn, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(hpSlowPort))
			if err == nil {
				slowPort = conn.LocalAddr().(*net.TCPAddr).Port
				_, _ = fmt.Fprintf(conn, "%d exec \n", slowN)
				_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
				buf := make([]byte, 16)
				m, rerr := conn.Read(buf)
				slowOK = rerr == nil && strings.HasPrefix(string(buf[:m]), "OK")
				if rerr != nil {
					slowErr = rerr.Error()
				}
				conn.Close()
			} else {
				slowErr = err.Error()
			}
		} else {
			slowErr = "slow nginx not listening"
		}
		_ = sc.Process.Kill()
		_, _ = sc.Process.Wait()
	}
	// stale framing state: requests abandoned mid-record on one worker thread, then
	// a clean request on a fresh connection (the kernel socket pointer is often
	// reused for it)
	hpStaleRun(hpSockStale)

	time.Sleep(2500 * time.Millisecond) // pipeline drain + slow children

	// ----------------------------------------------------------- ground truth
	events := col.snapshot()
	reqEv := map[int]model.Event{} // n -> server PARAMS event
	workerPIDs := map[int]bool{}
	for _, ev := range events {
		if ev.Tags["kind"] != "fcgi_request" || ev.Tags["fcgi_transport"] != "unix" {
			continue
		}
		u := ev.Tags["http_uri"]
		if !strings.HasPrefix(u, "/h/") {
			continue
		}
		n, _ := strconv.Atoi(strings.TrimPrefix(u, "/h/"))
		reqEv[n] = ev
		if n < hpClients*hpPerClient { // the attacker's requests run on the spare worker
			workerPIDs[int(ev.PID)] = true
		}
	}
	st := p.HopStats()
	fmt.Printf("HOP_STATS %+v\n", st.Stats)
	fmt.Printf("HOP_KERNEL %+v\n", *st.Kernel)

	legit := 0
	for n := 0; n < total; n++ {
		if _, ok := reqEv[n]; ok {
			legit++
		}
	}
	chk("params_events_captured_over_unix", legit == total && len(workerPIDs) == hpPool,
		fmt.Sprintf("server PARAMS events=%d want %d; worker processes=%d want %d (kernel unix_server_recvs=%d client_captures=%d client_refused=%d)",
			legit, total, len(workerPIDs), hpPool, st.Kernel.UnixServerRecv, st.Kernel.UnixClientCapture, st.Kernel.UnixClientRefused))

	// every request joined to THE client connection that caused it
	joined, wrongPort, wrongConn, noIngress, xffUsed := 0, 0, 0, 0, 0
	connOfPort := map[int]string{}
	var firstBad string
	for n := 0; n < total; n++ {
		ev, ok := reqEv[n]
		if !ok {
			continue
		}
		port := strconv.Itoa(portOf[n])
		switch {
		case ev.Tags["ingress_ip"] == "":
			noIngress++
			if firstBad == "" {
				firstBad = fmt.Sprintf("n=%d not joined: %s/%s state=%s", n, ev.Tags["hop_join"], ev.Tags["hop_join_refusal"], ev.Tags["request_state"])
			}
		case ev.Tags["ingress_ip"] == "127.0.0.1" && ev.Tags["ingress_port"] == port:
			joined++
			if c, seen := connOfPort[portOf[n]]; seen && c != ev.Tags["ingress_conn_id"] {
				wrongConn++
			}
			connOfPort[portOf[n]] = ev.Tags["ingress_conn_id"]
		default:
			wrongPort++
			if firstBad == "" {
				firstBad = fmt.Sprintf("n=%d ingress=%s:%s want 127.0.0.1:%s", n, ev.Tags["ingress_ip"], ev.Tags["ingress_port"], port)
			}
		}
		if ev.Tags["ingress_port"] == strconv.Itoa(victimPort) {
			xffUsed++
		}
	}
	chk("all_requests_joined_to_their_client_connection", joined == total && wrongPort == 0 && noIngress == 0,
		fmt.Sprintf("joined_correct=%d/%d wrong_port=%d not_joined=%d %s", joined, total, wrongPort, noIngress, firstBad))
	conns := map[string]bool{}
	for _, c := range connOfPort {
		conns[c] = true
	}
	chk("one_ingress_conn_per_client_connection", wrongConn == 0 && len(conns) == hpClients,
		fmt.Sprintf("distinct ingress_conn_id=%d want %d, inconsistent=%d", len(conns), hpClients, wrongConn))
	chk("forged_xff_ignored", xffUsed == 0, fmt.Sprintf("requests whose ingress followed the forged X-Forwarded-For (victim port %d)=%d of %d carrying one", victimPort, xffUsed, (total+2)/3))

	// effects carry the request root AND ingress of the request that caused them
	correct, wrong, missing := 0, 0, 0
	sawEff := map[string]int{}
	judge := func(n int, ev model.Event, what string) {
		pe, ok := reqEv[n]
		sawEff[what+"#"+strconv.Itoa(n)]++
		if !ok {
			return
		}
		if rqNone(ev.Tags["root_id"]) {
			missing++
			return
		}
		if ev.Tags["root_id"] == pe.Tags["root_id"] && ev.Tags["request_id"] == pe.Tags["request_id"] && ev.Tags["chain_id"] == pe.Tags["chain_id"] &&
			ev.Tags["ingress_ip"] == "127.0.0.1" && ev.Tags["ingress_port"] == strconv.Itoa(portOf[n]) && ev.Tags["ingress_conn_id"] == pe.Tags["ingress_conn_id"] {
			correct++
			return
		}
		wrong++
		if firstBad == "" {
			firstBad = fmt.Sprintf("n=%d %s root=%s/%s ingress=%s:%s want root %s ingress 127.0.0.1:%d", n, what,
				ev.Tags["root_id"], ev.Tags["request_id"], ev.Tags["ingress_ip"], ev.Tags["ingress_port"], pe.Tags["root_id"], portOf[n])
		}
	}
	for n := 0; n < total; n++ {
		for _, ev := range events {
			switch {
			case modeOf(n) == "exec" && ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && rqTokenIn(ev.Tags["argv"], "hp-exec-"+strconv.Itoa(n)):
				judge(n, ev, "exec")
			case modeOf(n) == "connect" && workerPIDs[int(ev.PID)] && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(hpConnBase+n):
				judge(n, ev, "connect")
			}
		}
	}
	missEff := 0
	for n := 0; n < total; n++ {
		switch modeOf(n) {
		case "exec":
			if sawEff["exec#"+strconv.Itoa(n)] == 0 {
				missEff++
			}
		case "connect":
			if sawEff["connect#"+strconv.Itoa(n)] == 0 {
				missEff++
			}
		}
	}
	effTotal := correct + wrong + missing
	if missEff > 0 {
		for n := 0; n < total; n++ {
			if (modeOf(n) == "exec" || modeOf(n) == "connect") && sawEff[modeOf(n)+"#"+strconv.Itoa(n)] == 0 {
				raw := 0
				for _, ev := range col.rawSnapshot() {
					if ev.Sensor == "ebpf.net" && ev.Tags["dst_port"] == strconv.Itoa(hpConnBase+n) {
						raw++
						firstBad += fmt.Sprintf(" raw{pid=%d tid=%d sport=%q dup=%q}", ev.PID, ev.TID, ev.Tags["src_port"], ev.Tags["connect_duplicate"])
					}
				}
				firstBad += fmt.Sprintf(" MISSING n=%d mode=%s raw_connect_records=%d", n, modeOf(n), raw)
				missDiag(col, "hop", "hp-exec-"+strconv.Itoa(n))
			}
		}
	}
	chk("effects_carry_request_and_ingress_of_their_client", wrong == 0 && missing == 0 && correct == effTotal && missEff == 0 && effTotal >= 24,
		fmt.Sprintf("effects judged=%d correct=%d wrong=%d unrooted=%d requests_without_effect=%d %s", effTotal, correct, wrong, missing, missEff, firstBad))

	// --------------------------------------------------------------- DB hop
	// mysqld-side received-bytes records: bytes == 100+n names the request.
	dbJoined, dbWrong, dbMissing, dbSeen := 0, 0, 0, 0
	dbReqN := 0
	for n := 0; n < total; n++ {
		if modeOf(n) == "db" {
			dbReqN++
		}
	}
	seenN := map[int]bool{}
	for _, ev := range events {
		if int(ev.PID) != mpid || ev.Sensor != "ebpf.net" || ev.Tags["kind"] != "net_bytes" || ev.Tags["dir"] != "in" {
			continue
		}
		b, _ := strconv.Atoi(ev.Tags["bytes"])
		n := b - 100
		pe, ok := reqEv[n]
		if !ok || modeOf(n) != "db" {
			continue
		}
		dbSeen++
		seenN[n] = true
		switch {
		case ev.Tags["client_request_id"] == "":
			dbMissing++
		case ev.Tags["client_request_id"] == pe.Tags["request_id"] && ev.Tags["client_chain_id"] != "" &&
			ev.Tags["client_ingress_port"] == strconv.Itoa(portOf[n]) && ev.Tags["client_request_basis"] == "query_time" &&
			ev.Tags["client_pid"] == strconv.Itoa(int(pe.PID)):
			dbJoined++
		default:
			dbWrong++
			if firstBad == "" {
				firstBad = fmt.Sprintf("db n=%d client_request_id=%s want %s ingress=%s want %d", n, ev.Tags["client_request_id"], pe.Tags["request_id"], ev.Tags["client_ingress_port"], portOf[n])
			}
		}
	}
	chk("db_server_query_carries_client_request_persistent_conn", dbJoined == dbReqN && dbWrong == 0 && dbMissing == 0 && len(seenN) == dbReqN,
		fmt.Sprintf("mysqld received-bytes records joined=%d/%d wrong=%d unjoined=%d distinct requests=%d (2 persistent worker->mysqld connections serve all %d db requests) %s",
			dbJoined, dbReqN, dbWrong, dbMissing, len(seenN), dbReqN, firstBad))
	// accept records: client request current when the connection OPENED
	acceptOK, acceptJoined, acceptRefused := 0, 0, 0
	firstDB := map[int]int{} // worker pid -> the db request it served FIRST (kernel time; clients run concurrently)
	for n := 0; n < total; n++ {
		if pe, ok := reqEv[n]; ok && modeOf(n) == "db" {
			cur, seen := firstDB[int(pe.PID)]
			if !seen || pe.KernelIdentity.EventBootNS < reqEv[cur].KernelIdentity.EventBootNS {
				firstDB[int(pe.PID)] = n
			}
		}
	}
	for _, ev := range events {
		if int(ev.PID) != mpid || ev.Sensor != "ebpf.net" || ev.Tags["kind"] != "net_accept" {
			continue
		}
		if ev.Tags["client_request_id"] == "" {
			// the harness's own readiness probe: not a tracked worker, refused with a reason
			if ev.Tags["db_hop_refusal"] != "" {
				acceptRefused++
			}
			continue
		}
		acceptJoined++
		pidc, _ := strconv.Atoi(ev.Tags["client_pid"])
		if n, ok := firstDB[pidc]; ok && ev.Tags["client_request_id"] == reqEv[n].Tags["request_id"] && ev.Tags["client_request_basis"] == "connect_time" {
			acceptOK++
		}
	}
	chk("db_accept_carries_request_that_opened_connection", acceptJoined == hpPool && acceptOK == hpPool && acceptRefused == 1,
		fmt.Sprintf("accept records joined=%d (want %d) of which carry the OPENING request=%d; the readiness probe's accept (client not a worker) refused with a reason=%d (want 1)", acceptJoined, hpPool, acceptOK, acceptRefused))
	// client-side db_query of the worker
	dqOK, dqSeen := 0, 0
	for _, ev := range events {
		if ev.Tags["kind"] != "db_query" || !workerPIDs[int(ev.PID)] {
			continue
		}
		dqSeen++
		if ev.Tags["client_request_id"] != "" {
			dqOK++
		}
	}
	chk("db_client_query_carries_request", dqSeen >= dbReqN && dqOK == dqSeen, fmt.Sprintf("worker db_query events=%d with client_request_id=%d (want all of >=%d)", dqSeen, dqOK, dbReqN))

	// ------------------------------------------------------------ negatives
	neg := func(n int, wantRefusal string) {
		ev, ok := reqEv[n]
		name := "attacker_" + strconv.Itoa(n)
		if !ok {
			// a request the capture could not frame at all is also "not joined"; but
			// we expect the PARAMS (server side) to be seen
			chk(name, false, "server PARAMS event not seen")
			return
		}
		var eff model.Event
		effOK := false
		for _, e := range events {
			if e.Sensor == "ebpf.proc" && e.Tags["kind"] == "proc_spawn" && rqTokenIn(e.Tags["argv"], "hp-exec-"+strconv.Itoa(n)) {
				eff, effOK = e, true
			}
		}
		chk(name+"_not_joined", ev.Tags["ingress_ip"] == "" && ev.Tags["hop_join"] == "refused" && ev.Tags["hop_join_refusal"] == wantRefusal &&
			ev.Tags["request_state"] == "attached" && effOK && eff.Tags["ingress_ip"] == "" && eff.Tags["ingress_port"] == "" && !rqNone(eff.Tags["root_id"]),
			fmt.Sprintf("hop_join=%s refusal=%q (want %q) ingress=%q request_state=%s effect_seen=%v effect_ingress=%q effect_root=%s",
				ev.Tags["hop_join"], ev.Tags["hop_join_refusal"], wantRefusal, ev.Tags["ingress_ip"], ev.Tags["request_state"], effOK, eff.Tags["ingress_ip"], eff.Tags["root_id"]))
	}
	neg(900, "forged_remote")
	neg(901, "no_client_capture")
	neg(902, "no_accept")

	// --------------------------------------- trust gap: the writer must be a web server
	if evilEv, ok := reqEv[910]; ok {
		var eff model.Event
		effOK := false
		for _, e := range events {
			if e.Sensor == "ebpf.proc" && e.Tags["kind"] == "proc_spawn" && rqTokenIn(e.Tags["argv"], "hp-exec-910") {
				eff, effOK = e, true
			}
		}
		chk("writer_not_web_server_self_accept_refused", evilEv.Tags["hop_join"] == "refused" && evilEv.Tags["hop_join_refusal"] == "writer_not_web_server" &&
			evilEv.Tags["ingress_ip"] == "" && evilEv.Tags["request_state"] == "attached" && effOK && eff.Tags["ingress_ip"] == "" && !rqNone(eff.Tags["root_id"]),
			fmt.Sprintf("hpevil listened, accepted ITS OWN connection (127.0.0.1:19999) and forged PARAMS from %s: hop_join=%s refusal=%q ingress=%q request_state=%s effect_seen=%v effect_ingress=%q",
				hpEvilBin, evilEv.Tags["hop_join"], evilEv.Tags["hop_join_refusal"], evilEv.Tags["ingress_ip"], evilEv.Tags["request_state"], effOK, eff.Tags["ingress_ip"]))
	} else {
		chk("writer_not_web_server_self_accept_refused", false, "server PARAMS event for the forged request not seen")
	}
	if ctl, ok := reqEv[911]; ok {
		chk("self_accept_control_allowlisted_exe_joins", ctl.Tags["ingress_ip"] == "127.0.0.1" && ctl.Tags["ingress_port"] == "19998" && ctl.Tags["ingress_writer_exe"] == hpNginx2Bin,
			fmt.Sprintf("the SAME forgery from an allowlisted exe (%s) joins (ingress=%s:%s writer_exe=%q): socket pair, payload and accept proofs all held, so the refusal above is due to the writer exe alone; a COMPROMISED allowlisted web server remains the documented residual",
				hpNginx2Bin, ctl.Tags["ingress_ip"], ctl.Tags["ingress_port"], ctl.Tags["ingress_writer_exe"]))
	} else {
		chk("self_accept_control_allowlisted_exe_joins", false, "control request not seen")
	}
	exeOK, lvlOK := 0, 0
	for n := 0; n < total; n++ {
		if ev, ok := reqEv[n]; ok && ev.Tags["ingress_ip"] != "" {
			if ev.Tags["ingress_writer_exe"] == hpNginxBin {
				exeOK++
			}
			if ev.Tags["ingress_conn_level"] == "true" {
				lvlOK++
			}
		}
	}
	chk("ingress_tags_name_writer_exe_and_connection_level", exeOK == total && lvlOK == total,
		fmt.Sprintf("joined requests carrying ingress_writer_exe=%s: %d/%d, ingress_conn_level=true: %d/%d", hpNginxBin, exeOK, total, lvlOK, total))

	// -------------------------------- queue time is not an attack signal (old 5 s window)
	if sev, ok := reqEv[slowN]; ok {
		var cliNS uint64
		for _, ev := range events {
			if ev.Tags["kind"] == "fcgi_client" && ev.Tags["fcgi_params_hash"] == sev.Tags["fcgi_params_hash"] && ev.KernelIdentity != nil {
				cliNS = ev.KernelIdentity.EventBootNS
			}
		}
		var gap time.Duration
		if cliNS > 0 && sev.KernelIdentity.EventBootNS > cliNS {
			gap = time.Duration(sev.KernelIdentity.EventBootNS - cliNS)
		}
		chk("delayed_server_read_still_joins", slowOK && gap >= 8*time.Second && sev.Tags["ingress_ip"] == "127.0.0.1" && sev.Tags["ingress_port"] == strconv.Itoa(slowPort) && sev.Tags["hop_join"] == "",
			fmt.Sprintf("server read %s after the web server's write (old window 5s); client_conn_answered=%v ingress=%s:%s want 127.0.0.1:%d hop_join=%q refusal=%q %s",
				gap.Round(time.Millisecond), slowOK, sev.Tags["ingress_ip"], sev.Tags["ingress_port"], slowPort, sev.Tags["hop_join"], sev.Tags["hop_join_refusal"], slowErr))
	} else {
		chk("delayed_server_read_still_joins", false, "slow request's server PARAMS event not seen: "+slowErr)
	}

	// ------------------------------------------- framing state survives socket reuse
	staleSK := map[string]bool{}
	staleSeen := 0
	for n := 940; n < 946; n++ {
		if ev, ok := reqEv[n]; ok {
			staleSeen++
			staleSK[ev.Tags["fcgi_sk"]] = true
		}
	}
	if ev, ok := reqEv[950]; ok {
		reused := staleSK[ev.Tags["fcgi_sk"]]
		chk("stale_framing_state_does_not_blind_next_connection", staleSeen >= 5, fmt.Sprintf(
			"6 requests abandoned mid-record on one worker thread (%d PARAMS captured), then a clean request on a fresh connection was captured (PARAMS seen); kernel socket pointer reused by that connection=%v (distinct stale sk=%d); when reused, a framing state keyed on the pointer alone would have swallowed it as STDIN content",
			staleSeen, reused, len(staleSK)))
	} else {
		chk("stale_framing_state_does_not_blind_next_connection", false, fmt.Sprintf("the clean request after %d abandoned ones was NOT captured: stale framing state blinded the next connection", staleSeen))
	}
	st2 := p.HopStats()
	// in the victim's own name nothing was ever joined
	victimJoined := 0
	for _, ev := range hpEventsWithIngressPort(events, victimPort) {
		_ = ev
		victimJoined++
	}
	chk("victim_connection_never_joined", victimJoined == 0, fmt.Sprintf("events carrying ingress_port=%d: %d", victimPort, victimJoined))
	chk("counters", st2.JoinedToEdge >= uint64(total) && st2.Refused.ForgedRemote >= 1 && st2.Refused.NoClientCapture >= 1 && st2.Refused.NoAccept >= 1 && st2.Refused.WriterNotWebServer >= 1 &&
		st2.JoinedRatioOfJoinableDef && st2.DB.ServerJoined >= uint64(dbReqN),
		fmt.Sprintf("joined=%d joinable=%d ratio_of_joinable=%.3f refused{forged_remote=%d no_client_capture=%d no_accept=%d writer_not_web_server=%d hash_mismatch=%d pair_mismatch=%d expired=%d ambiguous=%d} db{queries=%d joined=%d server=%d/%d}",
			st2.JoinedToEdge, st2.Joinable, st2.JoinedRatioOfJoinable, st2.Refused.ForgedRemote, st2.Refused.NoClientCapture, st2.Refused.NoAccept, st2.Refused.WriterNotWebServer, st2.Refused.HashMismatch, st2.Refused.PairMismatch,
			st2.Refused.Expired, st2.Refused.Ambiguous, st2.DB.QueriesTotal, st2.DB.JoinedToClientReq, st2.DB.ServerJoined, st2.DB.ServerEventsTotal))
	// the honest denominator: EVERY php request counts, joined or not. This suite
	// sent 40 legit + attacker 3 + evil 2 + slow 1 + stale 7 = 53 unix requests and
	// no tcp; the earlier REQUEST suite's tcp requests share the pipeline, so the
	// cumulative headline is lower than the suite's own ratio and both are checked.
	wantUnix := uint64(total) + 3 + 2 + 1 + 7
	dUnix, dTCP := st2.PHPRequestsUnix-base.PHPRequestsUnix, st2.PHPRequestsTCP-base.PHPRequestsTCP
	dJoined := st2.JoinedToEdge - base.JoinedToEdge
	headline, suiteRatio := 0.0, 0.0
	if st2.PHPRequestsTotal > 0 {
		headline = float64(st2.JoinedToEdge) / float64(st2.PHPRequestsTotal)
	}
	if dUnix+dTCP > 0 {
		suiteRatio = float64(dJoined) / float64(dUnix+dTCP)
	}
	chk("honest_denominators", st2.PHPRequestsTotal == st2.PHPRequestsUnix+st2.PHPRequestsTCP && dUnix == wantUnix && dTCP == 0 &&
		st2.JoinedRatioOfAllDef && math.Abs(st2.JoinedRatioOfAll-headline) < 1e-9 && suiteRatio >= 0.7 && st2.JoinedRatioOfAll <= st2.JoinedRatioOfJoinable &&
		st2.TCPShareDef && math.Abs(st2.TCPShare-float64(st2.PHPRequestsTCP)/float64(st2.PHPRequestsTotal)) < 1e-9 && st2.UnixNoClientCaptureRateDef,
		fmt.Sprintf("this suite: unix requests=%d (want %d) tcp=%d joined=%d -> %.3f of ALL its php requests; cumulative php_requests_total=%d (unix=%d tcp=%d from the earlier REQUEST suite) joined_ratio_of_all_requests=%.3f <= joined_ratio_of_joinable=%.3f (conditional on a capture existing); tcp_share=%.3f unix_no_client_capture_rate=%.3f",
			dUnix, wantUnix, dTCP, dJoined, suiteRatio, st2.PHPRequestsTotal, st2.PHPRequestsUnix, st2.PHPRequestsTCP, st2.JoinedRatioOfAll, st2.JoinedRatioOfJoinable, st2.TCPShare, st2.UnixNoClientCaptureRate))
	chk("no_bad_refusals_in_legit_traffic", st2.Refused.HashMismatch == 0 && st2.Refused.PairMismatch == 0 && st2.Refused.Expired == 0 && st2.Refused.Ambiguous == 0 && st2.Refused.NoRemoteTuple == 0 &&
		st2.Refused.WriterExeUnknown == 0 && st2.Refused.ServerPortMismatch == 0,
		fmt.Sprintf("hash_mismatch=%d pair_mismatch=%d expired=%d ambiguous=%d no_remote_tuple=%d writer_exe_unknown=%d server_port_mismatch=%d", st2.Refused.HashMismatch, st2.Refused.PairMismatch, st2.Refused.Expired, st2.Refused.Ambiguous, st2.Refused.NoRemoteTuple, st2.Refused.WriterExeUnknown, st2.Refused.ServerPortMismatch))
	fmt.Printf("HOP_STATS_FINAL %+v\n", st2.Stats)
	_ = npid
}

// hpStaleRun sends six requests that a worker abandons MID-RECORD (it reads part
// of a 5000-byte STDIN record and closes, so the kernel framing state of that
// thread is left with ~4400 bytes "remaining"), then one clean request on a fresh
// connection.
func hpStaleRun(path string) {
	send := func(n int, mode string, abandon bool) {
		fd, err := hpUnixDial(path)
		if err != nil {
			fmt.Printf("HP_ERR=stale dial %v\n", err)
			return
		}
		defer syscall.Close(fd)
		kv := hpParams(n, mode, "127.0.0.1", "1", "")
		head, tail := hpRequest(kv)
		if !abandon {
			_, _ = unix.Writev(fd, [][]byte{head, tail})
			rqAwaitEnd(fd)
			return
		}
		hdr := []byte{1, fcgiStdin, 0, 1, 5000 >> 8, 5000 & 0xff, 0, 0}
		data := append(append([]byte{}, head...), hdr...)
		data = append(data, make([]byte, 600)...)
		_, _ = syscall.Write(fd, data)
		buf := make([]byte, 64)
		for { // until the worker closes its end
			if m, _ := syscall.Read(fd, buf); m <= 0 {
				break
			}
		}
	}
	for i := 0; i < 6; i++ {
		send(940+i, "stale", true)
	}
	send(950, "none", false)
}

func hpUnixProgramStates(sensor *ebpf.Sensor) string {
	var b strings.Builder
	for _, pr := range sensor.Health().Programs {
		if strings.Contains(pr.Hook, "unix_stream") {
			fmt.Fprintf(&b, "[%s %s %s]", pr.Hook, pr.State, pr.Reason)
		}
	}
	return b.String()
}

func hpEventsWithIngressPort(events []model.Event, port int) []model.Event {
	var out []model.Event
	for _, ev := range events {
		if ev.Tags["ingress_port"] == strconv.Itoa(port) || ev.Tags["client_ingress_port"] == strconv.Itoa(port) {
			out = append(out, ev)
		}
	}
	return out
}
