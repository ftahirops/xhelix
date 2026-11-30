//go:build linux && xhelix_vm

// P2b-E per-request chains (docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_2026-11-29.md
// §8.1 row E). The guest has no php-fpm or nginx, so both tiers are fixtures that
// speak REAL FastCGI over REAL loopback TCP to a worker listening on a FastCGI
// port (9000-9003, the only ports the production eBPF capture watches). Every
// root, chain id and request id below is produced by the production sensor and
// the production pipeline.Handle; the fixture only records ground truth.
//
//	rqworker  php-fpm-like SERIAL worker: raw blocking sockets on a locked
//	          thread (so the kernel's header-recv then content-recv pair lands on
//	          one thread, like php-fpm). Per request X_MODE decides the effect:
//	          exec (a child exec'd and waited for), connect (the worker connects),
//	          slow (a child that OUTLIVES the request and connects ~400ms later,
//	          after the worker moved on to later requests).
//	rqmux     a multiplexing-capable worker: reads two BEGIN_REQUESTs with
//	          different requestIds before answering either (overlap), then serves
//	          one ordinary request.
//	rqexec / rqslow  the children.
//
// Effects are identified by markers the harness can trust: argv[0] of the child
// (rq-exec-N / rq-slow-N) and the destination port (20000+N) of a connect. The
// request an effect belongs to is therefore known independently of xhelix; the
// check is that the event carries the root / request id / chain id of THAT
// request's PARAMS event and of no other.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/sensors"
)

const (
	rqPort       = 9000
	rqMuxPort    = 9001
	rqTotal      = 100
	rqConnBase   = 20000
	rqPrePort    = 22000
	rqMuxPortA   = 21000
	rqMuxPortB   = 21001
	rqEdgePort   = 9002 // forgery / lost-PARAMS / sanitisation worker
	rqThrPort    = 9003 // two-thread (non-serial) worker
	rqSlowSleep  = 400 * time.Millisecond
	rqExecSleep  = 60 * time.Millisecond
	rqKeepFrom   = 50 // requests >= this reuse ONE keep-conn connection
	rqSameFrom   = 30 // requests [30,32] are IDENTICAL on the wire (host+uri)
	rqSameTo     = 32
	fcgiBegin    = 1
	fcgiEnd      = 3
	fcgiParams   = 4
	fcgiStdin    = 5
	fcgiStdout   = 6
	fcgiKeepConn = 1
)

// ------------------------------------------------------------ FastCGI helpers

func fcgiRec(typ byte, id uint16, content []byte) []byte {
	b := make([]byte, 8, 8+len(content))
	b[0], b[1] = 1, typ
	binary.BigEndian.PutUint16(b[2:], id)
	binary.BigEndian.PutUint16(b[4:], uint16(len(content)))
	return append(b, content...)
}

func fcgiLen(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	return []byte{byte(n>>24) | 0x80, byte(n >> 16), byte(n >> 8), byte(n)}
}

func fcgiParamBlock(kv [][2]string) []byte {
	var b []byte
	for _, p := range kv {
		b = append(b, fcgiLen(len(p[0]))...)
		b = append(b, fcgiLen(len(p[1]))...)
		b = append(b, p[0]...)
		b = append(b, p[1]...)
	}
	return b
}

func fcgiBeginRec(id uint16, flags byte) []byte {
	return fcgiRec(fcgiBegin, id, []byte{0, 1, flags, 0, 0, 0, 0, 0}) // role RESPONDER
}

// fcgiRequestBytes is one complete request: BEGIN, PARAMS, empty PARAMS, empty STDIN.
func fcgiRequestBytes(id uint16, flags byte, kv [][2]string) []byte {
	b := fcgiBeginRec(id, flags)
	b = append(b, fcgiRec(fcgiParams, id, fcgiParamBlock(kv))...)
	b = append(b, fcgiRec(fcgiParams, id, nil)...)
	b = append(b, fcgiRec(fcgiStdin, id, nil)...)
	return b
}

func fcgiEndRec(id uint16) []byte { return fcgiRec(fcgiEnd, id, make([]byte, 8)) }

// ------------------------------------------------------------- raw sockets

func rqListen(port int) (int, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return -1, err
	}
	return fd, syscall.Listen(fd, 8)
}

func rqConnect(port int) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		fmt.Printf("FIXTURE_CONNECT_ERR port=%d stage=socket err=%v\n", port, err)
		return
	}
	// refused is fine: the connect is what we observe. Anything else means the
	// connect may never have reached the kernel hook, so say so.
	if cerr := syscall.Connect(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); cerr != nil && cerr != syscall.ECONNREFUSED {
		fmt.Printf("FIXTURE_CONNECT_ERR port=%d stage=connect err=%v\n", port, cerr)
	}
	_ = syscall.Close(fd)
}

func rqReadN(fd, n int) ([]byte, error) {
	buf := make([]byte, n)
	got := 0
	for got < n {
		m, err := syscall.Read(fd, buf[got:])
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return nil, err
		}
		if m == 0 {
			return nil, fmt.Errorf("eof")
		}
		got += m
	}
	return buf, nil
}

// rqReadRecord reads ONE record like php-fpm: the 8-byte header in one recv and
// the content in a separate recv.
func rqReadRecord(fd int) (typ byte, id uint16, content []byte, err error) {
	h, err := rqReadN(fd, 8)
	if err != nil {
		return 0, 0, nil, err
	}
	typ, id = h[1], binary.BigEndian.Uint16(h[2:])
	clen, pad := int(binary.BigEndian.Uint16(h[4:])), int(h[6])
	if clen > 0 {
		if content, err = rqReadN(fd, clen); err != nil {
			return 0, 0, nil, err
		}
	}
	if pad > 0 {
		if _, err = rqReadN(fd, pad); err != nil {
			return 0, 0, nil, err
		}
	}
	return typ, id, content, nil
}

func rqParseParams(b []byte, into map[string]string) {
	for off := 0; off < len(b); {
		rd := func() int {
			if b[off]&0x80 == 0 {
				off++
				return int(b[off-1])
			}
			n := int(b[off]&0x7f)<<24 | int(b[off+1])<<16 | int(b[off+2])<<8 | int(b[off+3])
			off += 4
			return n
		}
		nl := rd()
		vl := rd()
		into[string(b[off:off+nl])] = string(b[off+nl : off+nl+vl])
		off += nl + vl
	}
}

// ------------------------------------------------------------------ roles

func requestRole(role string) {
	switch role {
	case "rqworker":
		rqWorkerRole()
	case "rqmux":
		rqMuxRole()
	case "rqedge":
		rqEdgeRole()
	case "rqthreads":
		rqThreadsRole()
	case "rqexec":
		time.Sleep(rqExecSleep)
	case "rqslow":
		time.Sleep(rqSlowSleep)
		n, _ := strconv.Atoi(os.Getenv("RQ_N"))
		rqConnect(rqConnBase + n)
	}
}

func rqChild(role string, n int, argv0 string) *exec.Cmd {
	c := exec.Command(scSelf())
	c.Args = []string{argv0}
	c.Env = append(scEnvRole(role), "RQ_N="+strconv.Itoa(n))
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c
}

func rqWorkerRole() {
	lfd, err := rqListen(rqPort)
	if err != nil {
		fmt.Printf("RQ_LISTEN_ERR=%v\n", err)
		return
	}
	fmt.Println("RQ_LISTEN=1")
	first := true
	for {
		cfd, _, err := syscall.Accept(lfd)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		rqServeConn(cfd, &first)
		_ = syscall.Close(cfd) // the worker closes the connection (FPM does)
	}
}

func rqServeConn(cfd int, first *bool) {
	params := map[string]string{}
	var reqID uint16
	var keep bool
	for {
		typ, id, content, err := rqReadRecord(cfd)
		if err != nil {
			return
		}
		switch typ {
		case fcgiBegin:
			reqID, params, keep = id, map[string]string{}, len(content) > 2 && content[2]&fcgiKeepConn != 0
			if *first {
				*first = false
				rqConnect(rqPrePort) // effect BEFORE the worker's first request
			}
		case fcgiParams:
			rqParseParams(content, params)
		case fcgiStdin:
			if len(content) > 0 {
				continue
			}
			n, _ := strconv.Atoi(params["X_N"])
			switch params["X_MODE"] {
			case "exec":
				c := rqChild("rqexec", n, "rq-exec-"+strconv.Itoa(n))
				if err := c.Start(); err != nil {
					fmt.Printf("FIXTURE_CHILD_START_ERR role=rqexec n=%d err=%v\n", n, err)
				} else {
					_ = c.Wait()
				}
			case "connect":
				rqConnect(rqConnBase + n)
			case "slow":
				c := rqChild("rqslow", n, "rq-slow-"+strconv.Itoa(n))
				if err := c.Start(); err != nil {
					fmt.Printf("FIXTURE_CHILD_START_ERR role=rqslow n=%d err=%v\n", n, err)
				} else {
					go func() { _ = c.Wait() }()
				}
			}
			// ONE write ending in the 16-byte END_REQUEST record, like php-fpm.
			resp := fcgiRec(fcgiStdout, reqID, []byte("ok"))
			resp = append(resp, fcgiRec(fcgiStdout, reqID, nil)...)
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

func rqMuxRole() {
	lfd, err := rqListen(rqMuxPort)
	if err != nil {
		fmt.Printf("RQ_LISTEN_ERR=%v\n", err)
		return
	}
	fmt.Println("RQ_LISTEN=1")
	cfd, _, err := syscall.Accept(lfd)
	if err != nil {
		return
	}
	// Phase 1: read BOTH requests (ids 1 and 2) completely before answering.
	stdin := 0
	for stdin < 2 {
		typ, _, content, err := rqReadRecord(cfd)
		if err != nil {
			return
		}
		if typ == fcgiStdin && len(content) == 0 {
			stdin++
		}
	}
	rqConnect(rqMuxPortA) // effect while two requests are outstanding
	_, _ = syscall.Write(cfd, fcgiEndRec(1))
	_, _ = syscall.Write(cfd, fcgiEndRec(2))
	// Phase 2: one ordinary request on the same connection.
	for {
		typ, id, content, err := rqReadRecord(cfd)
		if err != nil {
			return
		}
		if typ == fcgiStdin && len(content) == 0 {
			rqConnect(rqMuxPortB)
			_, _ = syscall.Write(cfd, fcgiEndRec(id))
		}
	}
}

// -------------------------------------------------------------- harness

func rqWriteAll(fd int, b []byte) bool {
	for len(b) > 0 {
		n, err := syscall.Write(fd, b)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return false
		}
		b = b[n:]
	}
	return true
}

func rqDial(port int) (int, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	if err := syscall.Connect(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// rqAwaitEnd reads until the response's trailing END_REQUEST record (or EOF).
func rqAwaitEnd(fd int) bool {
	var acc []byte
	buf := make([]byte, 4096)
	for {
		n, err := syscall.Read(fd, buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			if len(acc) >= 16 && acc[len(acc)-16] == 1 && acc[len(acc)-15] == fcgiEnd {
				return true
			}
		}
		if err != nil && err != syscall.EINTR {
			return false
		}
		if n == 0 && err == nil {
			return len(acc) >= 16
		}
	}
}

func rqNone(v string) bool { return v == "" || v == "0" }

func rqStart(role string) (*exec.Cmd, int) {
	c := scRole(role)
	if err := c.Start(); err != nil {
		return nil, 0
	}
	return c, c.Process.Pid
}

func rqTokenIn(argv, tok string) bool {
	for _, f := range strings.Fields(argv) {
		if f == tok {
			return true
		}
	}
	return false
}

func runRequests(col *collector, p *pipeline.Pipeline, failed *bool) {
	chk := func(name string, ok bool, detail string) { check("request_"+name, ok, detail, failed) }

	// ------------------------------------------------ serial worker, 100 requests
	wc, wpid := rqStart("rqworker")
	if wc == nil {
		chk("setup", false, "cannot start worker")
		return
	}
	defer func() { _ = wc.Process.Kill(); _, _ = wc.Process.Wait() }()
	if _, ok := col.wait(8*time.Second, isKind(wpid, "ebpf.proc", "proc_spawn")); !ok {
		chk("setup", false, "worker spawn event not seen")
		return
	}
	time.Sleep(300 * time.Millisecond) // listener up
	before := p.RequestStats()

	// Unattributed phase: BEGIN only; the worker connects (pre-request effect)
	// BEFORE it has seen any PARAMS, then the rest of request 0 follows.
	type reqSpec struct {
		host, uri, mode string
	}
	specs := make([]reqSpec, rqTotal)
	modes := []string{"exec", "connect", "slow"}
	for n := range specs {
		specs[n] = reqSpec{host: "wp.test", uri: "/r/" + strconv.Itoa(n), mode: modes[n%3]}
		if n >= rqSameFrom && n <= rqSameTo {
			specs[n].uri = "/same?x=1" // identical consecutive requests
		}
	}
	reqKV := func(n int) [][2]string {
		return [][2]string{{"REQUEST_METHOD", "GET"}, {"REQUEST_URI", specs[n].uri}, {"HTTP_HOST", specs[n].host},
			{"SCRIPT_FILENAME", "/var/www/index.php"}, {"X_N", strconv.Itoa(n)}, {"X_MODE", specs[n].mode}}
	}
	sent, ended := 0, 0
	var keepFD = -1
	for n := 0; n < rqTotal; n++ {
		if n < rqKeepFrom {
			fd, err := rqDial(rqPort)
			if err != nil {
				fmt.Printf("RQ_DIAL_ERR n=%d %v\n", n, err)
				break
			}
			if n == 0 {
				rb := fcgiBeginRec(1, 0)
				_ = rqWriteAll(fd, rb)
				if _, ok := col.wait(5*time.Second, func(ev model.Event) bool {
					return int(ev.PID) == wpid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(rqPrePort)
				}); !ok {
					fmt.Println("RQ_PRE_EFFECT_NOT_SEEN")
				}
				rest := fcgiRec(fcgiParams, 1, fcgiParamBlock(reqKV(0)))
				rest = append(rest, fcgiRec(fcgiParams, 1, nil)...)
				rest = append(rest, fcgiRec(fcgiStdin, 1, nil)...)
				_ = rqWriteAll(fd, rest)
			} else {
				_ = rqWriteAll(fd, fcgiRequestBytes(1, 0, reqKV(n)))
			}
			sent++
			if rqAwaitEnd(fd) {
				ended++
			}
			_ = syscall.Close(fd)
			continue
		}
		if keepFD < 0 {
			fd, err := rqDial(rqPort)
			if err != nil {
				break
			}
			keepFD = fd
		}
		_ = rqWriteAll(keepFD, fcgiRequestBytes(1, fcgiKeepConn, reqKV(n)))
		sent++
		if rqAwaitEnd(keepFD) {
			ended++
		}
	}
	if keepFD >= 0 {
		_ = syscall.Close(keepFD)
	}
	// let slow children connect and the pipeline drain
	time.Sleep(rqSlowSleep + 1500*time.Millisecond)
	after := p.RequestStats()

	var paramsEvs []model.Event
	for _, ev := range col.snapshot() {
		if int(ev.PID) == wpid && ev.Tags["kind"] == "fcgi_request" {
			paramsEvs = append(paramsEvs, ev)
		}
	}
	chk("sent_and_answered", sent == rqTotal && ended == rqTotal, fmt.Sprintf("sent=%d answered=%d", sent, ended))
	chk("params_events_100", len(paramsEvs) == rqTotal, fmt.Sprintf("fcgi_request events=%d want %d (capture needs the real header/content recv pair)", len(paramsEvs), rqTotal))
	if len(paramsEvs) != rqTotal {
		return
	}
	rootOf := func(ev model.Event) string { return ev.Tags["root_id"] }
	roots, rids, chains := map[string]bool{}, map[string]bool{}, map[string]bool{}
	attached := 0
	for _, ev := range paramsEvs {
		if ev.Tags["request_state"] == "attached" && !rqNone(rootOf(ev)) {
			attached++
		}
		roots[rootOf(ev)], rids[ev.Tags["request_id"]], chains[ev.Tags["chain_id"]] = true, true, true
	}
	chk("all_requests_rooted", attached == rqTotal, fmt.Sprintf("attached=%d/%d", attached, rqTotal))
	chk("request_ids_unique_including_identical", len(roots) == rqTotal && len(rids) == rqTotal && len(chains) == rqTotal,
		fmt.Sprintf("distinct roots=%d request_ids=%d chain_ids=%d of %d; requests %d..%d are byte-identical (host %q uri %q)",
			len(roots), len(rids), len(chains), rqTotal, rqSameFrom, rqSameTo, specs[rqSameFrom].host, specs[rqSameFrom].uri))
	idOK := paramsEvs[rqSameFrom].Tags["http_uri"] == paramsEvs[rqSameTo].Tags["http_uri"] &&
		paramsEvs[rqSameFrom].Tags["request_id"] != paramsEvs[rqSameFrom+1].Tags["request_id"] &&
		paramsEvs[rqSameFrom+1].Tags["request_id"] != paramsEvs[rqSameTo].Tags["request_id"]
	chk("identical_requests_distinct_ids", idOK, fmt.Sprintf("ids %s %s %s", paramsEvs[rqSameFrom].Tags["request_id"], paramsEvs[rqSameFrom+1].Tags["request_id"], paramsEvs[rqSameTo].Tags["request_id"]))

	// Effects, identified by independent markers.
	events := col.snapshot()
	total, correct, wrong, missing, tail := 0, 0, 0, 0, 0
	var firstBad string
	seen := map[string]int{}
	judge := func(n int, ev model.Event, what string) {
		total++
		seen[what+"#"+strconv.Itoa(n)]++
		pe := paramsEvs[n]
		switch {
		case rqNone(rootOf(ev)):
			missing++
			if firstBad == "" {
				firstBad = fmt.Sprintf("n=%d %s: no root (state=%s)", n, what, ev.Tags["request_state"])
			}
		case rootOf(ev) == rootOf(pe) && ev.Tags["request_id"] == pe.Tags["request_id"] && ev.Tags["chain_id"] == pe.Tags["chain_id"] && ev.Tags["request_route"] == strings.SplitN(specs[n].uri, "?", 2)[0]:
			correct++
			if ev.Tags["phase"] == "request_tail" {
				tail++
			} else if ev.Tags["phase"] != "request" {
				wrong++
				if firstBad == "" {
					firstBad = fmt.Sprintf("n=%d %s: phase=%q", n, what, ev.Tags["phase"])
				}
				correct--
			}
		default:
			wrong++
			if firstBad == "" {
				firstBad = fmt.Sprintf("n=%d %s: root=%s rid=%s chain=%s route=%q, want root=%s rid=%s chain=%s", n, what,
					rootOf(ev), ev.Tags["request_id"], ev.Tags["chain_id"], ev.Tags["request_route"], rootOf(pe), pe.Tags["request_id"], pe.Tags["chain_id"])
			}
		}
	}
	slowPID := map[int]int{}
	for n := 0; n < rqTotal; n++ {
		for _, ev := range events {
			switch {
			case ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && specs[n].mode == "exec" && rqTokenIn(ev.Tags["argv"], "rq-exec-"+strconv.Itoa(n)):
				judge(n, ev, "exec")
			case ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && specs[n].mode == "slow" && rqTokenIn(ev.Tags["argv"], "rq-slow-"+strconv.Itoa(n)):
				slowPID[n] = int(ev.PID)
				judge(n, ev, "slow-child exec")
			case int(ev.PID) == wpid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && specs[n].mode == "connect" && ev.Tags["dst_port"] == strconv.Itoa(rqConnBase+n):
				judge(n, ev, "worker connect")
			}
		}
	}
	slowConnects := 0
	for n, pid := range slowPID {
		for _, ev := range events {
			if int(ev.PID) == pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(rqConnBase+n) {
				slowConnects++
				judge(n, ev, "slow-child connect (after the request ended)")
			}
		}
	}
	// every request's expected effect(s) must have been observed at least once
	// (the sensor may report one connect on more than one hook; every copy is
	// judged, so a duplicate carrying a wrong root still fails below).
	missingEff := 0
	for n := 0; n < rqTotal; n++ {
		switch specs[n].mode {
		case "exec":
			if seen["exec#"+strconv.Itoa(n)] == 0 {
				missingEff++
			}
		case "connect":
			if seen["worker connect#"+strconv.Itoa(n)] == 0 {
				missingEff++
			}
		case "slow":
			if seen["slow-child exec#"+strconv.Itoa(n)] == 0 {
				missingEff++
			}
			if seen["slow-child connect (after the request ended)#"+strconv.Itoa(n)] == 0 {
				missingEff++
			}
		}
	}
	if missingEff > 0 {
		for n := 0; n < rqTotal; n++ {
			for _, what := range []string{"exec", "worker connect", "slow-child exec", "slow-child connect (after the request ended)"} {
				if seen[what+"#"+strconv.Itoa(n)] == 0 && ((what == "exec" && specs[n].mode == "exec") || (what == "worker connect" && specs[n].mode == "connect") || (what[:4] == "slow" && specs[n].mode == "slow")) {
					fmt.Printf("LINEAGE_MISS request n=%d mode=%s what=%q\n", n, specs[n].mode, what)
					missDiag(col, "request", "rq-exec-"+strconv.Itoa(n))
					missDiag(col, "request", "rq-slow-"+strconv.Itoa(n))
				}
			}
		}
	}
	chk("all_effects_observed", missingEff == 0 && total >= 133, fmt.Sprintf("effect events judged=%d (expected >=133: 34 exec + 33 connect + 33 slow exec + 33 slow connect; missing=%d; slow connects=%d)", total, missingEff, slowConnects))
	chk("effects_carry_their_own_request", correct == total && wrong == 0 && missing == 0,
		fmt.Sprintf("effects=%d correct=%d wrong(other request / bad phase)=%d unrooted=%d %s", total, correct, wrong, missing, firstBad))
	chk("slow_children_tail_phase", tail > 0, fmt.Sprintf("effects labelled request_tail=%d (children outliving their request keep its root)", tail))

	// pre-request: no root, counted, and never one of the 100 request roots.
	pre, preOK := col.find(func(ev model.Event) bool {
		return int(ev.PID) == wpid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(rqPrePort)
	})
	chk("pre_request_worker_unattributed", preOK && rqNone(rootOf(pre)) && !roots[rootOf(pre)] && after.UnattributedWorkerEvents > before.UnattributedWorkerEvents,
		fmt.Sprintf("seen=%v root=%q unattributed %d->%d", preOK, rootOf(pre), before.UnattributedWorkerEvents, after.UnattributedWorkerEvents))

	dAmb := after.AmbiguousEvents - before.AmbiguousEvents
	dOv := after.Overlaps - before.Overlaps
	dWrong := after.WrongRequestRejected - before.WrongRequestRejected
	chk("serial_zero_ambiguous", dAmb == 0 && dOv == 0 && after.CausalSetAmbiguous == before.CausalSetAmbiguous && dWrong == 0 && after.AmbiguousRequests == before.AmbiguousRequests,
		fmt.Sprintf("ambiguous_events=%d overlaps=%d causal_set_ambiguous=%d wrong_rejected=%d", dAmb, dOv, after.CausalSetAmbiguous-before.CausalSetAmbiguous, dWrong))
	chk("serial_counters", after.RequestsSeen-before.RequestsSeen == rqTotal && after.RequestsAttached-before.RequestsAttached == rqTotal && after.Ends-before.Ends >= rqKeepFrom,
		fmt.Sprintf("requests_seen=%d attached=%d fcgi_ends=%d socket_closes=%d begins=%d", after.RequestsSeen-before.RequestsSeen, after.RequestsAttached-before.RequestsAttached,
			after.Ends-before.Ends, after.Closes-before.Closes, after.Begins-before.Begins))
	fmt.Printf("REQUEST_STATS effects=%d with_request_root=%d request_tail=%d ambiguous=%d unattributed=%d unrooted=%d ratio_all=%.4f ratio_excl_pre=%.4f\n",
		after.WorkerEventsTotal, after.WithRequestRoot, after.RequestTail, after.AmbiguousEvents, after.UnattributedWorkerEvents, after.UnrootedInRequestScope, after.RequestRootRatio, after.RequestRootRatioExclPre)

	// ---------------------------------------------------- overlap (multiplex) negative
	runRequestEdges(col, p, failed)
	mc, mpid := rqStart("rqmux")
	if mc == nil {
		chk("mux_setup", false, "cannot start mux worker")
		return
	}
	defer func() { _ = mc.Process.Kill(); _, _ = mc.Process.Wait() }()
	if _, ok := col.wait(8*time.Second, isKind(mpid, "ebpf.proc", "proc_spawn")); !ok {
		chk("mux_setup", false, "mux worker spawn event not seen")
		return
	}
	time.Sleep(300 * time.Millisecond)
	mbefore := p.RequestStats()
	kv := func(u string) [][2]string {
		return [][2]string{{"REQUEST_METHOD", "GET"}, {"REQUEST_URI", u}, {"HTTP_HOST", "wp.test"}, {"SCRIPT_FILENAME", "/var/www/index.php"}}
	}
	fd, err := rqDial(rqMuxPort)
	if err != nil {
		chk("mux_setup", false, err.Error())
		return
	}
	// two overlapping requests (different requestIds) before any END
	both := append(fcgiRequestBytes(1, fcgiKeepConn, kv("/mux/one")), fcgiRequestBytes(2, fcgiKeepConn, kv("/mux/two"))...)
	_ = rqWriteAll(fd, both)
	_, _ = col.wait(8*time.Second, func(ev model.Event) bool {
		return int(ev.PID) == mpid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(rqMuxPortA)
	})
	time.Sleep(400 * time.Millisecond) // both END_REQUESTs
	_ = rqWriteAll(fd, fcgiRequestBytes(3, fcgiKeepConn, kv("/mux/three")))
	_, _ = col.wait(8*time.Second, func(ev model.Event) bool {
		return int(ev.PID) == mpid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(rqMuxPortB)
	})
	time.Sleep(500 * time.Millisecond)
	_ = syscall.Close(fd)
	mafter := p.RequestStats()
	var mp []model.Event
	var ea, eb model.Event
	var haveA, haveB bool
	for _, ev := range col.snapshot() {
		if int(ev.PID) != mpid {
			continue
		}
		switch {
		case ev.Tags["kind"] == "fcgi_request":
			mp = append(mp, ev)
		case ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(rqMuxPortA):
			ea, haveA = ev, true
		case ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(rqMuxPortB):
			eb, haveB = ev, true
		}
	}
	chk("mux_params_events", len(mp) == 3, fmt.Sprintf("fcgi_request events=%d want 3", len(mp)))
	if len(mp) == 3 && haveA && haveB {
		r1, r3 := rootOf(mp[0]), rootOf(mp[2])
		chk("mux_overlap_not_attributed", mp[1].Tags["request_state"] == "ambiguous_overlap" && rqNone(rootOf(mp[1])) &&
			rqNone(rootOf(ea)) && rootOf(ea) != r1 && rootOf(ea) != r3 && ea.Tags["chain_id"] == "",
			fmt.Sprintf("req2 state=%q req2_root=%q effect_during_overlap root=%q chain=%q (req1 root %s, req3 root %s)", mp[1].Tags["request_state"], rootOf(mp[1]), rootOf(ea), ea.Tags["chain_id"], r1, r3))
		chk("mux_recovers_with_fresh_root", !rqNone(r3) && r3 != r1 && rootOf(eb) == r3 && eb.Tags["request_id"] == mp[2].Tags["request_id"],
			fmt.Sprintf("request3 root=%s effect root=%s (request1 root %s)", r3, rootOf(eb), r1))
	} else {
		chk("mux_overlap_not_attributed", false, fmt.Sprintf("effects seen A=%v B=%v", haveA, haveB))
	}
	chk("mux_counters", mafter.Overlaps-mbefore.Overlaps >= 1 && mafter.AmbiguousRequests-mbefore.AmbiguousRequests >= 1 && mafter.AmbiguousEvents-mbefore.AmbiguousEvents >= 1,
		fmt.Sprintf("overlaps=%d ambiguous_requests=%d ambiguous_events=%d", mafter.Overlaps-mbefore.Overlaps, mafter.AmbiguousRequests-mbefore.AmbiguousRequests, mafter.AmbiguousEvents-mbefore.AmbiguousEvents))
}

// ------------------------------------------------ marker-integrity fixtures

// rqEdgeRole is a serial php-fpm-like worker (one connection per request, closed
// after the response) on rqEdgePort. The effect of a request is a connect to
// 24000+N (N = X_N, or the BEGIN requestId when no PARAMS arrived). X_MODE
// "forgeend" additionally flushes a STDOUT record whose CONTENT ends with an
// END_REQUEST lookalike (response bytes an application controls) and performs a
// second effect (25000+N) afterwards.
func rqEdgeRole() {
	lfd, err := rqListen(rqEdgePort)
	if err != nil {
		fmt.Printf("RQ_LISTEN_ERR=%v\n", err)
		return
	}
	fmt.Println("RQ_LISTEN=1")
	for {
		cfd, _, err := syscall.Accept(lfd)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		rqEdgeServe(cfd)
		_ = syscall.Close(cfd)
	}
}

func rqEdgeServe(cfd int) {
	params := map[string]string{}
	var reqID uint16
	for {
		typ, id, content, err := rqReadRecord(cfd)
		if err != nil {
			return
		}
		switch typ {
		case fcgiBegin:
			reqID, params = id, map[string]string{}
		case fcgiParams:
			rqParseParams(content, params)
		case fcgiStdin:
			if len(content) > 0 {
				continue
			}
			n, err := strconv.Atoi(params["X_N"])
			if err != nil {
				n = int(reqID)
			}
			rqConnect(24000 + n)
			if params["X_MODE"] == "forgeend" {
				fake := fcgiEndRec(reqID) // 16 bytes, at the TAIL of this flush's STDOUT record
				_, _ = syscall.Write(cfd, fcgiRec(fcgiStdout, reqID, append([]byte("data"), fake...)))
				time.Sleep(250 * time.Millisecond)
				rqConnect(25000 + n)
			}
			resp := fcgiRec(fcgiStdout, reqID, []byte("ok"))
			resp = append(resp, fcgiRec(fcgiStdout, reqID, nil)...)
			resp = append(resp, fcgiEndRec(reqID)...)
			_, _ = syscall.Write(cfd, resp)
			return
		}
	}
}

// rqThreadsRole is a NON-SERIAL worker: two connections served concurrently by
// two OS threads of ONE process, both clients using requestId 1. Each thread
// reads its connection, and on the empty STDIN connects to 26000+idx.
func rqThreadsRole() {
	lfd, err := rqListen(rqThrPort)
	if err != nil {
		fmt.Printf("RQ_LISTEN_ERR=%v\n", err)
		return
	}
	fmt.Println("RQ_LISTEN=1")
	done := make(chan struct{}, 2)
	for idx := 0; idx < 2; idx++ {
		cfd, _, err := syscall.Accept(lfd)
		if err != nil {
			return
		}
		go func(cfd, idx int) {
			runtime.LockOSThread()
			defer func() { _ = syscall.Close(cfd); done <- struct{}{} }()
			var reqID uint16
			for {
				typ, id, content, err := rqReadRecord(cfd)
				if err != nil {
					return
				}
				switch typ {
				case fcgiBegin:
					reqID = id
				case fcgiStdin:
					if len(content) > 0 {
						continue
					}
					rqConnect(26000 + idx)
					resp := fcgiRec(fcgiStdout, reqID, []byte("ok"))
					resp = append(resp, fcgiRec(fcgiStdout, reqID, nil)...)
					resp = append(resp, fcgiEndRec(reqID)...)
					_, _ = syscall.Write(cfd, resp)
					return
				}
			}
		}(cfd, idx)
	}
	<-done
	<-done
}

func rqReadToEOF(fd int) {
	tv := syscall.Timeval{Sec: 5}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	buf := make([]byte, 4096)
	for {
		n, err := syscall.Read(fd, buf)
		if n <= 0 || (err != nil && err != syscall.EINTR) {
			return
		}
	}
}

func rqHasCtl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// runRequestEdges: forged BEGIN in a request body, forged END in a response,
// lost PARAMS, hostile PARAMS values, and two threads using requestId 1.
func runRequestEdges(col *collector, p *pipeline.Pipeline, failed *bool) {
	chk := func(name string, ok bool, detail string) { check("request_"+name, ok, detail, failed) }
	ec, epid := rqStart("rqedge")
	if ec == nil {
		chk("edge_setup", false, "cannot start edge worker")
		return
	}
	defer func() { _ = ec.Process.Kill(); _, _ = ec.Process.Wait() }()
	if _, ok := col.wait(8*time.Second, isKind(epid, "ebpf.proc", "proc_spawn")); !ok {
		chk("edge_setup", false, "edge worker spawn event not seen")
		return
	}
	time.Sleep(300 * time.Millisecond)
	rootOf := func(ev model.Event) string { return ev.Tags["root_id"] }
	connectTo := func(pid, port int) (model.Event, bool) {
		return col.wait(6*time.Second, func(ev model.Event) bool {
			return int(ev.PID) == pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(port)
		})
	}
	paramsEvents := func(pid int) []model.Event {
		var out []model.Event
		for _, ev := range col.snapshot() {
			if int(ev.PID) == pid && ev.Tags["kind"] == "fcgi_request" {
				out = append(out, ev)
			}
		}
		return out
	}
	kv := func(n int, mode, uri string) [][2]string {
		return [][2]string{{"REQUEST_METHOD", "POST"}, {"REQUEST_URI", uri}, {"HTTP_HOST", "wp.test"}, {"SERVER_NAME", "wp.test"},
			{"SCRIPT_FILENAME", "/var/www/index.php"}, {"X_N", strconv.Itoa(n)}, {"X_MODE", mode}}
	}
	// one request on a fresh connection: BEGIN [PARAMS] [body STDIN] empty STDIN
	doReq := func(id uint16, withParams bool, params [][2]string, body []byte) {
		fd, err := rqDial(rqEdgePort)
		if err != nil {
			fmt.Printf("RQ_DIAL_ERR %v\n", err)
			return
		}
		b := fcgiBeginRec(id, 0)
		if withParams {
			b = append(b, fcgiRec(fcgiParams, id, fcgiParamBlock(params))...)
			b = append(b, fcgiRec(fcgiParams, id, nil)...)
		}
		if body != nil {
			b = append(b, fcgiRec(fcgiStdin, id, body)...)
		}
		b = append(b, fcgiRec(fcgiStdin, id, nil)...)
		_ = rqWriteAll(fd, b)
		rqReadToEOF(fd)
		_ = syscall.Close(fd)
	}
	base := p.RequestStats()
	var baseKernel sensors.FCGIHealth
	if base.Kernel != nil {
		baseKernel = *base.Kernel
	}

	// 1. normal request: the baseline root.
	doReq(1, true, kv(1, "e1", "/edge/1"), nil)
	e1, ok1 := connectTo(epid, 24001)
	pe := paramsEvents(epid)
	chk("edge_baseline", ok1 && len(pe) >= 1 && !rqNone(rootOf(e1)) && rootOf(e1) == rootOf(pe[len(pe)-1]) && e1.Tags["phase"] == "request",
		fmt.Sprintf("seen=%v effect root=%q phase=%q params=%d", ok1, rootOf(e1), e1.Tags["phase"], len(pe)))
	time.Sleep(200 * time.Millisecond)

	// 2. forged BEGIN-lookalike (requestId 2) inside the POST body.
	lookalike := append(fcgiBeginRec(2, 0), 0, 0, 0, 0, 0, 0, 0, 0)[:16]
	pre := p.RequestStats()
	doReq(1, true, kv(2, "e1", "/edge/2"), lookalike)
	e2, ok2 := connectTo(epid, 24002)
	pe = paramsEvents(epid)
	time.Sleep(300 * time.Millisecond)
	post := p.RequestStats()
	chk("forged_begin_worker_not_blinded", ok2 && len(pe) >= 2 && !rqNone(rootOf(e2)) && rootOf(e2) == rootOf(pe[len(pe)-1]) && rootOf(e2) != rootOf(e1) &&
		e2.Tags["request_id"] == pe[len(pe)-1].Tags["request_id"] && e2.Tags["phase"] == "request",
		fmt.Sprintf("seen=%v effect root=%q phase=%q request root=%q (baseline root %q)", ok2, rootOf(e2), e2.Tags["phase"], rootOf(pe[len(pe)-1]), rootOf(e1)))
	forgedMarkers := post.BeginSuspectOverlap - pre.BeginSuspectOverlap + post.Overlaps - pre.Overlaps + post.AmbiguousRequests - pre.AmbiguousRequests
	chk("forged_begin_skipped_in_kernel", post.Begins-pre.Begins == 1 && forgedMarkers == 0 && post.Kernel != nil && post.Kernel.BeginLookalike > baseKernel.BeginLookalike,
		fmt.Sprintf("begins=%d (want exactly 1: the real one) suspect/overlap/ambiguous=%d kernel begin_lookalike_skipped=%d->%d content_skip=%d", post.Begins-pre.Begins, forgedMarkers,
			baseKernel.BeginLookalike, func() uint64 {
				if post.Kernel != nil {
					return post.Kernel.BeginLookalike
				}
				return 0
			}(), func() uint64 {
				if post.Kernel != nil {
					return post.Kernel.ContentSkip
				}
				return 0
			}()))

	// 3. forged END-lookalike at the tail of a response flush.
	pre = p.RequestStats()
	doReq(1, true, kv(3, "forgeend", "/edge/3"), nil)
	e3a, ok3a := connectTo(epid, 24003)
	e3b, ok3b := connectTo(epid, 25003)
	pe = paramsEvents(epid)
	time.Sleep(300 * time.Millisecond)
	post = p.RequestStats()
	r3 := ""
	if len(pe) > 0 {
		r3 = rootOf(pe[len(pe)-1])
	}
	chk("forged_end_request_stays_active", ok3a && ok3b && !rqNone(r3) && rootOf(e3a) == r3 && rootOf(e3b) == r3 && e3a.Tags["phase"] == "request" && e3b.Tags["phase"] == "request",
		fmt.Sprintf("effect1 root=%q phase=%q effect2 (after the forged END) root=%q phase=%q request root=%q", rootOf(e3a), e3a.Tags["phase"], rootOf(e3b), e3b.Tags["phase"], r3))
	chk("forged_end_refused_in_kernel", post.Ends-pre.Ends == 1 && post.EndSuspect == pre.EndSuspect && post.Kernel != nil && post.Kernel.EndRefused > baseKernel.EndRefused,
		fmt.Sprintf("ends=%d (want exactly 1: the real one) end_suspect delta=%d kernel end_refused=%d->%d", post.Ends-pre.Ends, post.EndSuspect-pre.EndSuspect, baseKernel.EndRefused, func() uint64 {
			if post.Kernel != nil {
				return post.Kernel.EndRefused
			}
			return 0
		}()))
	time.Sleep(200 * time.Millisecond)

	// 4. lost PARAMS: BEGIN (id 7) then STDIN, no PARAMS record at all.
	pre = p.RequestStats()
	doReq(7, false, nil, nil)
	e7, ok7 := connectTo(epid, 24007)
	time.Sleep(300 * time.Millisecond)
	post = p.RequestStats()
	chk("lost_params_unrooted_not_tail", ok7 && rqNone(rootOf(e7)) && e7.Tags["phase"] != "request_tail" && e7.Tags["phase"] != "request" && rootOf(e7) != r3,
		fmt.Sprintf("seen=%v effect root=%q phase=%q chain=%q (previous request root %q); begin_without_params delta=%d", ok7, rootOf(e7), e7.Tags["phase"], e7.Tags["chain_id"], r3, post.BeginWithoutParams-pre.BeginWithoutParams))
	time.Sleep(200 * time.Millisecond)

	// 5. hostile PARAMS: control characters, ANSI, a query string with a token.
	hostile := [][2]string{{"REQUEST_METHOD", "POST"}, {"REQUEST_URI", "/san\x00/x\x1b[31m?token=SECRET\x07"}, {"HTTP_HOST", "evil\x1b[31m\x07.example\n"},
		{"SERVER_NAME", "wp.test"}, {"SCRIPT_FILENAME", "/var/www/\x01index.php"}, {"X_N", "4"}, {"X_MODE", "e1"}}
	doReq(1, true, hostile, nil)
	e4, ok4 := connectTo(epid, 24004)
	pe = paramsEvents(epid)
	clean := ok4 && len(pe) > 0
	bad := ""
	if clean {
		for _, ev := range []model.Event{pe[len(pe)-1], e4} {
			for k, v := range ev.Tags {
				if rqHasCtl(v) || strings.Contains(v, "SECRET") && k != "argv" {
					clean, bad = false, k+"="+fmt.Sprintf("%q", v)
				}
			}
		}
	}
	originPath, originOK := "", false
	if p.Origins != nil && ok4 {
		var rid uint64
		rid, _ = strconv.ParseUint(rootOf(e4), 10, 64)
		if o, ok := p.Origins.Get(lineage.LineageID(rid)); ok {
			originPath, originOK = o.Path, true
		}
	}
	hostOK := ok4 && len(pe) > 0 && pe[len(pe)-1].Tags["http_host"] == "wp.test" && pe[len(pe)-1].Tags["http_host_claimed"] == "evil.example"
	chk("params_sanitised_no_control_chars", clean && hostOK && originOK && !strings.Contains(originPath, "SECRET") && !strings.Contains(originPath, "?") && !rqHasCtl(originPath) && e4.Tags["request_route"] == "/san/x",
		fmt.Sprintf("tags clean=%v %s host=%q claimed=%q origin.path=%q (origin found=%v) request_route=%q", clean, bad, func() string {
			if len(pe) > 0 {
				return pe[len(pe)-1].Tags["http_host"]
			}
			return ""
		}(), func() string {
			if len(pe) > 0 {
				return pe[len(pe)-1].Tags["http_host_claimed"]
			}
			return ""
		}(), originPath, originOK, e4.Tags["request_route"]))

	// 6. recovery: after every forgery the worker still attributes a fresh request.
	doReq(1, true, kv(5, "e1", "/edge/5"), nil)
	e5, ok5 := connectTo(epid, 24005)
	chk("edge_recovers_after_forgeries", ok5 && !rqNone(rootOf(e5)) && rootOf(e5) != r3 && rootOf(e5) != rootOf(e1) && e5.Tags["phase"] == "request",
		fmt.Sprintf("seen=%v effect root=%q phase=%q", ok5, rootOf(e5), e5.Tags["phase"]))
	fin := p.RequestStats()
	if fin.Kernel != nil {
		fmt.Printf("REQUEST_KERNEL_FRAMING ports=%v content_skip=%d begin_lookalike_skipped=%d desync=%d desync_skipped=%d begin_refused=%d end_refused=%d params_truncated=%d frame_admit_failed=%d\n",
			fin.Kernel.Ports, fin.Kernel.ContentSkip, fin.Kernel.BeginLookalike, fin.Kernel.Desync, fin.Kernel.DesyncSkip, fin.Kernel.BeginRefused, fin.Kernel.EndRefused, fin.Kernel.ParamsTrunc, fin.Kernel.FrameAdmit)
	}
	chk("kernel_no_desync_on_well_formed_traffic", fin.Kernel != nil && fin.Kernel.Desync == baseKernel.Desync && fin.Kernel.FrameAdmit == baseKernel.FrameAdmit && fin.Active && len(fin.Ports) == 4,
		fmt.Sprintf("desync=%d (baseline %d) frame_admit_failed=%d active=%v ports=%v", func() uint64 {
			if fin.Kernel != nil {
				return fin.Kernel.Desync
			}
			return 0
		}(), baseKernel.Desync, func() uint64 {
			if fin.Kernel != nil {
				return fin.Kernel.FrameAdmit
			}
			return 0
		}(), fin.Active, fin.Ports))

	// ---------------------------------------- two threads, both requestId 1
	tc, tpid := rqStart("rqthreads")
	if tc == nil {
		chk("threads_setup", false, "cannot start threads worker")
		return
	}
	defer func() { _ = tc.Process.Kill(); _, _ = tc.Process.Wait() }()
	if _, ok := col.wait(8*time.Second, isKind(tpid, "ebpf.proc", "proc_spawn")); !ok {
		chk("threads_setup", false, "threads worker spawn event not seen")
		return
	}
	time.Sleep(300 * time.Millisecond)
	tpre := p.RequestStats()
	pm := [][2]string{{"REQUEST_METHOD", "GET"}, {"REQUEST_URI", "/thr"}, {"HTTP_HOST", "wp.test"}, {"SCRIPT_FILENAME", "/var/www/index.php"}}
	open := func() int {
		fd, err := rqDial(rqThrPort)
		if err != nil {
			return -1
		}
		b := fcgiBeginRec(1, fcgiKeepConn)
		b = append(b, fcgiRec(fcgiParams, 1, fcgiParamBlock(pm))...)
		b = append(b, fcgiRec(fcgiParams, 1, nil)...)
		_ = rqWriteAll(fd, b)
		return fd
	}
	fdA := open()
	_, seenA := col.wait(5*time.Second, func(ev model.Event) bool { return int(ev.PID) == tpid && ev.Tags["kind"] == "fcgi_request" })
	fdB := open()
	time.Sleep(600 * time.Millisecond) // B's markers delivered while A is still open
	if fdA < 0 || fdB < 0 || !seenA {
		chk("threads_nonserial_no_wrong_root", false, fmt.Sprintf("dial A=%d B=%d paramsA=%v", fdA, fdB, seenA))
		return
	}
	_ = rqWriteAll(fdA, fcgiRec(fcgiStdin, 1, nil))
	ta, okA := connectTo(tpid, 26000)
	_ = rqWriteAll(fdB, fcgiRec(fcgiStdin, 1, nil))
	tb, okB := connectTo(tpid, 26001)
	rqReadToEOF(fdA)
	rqReadToEOF(fdB)
	_ = syscall.Close(fdA)
	_ = syscall.Close(fdB)
	time.Sleep(300 * time.Millisecond)
	tpost := p.RequestStats()
	var reqRoots = map[string]bool{}
	for _, ev := range col.snapshot() {
		if int(ev.PID) == tpid && ev.Tags["kind"] == "fcgi_request" && !rqNone(rootOf(ev)) && ev.Tags["request_state"] == "attached" {
			reqRoots[rootOf(ev)] = true
		}
	}
	// No effect may carry a request root of either connection: the worker is
	// non-serial and is not attributed at all (a wrong root is worse than none).
	chk("threads_nonserial_no_wrong_root", okA && okB && !reqRoots[rootOf(ta)] && !reqRoots[rootOf(tb)] && rqNone(rootOf(ta)) && rqNone(rootOf(tb)) &&
		tpost.NonSerialWorker-tpre.NonSerialWorker >= 1,
		fmt.Sprintf("effectA root=%q effectB root=%q request roots minted=%d non_serial_worker=%d ambiguous_events=%d", rootOf(ta), rootOf(tb), len(reqRoots),
			tpost.NonSerialWorker-tpre.NonSerialWorker, tpost.AmbiguousEvents-tpre.AmbiguousEvents))
	fmt.Printf("REQUEST_EDGE_STATS suspect_overlap=%d end_suspect=%d begin_without_params=%d non_serial_worker=%d worker_tainted=%d params_truncated=%d\n",
		tpost.BeginSuspectOverlap, tpost.EndSuspect, tpost.BeginWithoutParams, tpost.NonSerialWorker, tpost.WorkerTainted, tpost.ParamsTruncated)
}
