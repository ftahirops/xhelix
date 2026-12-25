// perfapp is the benchmark application for tests/vm/perf: one binary, two roles.
//
//	perfapp server ADDR[,ADDR...]            tiny request/response TCP server (uncaged backend)
//	perfapp client -addr A [-mode keepalive|churn] [-conns C] [-n N | -dur D] [-rate R] [-label L]
//
// The request is a fixed 64-byte line, the response a fixed 256-byte body. keepalive reuses C
// connections; churn opens a NEW connection per request (the client closes with SO_LINGER 0 so
// the ephemeral-port range is not exhausted by TIME_WAIT). The client prints ONE JSON object:
// ok/fail counts, rps and latency percentiles (microseconds, request write to full response read;
// churn mode also reports connect latency separately).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	reqLen  = 64
	respLen = 256
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: perfapp server ADDR | client -addr A ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "server":
		server(strings.Split(os.Args[2], ","))
	case "client":
		client(os.Args[2:])
	default:
		os.Exit(2)
	}
}

func server(addrs []string) {
	var wg sync.WaitGroup
	for _, a := range addrs {
		l, err := net.Listen("tcp", a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go serve(c)
			}
		}()
	}
	wg.Wait()
}

func serve(c net.Conn) {
	defer c.Close()
	req := make([]byte, reqLen)
	resp := make([]byte, respLen)
	for i := range resp {
		resp[i] = 'x'
	}
	for {
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
		if req[0] == 'C' { // 'C' = close after this response (server closes: no client TIME_WAIT)
			return
		}
	}
}

type result struct {
	Label   string           `json:"label"`
	Mode    string           `json:"mode"`
	Addr    string           `json:"addr"`
	OK      int64            `json:"ok"`
	Fail    int64            `json:"fail"`
	Secs    float64          `json:"secs"`
	RPS     float64          `json:"rps"`
	P50     float64          `json:"p50_us"`
	P95     float64          `json:"p95_us"`
	P99     float64          `json:"p99_us"`
	Max     float64          `json:"max_us"`
	CP50    float64          `json:"connect_p50_us,omitempty"`
	CP99    float64          `json:"connect_p99_us,omitempty"`
	FirstEr string           `json:"first_error,omitempty"`
	ErrKind map[string]int64 `json:"error_kinds,omitempty"`
}

func pct(s []float64, p float64) float64 {
	if len(s) == 0 {
		return 0
	}
	i := int(float64(len(s)-1) * p)
	return s[i]
}

func client(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9101", "server")
	mode := fs.String("mode", "keepalive", "keepalive|churn|connect")
	conns := fs.Int("conns", 4, "concurrent connections / workers")
	n := fs.Int64("n", 0, "total requests (0 = use -dur)")
	dur := fs.Duration("dur", 0, "run time")
	rate := fs.Float64("rate", 0, "total requests per second cap (0 = as fast as possible)")
	label := fs.String("label", "", "label echoed in the result")
	_ = fs.Parse(args)
	if *n == 0 && *dur == 0 {
		*n = 1000
	}

	var okc, failc, issued atomic.Int64
	var mu sync.Mutex
	var lats, clats []float64
	var firstErr string
	kinds := map[string]int64{}
	fail := func(err error) {
		failc.Add(1)
		k := err.Error()
		if i := strings.LastIndex(k, ": "); i >= 0 {
			k = k[i+2:]
		}
		mu.Lock()
		kinds[k]++
		if firstErr == "" {
			firstErr = err.Error()
		}
		mu.Unlock()
	}
	start := time.Now()
	deadline := time.Time{}
	if *dur > 0 {
		deadline = start.Add(*dur)
	}
	// take reports whether another request may be issued (count or time budget, optional pacing).
	take := func(worker int) bool {
		if !deadline.IsZero() && time.Now().After(deadline) {
			return false
		}
		k := issued.Add(1)
		if *n > 0 && k > *n {
			return false
		}
		if *rate > 0 {
			due := start.Add(time.Duration(float64(k) / *rate * float64(time.Second)))
			if d := time.Until(due); d > 0 {
				time.Sleep(d)
			}
		}
		return true
	}
	var wg sync.WaitGroup
	for w := 0; w < *conns; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			var ll, lc []float64
			req := make([]byte, reqLen)
			for i := range req {
				req[i] = 'q'
			}
			resp := make([]byte, respLen)
			var c net.Conn
			defer func() {
				if c != nil {
					c.Close()
				}
				mu.Lock()
				lats = append(lats, ll...)
				clats = append(clats, lc...)
				mu.Unlock()
			}()
			for take(w) {
				if c == nil {
					t0 := time.Now()
					cc, err := net.DialTimeout("tcp", *addr, 3*time.Second)
					if err != nil {
						fail(err)
						if *mode == "keepalive" {
							time.Sleep(50 * time.Millisecond)
						}
						continue
					}
					lc = append(lc, float64(time.Since(t0).Microseconds()))
					c = cc
					if *mode == "connect" { // dial-only (public destinations that do not speak this protocol)
						if t, ok := cc.(*net.TCPConn); ok {
							t.SetLinger(0)
						}
						cc.Close()
						c = nil
						okc.Add(1)
						continue
					}
				}
				t0 := time.Now()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if *mode == "churn" {
					req[0] = 'C'
				}
				_, err := c.Write(req)
				if err == nil {
					_, err = io.ReadFull(c, resp)
				}
				if err != nil {
					fail(err)
					c.Close()
					c = nil
					continue
				}
				ll = append(ll, float64(time.Since(t0).Microseconds()))
				okc.Add(1)
				if *mode == "churn" {
					if t, ok := c.(*net.TCPConn); ok {
						t.SetLinger(0)
					}
					c.Close()
					c = nil
				}
			}
		}(w)
	}
	wg.Wait()
	secs := time.Since(start).Seconds()
	sort.Float64s(lats)
	sort.Float64s(clats)
	r := result{Label: *label, Mode: *mode, Addr: *addr, OK: okc.Load(), Fail: failc.Load(), Secs: secs,
		RPS: float64(okc.Load()) / secs, P50: pct(lats, .5), P95: pct(lats, .95), P99: pct(lats, .99), Max: pct(lats, 1),
		CP50: pct(clats, .5), CP99: pct(clats, .99), FirstEr: firstErr}
	if len(kinds) > 0 {
		r.ErrKind = kinds
	}
	json.NewEncoder(os.Stdout).Encode(r)
}
