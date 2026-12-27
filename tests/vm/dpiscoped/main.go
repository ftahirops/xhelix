//go:build xhelix_vm

// dpiscoped VM probe (disposable VM only). One static binary, three modes:
//
//	probe -hold 20s host1 host2 ...   HTTPS GET each host (connections kept
//	                                  open), print "pid=N" and the hosts, hold.
//	flood -addr 127.0.0.1:443 -n N -c C
//	                                  N TLS handshakes (ClientHello sent) to a
//	                                  local TLS server, C at a time.
//	serve -addr 127.0.0.1:443         a TLS server with a throw-away cert.
//	cgskb -cg DIR -obj cgskb.o -dur 20s
//	                                  attach the cgroup_skb/egress experiment
//	                                  (cgskb.bpf.c) to DIR, print its counters.
//	query -pid N                      ask the daemon (root, /run/xhelix) for the
//	                                  flows of pid N: dst, port, sni.
//
// It makes no change to the host beyond the sockets it opens.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/xhelix/xhelix/pkg/localapi"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: dpiscoped-probe probe|flood|serve|query ...")
		os.Exit(2)
	}
	mode, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	hold := fs.Duration("hold", 20*time.Second, "probe: keep connections open this long")
	addr := fs.String("addr", "127.0.0.1:443", "flood/serve address")
	n := fs.Int("n", 1000, "flood: handshakes")
	c := fs.Int("c", 8, "flood: concurrency")
	rate := fs.Int("rate", 0, "flood: connections per second (0 = as fast as -c allows, -n total)")
	fdur := fs.Duration("fdur", 30*time.Second, "flood: with -rate, how long to keep the rate up")
	spread := fs.Int("spread", 0, "flood: rotate the destination over this many 127.x.y.z addresses (server must listen on :443); 0 = always -addr")
	pid := fs.Int("pid", 0, "query: pid")
	cg := fs.String("cg", "", "cgskb: cgroup directory")
	obj := fs.String("obj", "cgskb.o", "cgskb: compiled cgskb.bpf.c")
	dur := fs.Duration("dur", 20*time.Second, "cgskb: observe this long")
	_ = fs.Parse(args)
	switch mode {
	case "probe":
		probe(fs.Args(), *hold)
	case "flood":
		if *rate > 0 {
			floodRate(*addr, *rate, *fdur, *c, *spread)
		} else {
			flood(*addr, *n, *c, *spread)
		}
		// Keep the process alive so `query -pid` can read its flows.
		fmt.Printf("pid=%d\n", os.Getpid())
		time.Sleep(*hold)
	case "serve":
		serve(*addr)
	case "query":
		query(*pid)
	case "cgskb":
		cgskb(*cg, *obj, *dur)
	default:
		os.Exit(2)
	}
}

func probe(hosts []string, hold time.Duration) {
	fmt.Printf("pid=%d\n", os.Getpid())
	tr := &http.Transport{MaxIdleConnsPerHost: 4, IdleConnTimeout: 2 * hold}
	cl := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	ok := 0
	for _, h := range hosts {
		resp, err := cl.Get("https://" + h + "/")
		if err != nil {
			fmt.Printf("host=%s err=%v\n", h, err)
			continue
		}
		resp.Body.Close()
		ok++
		fmt.Printf("host=%s status=%d\n", h, resp.StatusCode)
	}
	fmt.Printf("done ok=%d/%d\n", ok, len(hosts))
	time.Sleep(hold)
}

// target returns the i-th destination: addr itself, or with -spread a
// 127.x.y.z:443 address cycling over `spread` loopback addresses.
func target(addr string, spread, i int) string {
	if spread <= 0 {
		return addr
	}
	k := i % spread
	return fmt.Sprintf("127.%d.%d.%d:443", 1+k/65025, (k/255)%255, 1+k%255)
}

func flood(addr string, n, conc, spread int) {
	var done, fail atomic.Int64
	var wg sync.WaitGroup
	jobs := make(chan int)
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				d := net.Dialer{Timeout: 3 * time.Second}
				raw, err := d.Dial("tcp", target(addr, spread, i))
				if err != nil {
					fail.Add(1)
					continue
				}
				_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
				t := tls.Client(raw, &tls.Config{ServerName: "flood.example", InsecureSkipVerify: true})
				_ = t.Handshake() // the ClientHello goes out first either way
				t.Close()
				done.Add(1)
			}
		}()
	}
	start := time.Now()
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	fmt.Printf("flood handshakes=%d failed=%d elapsed=%s\n", done.Load(), fail.Load(), time.Since(start).Round(time.Millisecond))
}

// floodRate opens *rate* TLS handshakes per second for dur, paced by a ticker
// (not by the workers), so the offered load is a realistic burst and any
// shortfall is reported as "behind_schedule" rather than hidden.
func floodRate(addr string, rate int, dur time.Duration, conc, spread int) {
	var done, fail, late atomic.Int64
	var wg sync.WaitGroup
	jobs := make(chan [2]int64, conc)
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if time.Since(time.Unix(0, j[0])) > 250*time.Millisecond {
					late.Add(1)
				}
				d := net.Dialer{Timeout: 3 * time.Second}
				raw, err := d.Dial("tcp", target(addr, spread, int(j[1])))
				if err != nil {
					fail.Add(1)
					continue
				}
				_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
				t := tls.Client(raw, &tls.Config{ServerName: "flood.example", InsecureSkipVerify: true})
				_ = t.Handshake()
				t.Close()
				done.Add(1)
			}
		}()
	}
	start := time.Now()
	total := int(float64(rate) * dur.Seconds())
	for i := 0; i < total; i++ {
		due := start.Add(time.Duration(float64(i) * float64(time.Second) / float64(rate)))
		if w := time.Until(due); w > 0 {
			time.Sleep(w)
		}
		jobs <- [2]int64{due.UnixNano(), int64(i)}
	}
	close(jobs)
	wg.Wait()
	fmt.Printf("floodrate offered=%d handshakes=%d failed=%d behind_schedule=%d elapsed=%s\n", total, done.Load(), fail.Load(), late.Load(), time.Since(start).Round(time.Millisecond))
}

func serve(addr string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "flood.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ln, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for {
		cn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() { _ = cn.(*tls.Conn).Handshake(); cn.Close() }()
	}
}

func query(pid int) {
	cl, err := localapi.Dial("/run/xhelix/xhelix.sock")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var out struct {
		Flows []map[string]any `json:"flows"`
	}
	if err := cl.Call("process.detail", map[string]any{"pid": pid}, &out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, f := range out.Flows {
		b, _ := json.Marshal(map[string]any{"dst_ip": f["dst_ip"], "dst_port": f["dst_port"], "sni": f["sni"], "src_port": f["src_port"]})
		fmt.Println(string(b))
	}
	fmt.Printf("flows=%d\n", len(out.Flows))
}

func cgskb(cg, obj string, dur time.Duration) {
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer coll.Close()
	l, err := link.AttachCgroup(link.CgroupOptions{Path: cg, Attach: ebpf.AttachCGroupInetEgress, Program: coll.Programs["cgskb"]})
	if err != nil {
		fmt.Fprintln(os.Stderr, "attach:", err)
		os.Exit(1)
	}
	defer l.Close()
	fmt.Println("attached; observing", dur)
	time.Sleep(dur)
	names := []string{"all_packets", "tcp_443", "tcp_443_with_payload", "clienthello", "clienthello_nonlinear", "clienthello_max_len"}
	for i, n := range names {
		var per []uint64
		if err := coll.Maps["cgskb_stats"].Lookup(uint32(i), &per); err != nil {
			continue
		}
		var t, m uint64
		for _, v := range per {
			t += v
			if v > m {
				m = v
			}
		}
		if i == 5 {
			t = m
		}
		fmt.Printf("%s=%d\n", n, t)
	}
}
