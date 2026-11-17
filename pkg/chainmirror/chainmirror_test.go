package chainmirror

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testMirrorTLS(t *testing.T, handler http.Handler) (*httptest.Server, Config) {
	t.Helper()
	now := time.Now()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "xhelix mirror test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, name string, usage x509.ExtKeyUsage, dns string) (tls.Certificate, []byte, []byte) {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		if dns != "" {
			tmpl.DNSNames = []string{dns}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
		if e != nil {
			t.Fatal(e)
		}
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		priv, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key, Leaf: cert}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})
	}
	serverCert, _, _ := issue(2, "localhost", x509.ExtKeyUsageServerAuth, "localhost")
	_, clientPEM, clientKeyPEM := issue(3, "xhelix pusher", x509.ExtKeyUsageClientAuth, "")
	dir := t.TempDir()
	clientCertPath, clientKeyPath, caPath := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key"), filepath.Join(dir, "ca.crt")
	for path, data := range map[string][]byte{clientCertPath: clientPEM, clientKeyPath: clientKeyPEM, caPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, Config{URL: server.URL, HostID: "host-test", ClientCert: clientCertPath, ClientKey: clientKeyPath, CABundle: caPath, Timeout: time.Second, MaxQueue: 8, MaxInFlight: 2}
}

func validTestManifest() Manifest {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	prev := make([]byte, 32)
	body := bytesOf(0x11, 32)
	signature := ed25519.Sign(priv, append(append([]byte(nil), prev...), body...))
	keyHash := sha256.Sum256(pub)
	return Manifest{Version: 2, HostID: "host-test", Sequence: 7, BatchID: 6, EventCount: 1, StartTime: time.Now().Add(-time.Minute).UTC(), EndTime: time.Now().UTC(), PrevHashHex: hex.EncodeToString(prev), BodyHashHex: hex.EncodeToString(body), HashHex: hex.EncodeToString(bytesOf(0x22, 32)), HostKeyIDHex: hex.EncodeToString(keyHash[:16]), SignatureHex: hex.EncodeToString(signature), PubKeyHex: hex.EncodeToString(pub), FlushedAt: time.Now().UTC()}
}

func bytesOf(value byte, count int) []byte {
	out := make([]byte, count)
	for i := range out {
		out[i] = value
	}
	return out
}

func TestWaitForReceiptExactAndConcurrentWaiters(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m Manifest
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad manifest", http.StatusBadRequest)
			return
		}
		close(started)
		<-release
		_ = json.NewEncoder(w).Encode(Receipt{Sequence: m.Sequence, TailHashHex: m.HashHex, StoredAt: time.Now().UTC()})
	}))
	cfg.URL = server.URL
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := validTestManifest()
	const waiters = 12
	type outcome struct {
		r   Receipt
		err error
	}
	results := make(chan outcome, waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			r, e := p.WaitForReceipt(context.Background(), m.Sequence, m.HashHex)
			results <- outcome{r, e}
		}()
	}
	p.Push(context.Background(), m)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("mirror request did not start")
	}
	close(release)
	for i := 0; i < waiters; i++ {
		select {
		case got := <-results:
			if got.err != nil || got.r.Sequence != m.Sequence || got.r.TailHashHex != m.HashHex {
				t.Fatalf("waiter %d got receipt=%+v err=%v", i, got.r, got.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("waiter %d was not notified", i)
		}
	}
	// A waiter arriving after delivery must observe the retained exact receipt.
	if got, err := p.WaitForReceipt(context.Background(), m.Sequence, m.HashHex); err != nil || got.TailHashHex != m.HashHex {
		t.Fatalf("late waiter got receipt=%+v err=%v", got, err)
	}
}

func TestWaitForReceiptTimeoutThenQueuedRetrySucceeds(t *testing.T) {
	var calls atomic.Int32
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m Manifest
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad manifest", http.StatusBadRequest)
			return
		}
		if calls.Add(1) == 1 {
			http.Error(w, "retry", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(Receipt{Sequence: m.Sequence, TailHashHex: m.HashHex, StoredAt: time.Now().UTC()})
	}))
	cfg.URL = server.URL
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := validTestManifest()
	p.Push(context.Background(), m)
	deadline := time.Now().Add(time.Second)
	for p.Stats().QueueLen == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if p.Stats().QueueLen == 0 {
		t.Fatal("failed first attempt was not queued for retry")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := p.WaitForReceipt(ctx, m.Sequence, m.HashHex); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected bounded wait timeout, got %v", err)
	}
	if err := p.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := p.WaitForReceipt(context.Background(), m.Sequence, m.HashHex)
	if err != nil || got.Sequence != m.Sequence || calls.Load() != 2 {
		t.Fatalf("retry receipt=%+v err=%v calls=%d", got, err, calls.Load())
	}
}

func TestWaitForReceiptRejectsMismatchedHash(t *testing.T) {
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m Manifest
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad manifest", http.StatusBadRequest)
			return
		}
		wrong := hex.EncodeToString(bytesOf(0x44, 32))
		_ = json.NewEncoder(w).Encode(Receipt{Sequence: m.Sequence, TailHashHex: wrong, StoredAt: time.Now().UTC()})
	}))
	cfg.URL = server.URL
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := validTestManifest()
	p.Push(context.Background(), m)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := p.WaitForReceipt(ctx, m.Sequence, m.HashHex); !errors.Is(err, ErrReceiptMismatch) {
		t.Fatalf("expected hash mismatch, got %v", err)
	}
}

func TestNewRequiresHTTPSAndClientIdentity(t *testing.T) {
	if _, err := New(Config{URL: "http://mirror.example/v1/append"}, nil); err == nil {
		t.Fatal("accepted plaintext mirror")
	}
	if _, err := New(Config{URL: "https://mirror.example/v1/append", HostID: "test-node"}, nil); err == nil {
		t.Fatal("accepted mirror without client identity")
	}
	_, cfg := testMirrorTLS(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cfg.MaxInFlight = 129
	if _, err := New(cfg, nil); err == nil {
		t.Fatal("accepted unbounded in-flight setting")
	}
}

func TestPushUsesMutualTLSAndRequiresExactReceipt(t *testing.T) {
	var requests atomic.Int32
	hash := validTestManifest().HashHex
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "client identity required", http.StatusUnauthorized)
			return
		}
		var m Manifest
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad manifest", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(Receipt{Sequence: m.Sequence, TailHashHex: hash, StoredAt: time.Now().UTC()})
	}))
	cfg.URL = server.URL
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Push(context.Background(), validTestManifest())
	deadline := time.Now().Add(2 * time.Second)
	for p.Stats().Pushed == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := p.Stats(); got.Pushed != 1 || got.LastSeq != 7 || requests.Load() != 1 {
		t.Fatalf("unexpected mirror outcome: stats=%+v requests=%d", got, requests.Load())
	}
}

func TestPushRejectsInvalidManifestWithoutNetwork(t *testing.T) {
	var calls atomic.Int32
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	cfg.URL = server.URL
	var alarms atomic.Int32
	p, err := New(cfg, func(string, uint64) { alarms.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	m := validTestManifest()
	m.Sequence = 0
	p.Push(context.Background(), m)
	if p.Stats().Failed != 1 || calls.Load() != 0 || alarms.Load() != 1 {
		t.Fatalf("invalid manifest not rejected: stats=%+v calls=%d alarms=%d", p.Stats(), calls.Load(), alarms.Load())
	}
	forged := validTestManifest()
	forged.SignatureHex = hex.EncodeToString(bytesOf(0x33, ed25519.SignatureSize))
	p.Push(context.Background(), forged)
	wrongHost := validTestManifest()
	wrongHost.HostID = "other-node"
	p.Push(context.Background(), wrongHost)
	if got := p.Stats(); got.Dropped != 3 || calls.Load() != 0 {
		t.Fatalf("forged or misbound manifest reached transport: stats=%+v calls=%d", got, calls.Load())
	}
}

func TestPushBoundsInFlightRequestsAndRetryQueue(t *testing.T) {
	started := make(chan Manifest, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer func() { releaseOnce.Do(func() { close(release) }) }()
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m Manifest
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad manifest", 400)
			return
		}
		started <- m
		<-release
		_ = json.NewEncoder(w).Encode(Receipt{Sequence: m.Sequence, TailHashHex: m.HashHex, StoredAt: time.Now().UTC()})
	}))
	cfg.URL = server.URL
	cfg.MaxInFlight = 1
	cfg.MaxQueue = 1
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := validTestManifest()
	p.Push(context.Background(), first)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first mirror request did not start")
	}
	second := validTestManifest()
	second.Sequence = 8
	second.BatchID = 7
	p.Push(context.Background(), second)
	third := validTestManifest()
	third.Sequence = 9
	third.BatchID = 8
	p.Push(context.Background(), third)
	if got := p.Stats(); got.QueueLen != 1 || got.Dropped != 1 {
		t.Fatalf("in-flight/queue limits not enforced: %+v", got)
	}
	releaseOnce.Do(func() { close(release) })
	deadline := time.Now().Add(time.Second)
	for p.Stats().Pushed == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := p.Stats(); got.Pushed != 1 || got.QueueLen != 1 {
		t.Fatalf("unexpected bounded completion: %+v", got)
	}
}

func TestCloseJoinsInflightAndMakesOneFinalRetry(t *testing.T) {
	var calls atomic.Int32
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m Manifest
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad manifest", 400)
			return
		}
		if calls.Add(1) == 1 {
			http.Error(w, "retry once", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(Receipt{Sequence: m.Sequence, TailHashHex: m.HashHex, StoredAt: time.Now().UTC()})
	}))
	cfg.URL = server.URL
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Push(context.Background(), validTestManifest())
	deadline := time.Now().Add(2 * time.Second)
	for p.Stats().QueueLen == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := p.Close(ctx); err != nil {
		t.Fatalf("close failed after successful final retry: %v stats=%+v", err, p.Stats())
	}
	if got := p.Stats(); got.QueueLen != 0 || got.Pushed != 1 || calls.Load() != 2 {
		t.Fatalf("final retry not joined and acknowledged: stats=%+v requests=%d", got, calls.Load())
	}
	post := validTestManifest()
	post.Sequence = 8
	post.BatchID = 7
	p.Push(context.Background(), post)
	if got := p.Stats(); got.Dropped != 1 {
		t.Fatalf("push after close was not fenced: %+v", got)
	}
	if err := p.Close(ctx); err == nil {
		t.Fatal("close concealed a previously dropped manifest")
	}
}

func TestCloseHonorsDeadlineWhileJoiningAndCanBeRetried(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	defer func() { once.Do(func() { close(release) }) }()
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m Manifest
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad manifest", 400)
			return
		}
		started <- struct{}{}
		<-release
		_ = json.NewEncoder(w).Encode(Receipt{Sequence: m.Sequence, TailHashHex: m.HashHex, StoredAt: time.Now().UTC()})
	}))
	cfg.URL = server.URL
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Push(context.Background(), validTestManifest())
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := p.Close(ctx); err == nil {
		t.Fatal("close should report deadline while request is active")
	}
	once.Do(func() { close(release) })
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if err := p.Close(ctx2); err != nil {
		t.Fatalf("retrying close did not join completed request: %v", err)
	}
}

func TestReceiptWarningGapRemainsUnhealthyAfterReceipt(t *testing.T) {
	var alarms atomic.Int32
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m Manifest
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad manifest", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(Receipt{Sequence: m.Sequence, TailHashHex: m.HashHex, StoredAt: time.Now().UTC(), WarningGap: 2})
	}))
	cfg.URL = server.URL
	p, err := New(cfg, func(string, uint64) { alarms.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	p.Push(context.Background(), validTestManifest())
	deadline := time.Now().Add(2 * time.Second)
	for p.Stats().Pushed == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := p.Stats(); got.WarningGaps != 2 || alarms.Load() == 0 {
		t.Fatalf("warning gap was not surfaced: stats=%+v alarms=%d", got, alarms.Load())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := p.Close(ctx); err == nil {
		t.Fatal("close claimed complete mirror history after server reported a gap")
	}
}
