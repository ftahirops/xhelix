package chainmirror

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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
	return Manifest{Version: 1, HostID: "host-test", Sequence: 7, HashHex: hex.EncodeToString(make([]byte, 32)), SignatureHex: hex.EncodeToString(make([]byte, 64)), PubKeyHex: hex.EncodeToString(make([]byte, 32)), FlushedAt: time.Now().UTC()}
}

func TestNewRequiresHTTPSAndClientIdentity(t *testing.T) {
	if _, err := New(Config{URL: "http://mirror.example/v1/append"}, nil); err == nil {
		t.Fatal("accepted plaintext mirror")
	}
	if _, err := New(Config{URL: "https://mirror.example/v1/append"}, nil); err == nil {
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
	p.Push(context.Background(), second)
	third := validTestManifest()
	third.Sequence = 9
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
