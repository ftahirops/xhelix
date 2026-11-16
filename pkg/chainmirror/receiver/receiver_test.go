package receiver

import (
	"bytes"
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
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/chainmirror"
)

type fixture struct {
	root           string
	ca             *x509.CertPool
	client         tls.Certificate
	other          tls.Certificate
	server         tls.Certificate
	clientPin      string
	clientCertPath string
	clientKeyPath  string
	caPath         string
	hostPub        ed25519.PublicKey
	hostPriv       ed25519.PrivateKey
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	now := time.Now()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mirror test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, cn string, usage x509.ExtKeyUsage) (tls.Certificate, string) {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		if usage == x509.ExtKeyUsageServerAuth {
			tmpl.DNSNames = []string{"127.0.0.1", "localhost"}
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
		sum := sha256.Sum256(der)
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key, Leaf: cert}, hex.EncodeToString(sum[:])
	}
	serverCert, _ := issue(2, "localhost", x509.ExtKeyUsageServerAuth)
	clientCert, pin := issue(3, "host-a", x509.ExtKeyUsageClientAuth)
	otherCert, _ := issue(4, "unregistered", x509.ExtKeyUsageClientAuth)
	hostPub, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	clientDER, err := x509.MarshalPKCS8PrivateKey(clientCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	clientCertPath, clientKeyPath, caPath := filepath.Join(root, "client.crt"), filepath.Join(root, "client.key"), filepath.Join(root, "ca.crt")
	for path, data := range map[string][]byte{clientCertPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]}), clientKeyPath: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientDER}), caPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return fixture{root: root, ca: pool, client: clientCert, other: otherCert, server: serverCert, clientPin: pin, clientCertPath: clientCertPath, clientKeyPath: clientKeyPath, caPath: caPath, hostPub: hostPub, hostPriv: hostPriv}
}

func (f fixture) pin() Pin {
	return Pin{HostID: "host-a", ClientCertSHA256: f.clientPin, HostPublicKey: f.hostPub, InitialSequence: 0, InitialHash: zeroHash()}
}
func zeroHash() string { return "0000000000000000000000000000000000000000000000000000000000000000" }

func (f fixture) open(t *testing.T, maxBytes int64) (*Receiver, *httptest.Server, *http.Client) {
	return f.openWithLimits(t, maxBytes, 262144)
}

func (f fixture) openWithLimits(t *testing.T, maxBytes int64, maxRecords int) (*Receiver, *httptest.Server, *http.Client) {
	t.Helper()
	r, err := New(Config{RootDir: f.root, Pins: []Pin{f.pin()}, MaxHosts: 1, MaxRecords: maxRecords, MaxBytes: maxBytes})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(r.Handler())
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: f.ca}
	s.StartTLS()
	t.Cleanup(func() { s.Close(); _ = r.Close() })
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.client}, InsecureSkipVerify: true}}
	return r, s, &http.Client{Transport: tr, Timeout: 2 * time.Second}
}

func manifest(f fixture, seq uint64, prev string) chainmirror.Manifest {
	body := sha256.Sum256([]byte("body"))
	hash := sha256.Sum256([]byte{byte(seq), 0x71})
	prevBytes, _ := hex.DecodeString(prev)
	sig := ed25519.Sign(f.hostPriv, append(append([]byte(nil), prevBytes...), body[:]...))
	keyHash := sha256.Sum256(f.hostPub)
	now := time.Now().UTC()
	return chainmirror.Manifest{Version: 2, HostID: "host-a", Sequence: seq, BatchID: seq - 1, EventCount: 2, StartTime: now.Add(-time.Second), EndTime: now, PrevHashHex: prev, BodyHashHex: hex.EncodeToString(body[:]), HashHex: hex.EncodeToString(hash[:]), HostKeyIDHex: hex.EncodeToString(keyHash[:16]), SignatureHex: hex.EncodeToString(sig), PubKeyHex: hex.EncodeToString(f.hostPub), FlushedAt: now}
}

func post(t *testing.T, c *http.Client, s *httptest.Server, m chainmirror.Manifest, cert tls.Certificate) (int, chainmirror.Receipt) {
	t.Helper()
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := c.Transport.(*http.Transport); ok && len(cert.Certificate) > 0 {
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
	}
	req, err := http.NewRequest(http.MethodPost, s.URL+appendPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Xhelix-Host", m.HostID)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var receipt chainmirror.Receipt
	if resp.StatusCode/100 == 2 {
		if err := json.NewDecoder(resp.Body).Decode(&receipt); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, receipt
}

func TestDurableIdempotentRetryAndContinuityAcrossRestart(t *testing.T) {
	f := newFixture(t)
	r, s, c := f.open(t, 1<<20)
	m1 := manifest(f, 1, zeroHash())
	code, receipt := post(t, c, s, m1, f.client)
	if code != http.StatusOK {
		t.Fatalf("append status=%d", code)
	}
	if receipt.Sequence != 1 || receipt.TailHashHex != m1.HashHex || receipt.StoredAt.IsZero() {
		t.Fatalf("invalid receipt: %+v", receipt)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	r2, s2, c2 := f.open(t, 1<<20)
	defer r2.Close()
	defer s2.Close()
	code, duplicate := post(t, c2, s2, m1, f.client)
	if code != http.StatusOK || !duplicate.StoredAt.Equal(receipt.StoredAt) {
		t.Fatalf("duplicate not idempotent: status=%d receipt=%+v first=%+v", code, duplicate, receipt)
	}
	conflict := m1
	conflict.HashHex = hex.EncodeToString(bytes.Repeat([]byte{0x77}, 32))
	conflict.BodyHashHex = hex.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	prev, _ := hex.DecodeString(conflict.PrevHashHex)
	body, _ := hex.DecodeString(conflict.BodyHashHex)
	conflict.SignatureHex = hex.EncodeToString(ed25519.Sign(f.hostPriv, append(prev, body...)))
	if code, _ := post(t, c2, s2, conflict, f.client); code != http.StatusConflict {
		t.Fatalf("conflicting duplicate status=%d", code)
	}
	badPrev := manifest(f, 2, zeroHash())
	if code, _ := post(t, c2, s2, badPrev, f.client); code != http.StatusConflict {
		t.Fatalf("wrong predecessor status=%d", code)
	}
	m2 := manifest(f, 2, m1.HashHex)
	if code, _ := post(t, c2, s2, m2, f.client); code != http.StatusOK {
		t.Fatalf("continuous append status=%d", code)
	}
}

func TestRealPusherInteroperatesWithDurableReceiver(t *testing.T) {
	f := newFixture(t)
	r, s, _ := f.open(t, 1<<20)
	defer r.Close()
	defer s.Close()
	p, err := chainmirror.New(chainmirror.Config{URL: s.URL + appendPath, HostID: "host-a", ClientCert: f.clientCertPath, ClientKey: f.clientKeyPath, CABundle: f.caPath, Timeout: time.Second, MaxQueue: 8, MaxInFlight: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := manifest(f, 1, zeroHash())
	waitPushed := func(want uint64) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for p.Stats().Pushed < want && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if got := p.Stats().Pushed; got != want {
			t.Fatalf("pusher acknowledged %d manifests, want %d; stats=%+v", got, want, p.Stats())
		}
	}
	p.Push(nil, m)
	waitPushed(1)
	p.Push(nil, m)
	waitPushed(2)
	health, err := r.Health()
	if err != nil {
		t.Fatal(err)
	}
	hosts := health["hosts"].(map[string]map[string]any)
	if hosts["host-a"]["last_sequence"] != uint64(1) || hosts["host-a"]["records"] != 1 {
		t.Fatalf("receiver did not keep one durable idempotent record: %+v", hosts)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := p.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestReceiverRequiresPinnedCertificateAndSignedKey(t *testing.T) {
	f := newFixture(t)
	_, s, c := f.open(t, 1<<20)
	m := manifest(f, 1, zeroHash())
	wrongHeader, err := http.NewRequest(http.MethodPost, s.URL+appendPath, bytes.NewReader(mustJSON(t, m)))
	if err != nil {
		t.Fatal(err)
	}
	wrongHeader.Header.Set("X-Xhelix-Host", "other-host")
	wrongHeader.Header.Set("Content-Type", "application/json")
	if resp, err := c.Do(wrongHeader); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("mismatched host identity status=%d", resp.StatusCode)
		}
	}
	if code, _ := post(t, c, s, m, f.other); code != http.StatusForbidden {
		t.Fatalf("unregistered client certificate status=%d", code)
	}
	bad := m
	bad.SignatureHex = hex.EncodeToString(make([]byte, ed25519.SignatureSize))
	if code, _ := post(t, c, s, bad, f.client); code != http.StatusBadRequest {
		t.Fatalf("invalid chain signature status=%d", code)
	}
	wrongKey := m
	wrongKey.PubKeyHex = hex.EncodeToString(make([]byte, ed25519.PublicKeySize))
	if code, _ := post(t, c, s, wrongKey, f.client); code != http.StatusBadRequest {
		t.Fatalf("wrong pinned key status=%d", code)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReceiverBoundsAndRejectsMalformedBody(t *testing.T) {
	f := newFixture(t)
	_, s, c := f.open(t, 1<<20)
	oversizedReq, err := http.NewRequest(http.MethodPost, s.URL+appendPath, bytes.NewReader(bytes.Repeat([]byte{'x'}, maxManifestBytes+1)))
	if err != nil {
		t.Fatal(err)
	}
	oversizedReq.Header.Set("X-Xhelix-Host", "host-a")
	oversizedReq.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(oversizedReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status=%d", resp.StatusCode)
	}
	malformedReq, err := http.NewRequest(http.MethodPost, s.URL+appendPath, bytes.NewBufferString("{}"))
	if err != nil {
		t.Fatal(err)
	}
	malformedReq.Header.Set("X-Xhelix-Host", "host-a")
	malformedReq.Header.Set("Content-Type", "application/json")
	resp, err = c.Do(malformedReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed body status=%d", resp.StatusCode)
	}
	if _, err := New(Config{RootDir: filepath.Join(t.TempDir(), "store"), Pins: []Pin{f.pin()}, MaxHosts: 1, MaxBytes: maxBytesHard + 1}); err == nil {
		t.Fatal("accepted excessive global storage limit")
	}
}

func TestReceiverRefusesSecondProcessOwner(t *testing.T) {
	f := newFixture(t)
	r, _, _ := f.open(t, 1<<20)
	if _, err := New(Config{RootDir: f.root, Pins: []Pin{f.pin()}, MaxHosts: 1, MaxBytes: 1 << 20}); err == nil {
		t.Fatal("accepted concurrent writer")
	}
	_ = r.Close()
}

func TestReceiverStorageCap(t *testing.T) {
	f := newFixture(t)
	r, s, c := f.open(t, maxManifestBytes)
	defer r.Close()
	defer s.Close()
	prev := zeroHash()
	accepted := 0
	for seq := uint64(1); seq < 500; seq++ {
		m := manifest(f, seq, prev)
		code, _ := post(t, c, s, m, f.client)
		if code == http.StatusInsufficientStorage {
			if accepted == 0 {
				t.Fatal("first record unexpectedly exceeded store cap")
			}
			return
		}
		if code != http.StatusOK {
			t.Fatalf("append %d status=%d accepted=%d", seq, code, accepted)
		}
		accepted++
		prev = m.HashHex
	}
	t.Fatal("receiver did not enforce global storage cap")
}

func TestReceiverRecordCountCapIsHardAndNeverEvictsHistory(t *testing.T) {
	f := newFixture(t)
	r, s, c := f.openWithLimits(t, 1<<20, 1)
	defer r.Close()
	defer s.Close()
	m1 := manifest(f, 1, zeroHash())
	if code, _ := post(t, c, s, m1, f.client); code != http.StatusOK {
		t.Fatalf("first append status=%d", code)
	}
	m2 := manifest(f, 2, m1.HashHex)
	if code, _ := post(t, c, s, m2, f.client); code != http.StatusInsufficientStorage {
		t.Fatalf("second append should hit record cap, status=%d", code)
	}
	health, err := r.Health()
	if err != nil {
		t.Fatal(err)
	}
	if health["stored_bytes"].(int64) <= 0 {
		t.Fatalf("cap failure changed/removed prior record: %+v", health)
	}
	if health["status"] != "degraded" || health["capacity_reached"] != true || health["record_count"] != 1 {
		t.Fatalf("record cap did not report degraded capacity while retaining history: %+v", health)
	}
	// Exact retries must still be acknowledged even at capacity, so a lost HTTP
	// response cannot make the sender lose its durable receipt state.
	if code, _ := post(t, c, s, m1, f.client); code != http.StatusOK {
		t.Fatalf("duplicate retry at capacity status=%d", code)
	}
}

func TestFirstAppendPersistsRootAndHostDirectoryEntriesBeforeReceipt(t *testing.T) {
	f := newFixture(t)
	r, s, c := f.open(t, 1<<20)
	defer r.Close()
	defer s.Close()
	hostDir := filepath.Join(f.root, hostDirectory("host-a"))
	var synced []string
	r.syncDir = func(path string) error {
		synced = append(synced, path)
		return syncDirectory(path)
	}
	code, _ := post(t, c, s, manifest(f, 1, zeroHash()), f.client)
	if code != http.StatusOK {
		t.Fatalf("first append status=%d", code)
	}
	if len(synced) != 2 || synced[0] != f.root || synced[1] != hostDir {
		t.Fatalf("directory durability order=%q; want root then host dir", synced)
	}
}

func TestDirectorySyncFailurePreventsReceipt(t *testing.T) {
	for _, failPath := range []string{"root", "host"} {
		t.Run(failPath, func(t *testing.T) {
			f := newFixture(t)
			r, s, c := f.open(t, 1<<20)
			defer r.Close()
			defer s.Close()
			hostDir := filepath.Join(f.root, hostDirectory("host-a"))
			r.syncDir = func(path string) error {
				if (failPath == "root" && path == f.root) || (failPath == "host" && path == hostDir) {
					return errors.New("injected directory sync failure")
				}
				return syncDirectory(path)
			}
			code, _ := post(t, c, s, manifest(f, 1, zeroHash()), f.client)
			if code != http.StatusServiceUnavailable {
				t.Fatalf("append got status=%d, wanted no receipt/503", code)
			}
			if _, err := r.Health(); err == nil {
				t.Fatal("sync failure did not mark receiver degraded")
			}
			journal := filepath.Join(hostDir, "manifest.log")
			data, err := os.ReadFile(journal)
			if failPath == "root" && !os.IsNotExist(err) {
				t.Fatalf("root sync failure created journal unexpectedly: bytes=%d err=%v", len(data), err)
			}
			if failPath == "host" && (err != nil || len(data) != 0) {
				t.Fatalf("host sync failure accepted a record: bytes=%d err=%v", len(data), err)
			}
		})
	}
}

func TestReceiverRejectsSymlinkAndWritableAncestors(t *testing.T) {
	f := newFixture(t)
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(f.root, link); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{RootDir: filepath.Join(link, "store"), Pins: []Pin{f.pin()}, MaxHosts: 1, MaxBytes: 1 << 20}); err == nil {
		t.Fatal("accepted symlink ancestor")
	}
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{RootDir: filepath.Join(shared, "store"), Pins: []Pin{f.pin()}, MaxHosts: 1, MaxBytes: 1 << 20}); err == nil {
		t.Fatal("accepted writable non-sticky ancestor")
	}
}

func TestStartupRejectsCorruptCommittedJournal(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.root, hostDirectory("host-a"))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.log"), []byte("{corrupt}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{RootDir: f.root, Pins: []Pin{f.pin()}, MaxHosts: 1, MaxBytes: 1 << 20}); err == nil {
		t.Fatal("accepted corrupt durable journal")
	}
}

func TestStartupFailsClosedOnIncompleteJournalTail(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.root, hostDirectory("host-a"))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.log"), []byte(`{"partial"`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{RootDir: f.root, Pins: []Pin{f.pin()}, MaxHosts: 1, MaxBytes: 1 << 20}); err == nil {
		t.Fatal("accepted incomplete journal tail")
	}
}
