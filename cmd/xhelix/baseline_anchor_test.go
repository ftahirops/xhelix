package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/chain"
	"github.com/xhelix/xhelix/pkg/chainmirror"
)

func TestBehaviorApprovalAnchorWaitsForDurableMirrorReceipt(t *testing.T) {
	ca, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, commonName string, usage x509.ExtKeyUsage, server bool) (tls.Certificate, []byte, []byte) {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		if server {
			template.DNSNames = []string{"localhost"}
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, e := x509.CreateCertificate(rand.Reader, template, caCert, pub, caKey)
		if e != nil {
			t.Fatal(e)
		}
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		private, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key, Leaf: cert}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	}
	serverCert, _, _ := issue(2, "localhost", x509.ExtKeyUsageServerAuth, true)
	_, clientCertPEM, clientKeyPEM := issue(3, "xhelix test client", x509.ExtKeyUsageClientAuth, false)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(caCert)
	seen := make(chan chainmirror.Manifest, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var manifest chainmirror.Manifest
		if err := json.NewDecoder(r.Body).Decode(&manifest); err != nil {
			http.Error(w, "invalid manifest", http.StatusBadRequest)
			return
		}
		seen <- manifest
		_ = json.NewEncoder(w).Encode(chainmirror.Receipt{Sequence: manifest.Sequence, TailHashHex: manifest.HashHex, StoredAt: time.Now().UTC()})
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots}
	server.StartTLS()
	defer server.Close()

	state := t.TempDir()
	clientCertPath, clientKeyPath, caPath := filepath.Join(state, "client.crt"), filepath.Join(state, "client.key"), filepath.Join(state, "ca.crt")
	for path, data := range map[string][]byte{clientCertPath: clientCertPEM, clientKeyPath: clientKeyPEM, caPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pusher, err := chainmirror.New(chainmirror.Config{URL: server.URL, HostID: "test-host", ClientCert: clientCertPath, ClientKey: clientKeyPath, CABundle: caPath, Timeout: time.Second, MaxQueue: 8, MaxInFlight: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pusher.Close(context.Background())
	_, chainKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := chainmirror.OpenOutbox(filepath.Join(state, "outbox"), chainKey, 8, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := pusher.EnableOutbox(outbox); err != nil {
		t.Fatal(err)
	}
	chainLog, err := chain.New(filepath.Join(state, "chain"), chainKey)
	if err != nil {
		t.Fatal(err)
	}
	chainLog.OnFinalized = func(batch chain.FinalizedBatch) {
		manifest, err := mirrorManifest(batch, "test-host")
		if err != nil {
			t.Errorf("build mirror manifest: %v", err)
			return
		}
		pusher.Push(context.Background(), manifest)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	anchor, err := anchorBehaviorApprovalForTarget(ctx, chainLog, pusher, true, "test-host", "machine:test", hash, "operator:test", "approved contract", "signed-authorization")
	if err != nil {
		t.Fatal(err)
	}
	if anchor.Version != 1 || anchor.HostID != "test-host" || anchor.Sequence != 1 || anchor.TailHashHex == "" || anchor.WarningGap != 0 {
		t.Fatalf("unexpected persisted approval anchor: %+v", anchor)
	}
	select {
	case manifest := <-seen:
		if manifest.HostID != "test-host" || manifest.Sequence != anchor.Sequence || manifest.HashHex != anchor.TailHashHex {
			t.Fatalf("anchor did not bind exact mirrored chain batch: manifest=%+v anchor=%+v", manifest, anchor)
		}
	case <-ctx.Done():
		t.Fatal("mirror did not receive approval prepare batch")
	}
	checkpoint, checkpointHash := outbox.Checkpoint()
	if checkpoint != anchor.Sequence || checkpointHash != anchor.TailHashHex || outbox.HasPending(anchor.Sequence) {
		t.Fatalf("exact remote receipt was not durably acknowledged in outbox: sequence=%d hash=%s anchor=%+v", checkpoint, checkpointHash, anchor)
	}
	if stats := pusher.Stats(); stats.WarningGaps != 0 || stats.Dropped != 0 {
		t.Fatalf("mirror continuity degraded during approval: %+v", stats)
	}
}
