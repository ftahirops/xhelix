package autobaseline

import (
	"context"
	"github.com/xhelix/xhelix/pkg/model"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIOCAdmissionChecksBothHashAndExactDestination(t *testing.T) {
	for _, mode := range []string{"hash", "ipv4", "ipv6"} {
		t.Run(mode, func(t *testing.T) {
			alerts := 0
			hash := strings.Repeat("a", 64)
			dst := "203.0.113.7"
			if mode == "ipv6" {
				dst = "2001:db8::7"
			}
			m, err := New(Options{IOCCheck: func(sha, ip string) bool {
				if mode == "hash" {
					return sha == hash
				}
				return ip == dst
			}, PoisonAlert: func(string, string, string) { alerts++ }})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			e := model.NewEvent("ebpf.net", model.SeverityInfo)
			e.Image = "/usr/sbin/nginx"
			e.Tags = map[string]string{"kind": "net_connect", "dst_ip": dst, "dst_port": "443", "protocol": "tcp"}
			if mode == "hash" {
				e.Tags["exe_sha256"] = hash
			}
			b, ok := EventToBehavior(e)
			if !ok {
				t.Fatal("fixture did not project")
			}
			m.Observe(ImageKey(e), b)
			if alerts != 1 {
				t.Fatal("IOC rejection was not surfaced")
			}
			if err := m.ForceSeal(context.Background()); err != nil {
				t.Fatal(err)
			}
			if m.IsKnown(ImageKey(e), b) {
				t.Fatal("malicious observation became familiar")
			}
		})
	}
}
func TestLateIOCMatchCannotUseAlreadySealedFamiliarity(t *testing.T) {
	var bad atomic.Bool
	m, err := New(Options{IOCCheck: func(string, string) bool { return bad.Load() }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Image = "/usr/bin/app"
	e.Tags = map[string]string{"kind": "net_connect", "dst_ip": "203.0.113.9", "dst_port": "443", "protocol": "tcp"}
	b, _ := EventToBehavior(e)
	m.Observe(ImageKey(e), b)
	if err := m.ForceSeal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !m.IsKnown(ImageKey(e), b) {
		t.Fatal("clean observed fixture not sealed")
	}
	bad.Store(true)
	if m.IsKnown(ImageKey(e), b) {
		t.Fatal("late indicator bypassed through old familiarity")
	}
}
func TestIOCAlertCallbackRunsOutsideManagerLock(t *testing.T) {
	var m *Manager
	var err error
	m, err = New(Options{IOCCheck: func(string, string) bool { return true }, PoisonAlert: func(string, string, string) { _ = m.Mode() }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	done := make(chan struct{})
	go func() { m.Observe("/bin/app|sha:"+strings.Repeat("a", 64), Behavior{Action: "spawn"}); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("alert callback re-entered held baseline lock")
	}
}

func TestBinarySwapAlertCallbackAlsoRunsOutsideManagerLock(t *testing.T) {
	var m *Manager
	var err error
	alerts := 0
	m, err = New(Options{PoisonAlert: func(string, string, string) { _ = m.Mode(); alerts++ }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	done := make(chan struct{})
	go func() {
		m.Observe("/bin/app|sha:"+strings.Repeat("a", 64), Behavior{Action: "spawn"})
		m.Observe("/bin/app|sha:"+strings.Repeat("b", 64), Behavior{Action: "spawn"})
		close(done)
	}()
	select {
	case <-done:
		if alerts != 1 {
			t.Fatal("swap callback missing")
		}
	case <-time.After(time.Second):
		t.Fatal("binary-swap callback re-entered baseline lock")
	}
}
