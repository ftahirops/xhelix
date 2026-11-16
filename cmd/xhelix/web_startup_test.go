package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/ui/web"
)

func TestWebStartupFailsClosed(t *testing.T) {
	for _, bind := range []string{"127.0.0.1:0", "0.0.0.0:0"} {
		for _, failure := range []string{"proxy", "token"} {
			t.Run(bind+"/"+failure, func(t *testing.T) {
				cfg := config.Default()
				cfg.UI.Enabled = true
				cfg.UI.Bind = bind
				cfg.Agent.StateDir = t.TempDir()
				cfg.Agent.LogDir = t.TempDir()
				want := "ui trusted_proxies"
				if failure == "proxy" {
					cfg.UI.TrustedProxies = []string{"invalid-cidr"}
				} else {
					// A directory cannot be read or generated as a token file.
					cfg.UI.TokenFile = filepath.Join(cfg.Agent.StateDir)
					want = "ui authentication"
				}
				log := slog.New(slog.NewTextHandler(io.Discard, nil))
				raw := web.NewServer(web.Config{Addr: bind, Log: log})
				srv, err := startWebServer(context.Background(), log, cfg, raw,
					nil, nil, nil, nil, &uiStats{}, nil)
				if srv != nil || err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("startup must fail closed: server=%v err=%v", srv, err)
				}
			})
		}
	}
}

func TestProtectedWebListenerStartup(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	newConfig := func(t *testing.T, bind string) config.Config {
		t.Helper()
		cfg := config.Default()
		cfg.UI.Enabled = true
		cfg.UI.Bind = bind
		cfg.UI.AllowIPs = []string{"127.0.0.1"}
		cfg.Agent.StateDir = t.TempDir()
		cfg.Agent.LogDir = t.TempDir()
		cfg.UI.TokenFile = filepath.Join(cfg.Agent.StateDir, "token")
		if err := os.WriteFile(cfg.UI.TokenFile, []byte(strings.Repeat("a", 64)), 0o600); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	t.Run("occupied bind returns error", func(t *testing.T) {
		occupied, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer occupied.Close()
		cfg := newConfig(t, occupied.Addr().String())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		raw := web.NewServer(web.Config{Addr: cfg.UI.Bind, Log: log})
		srv, err := startWebServer(ctx, log, cfg, raw, nil, nil, nil, nil, &uiStats{}, nil)
		if err == nil || srv != nil || !strings.Contains(err.Error(), "ui listen") {
			t.Fatalf("bind error must reach caller: server=%v err=%v", srv, err)
		}
	})
	t.Run("anonymous request rejected", func(t *testing.T) {
		cfg := newConfig(t, "127.0.0.1:0")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		raw := web.NewServer(web.Config{Addr: cfg.UI.Bind, Log: log})
		srv, err := startWebServer(ctx, log, cfg, raw, nil, nil, nil, nil, &uiStats{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		client := &http.Client{Timeout: time.Second}
		resp, err := client.Get("http://" + srv.Addr + "/ui")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("anonymous request status=%d, want 401", resp.StatusCode)
		}
	})
}
