//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/xhelix/xhelix/pkg/localapi"
	"path/filepath"
	"strings"
	"testing"
)

func TestDurableAlertCLIReadsExactEvidenceWithoutNumericCoercion(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(sock)
	server.RegisterHandler("alerts.durable", func(context.Context, json.RawMessage) (any, error) {
		return json.RawMessage(`{"enabled":true,"exact":9007199254740993}`), nil
	})
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	cmd := newAlertsCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"durable", "--sock", sock, "--limit", "1"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "9007199254740993") {
		t.Fatal("CLI coerced forensic integer", out.String())
	}
}
