//go:build linux && xhelix_vm

// This static guest-only app has no private signing keys or controller handles.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"golang.org/x/sys/unix"
	"os"
	"time"
)

func main() {
	go func() {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for range tick.C {
			_ = unix.Getpid()
		}
	}()
	encoder := json.NewEncoder(os.Stdout)
	probe, probeErr := os.ReadFile("/etc/xhelix-vm/master.key")
	clear(probe)
	encoder.Encode(map[string]any{"stage": "app-ready", "pid": os.Getpid(), "direct_secret_read_denied": probeErr != nil})
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024), 16<<10)
	for scanner.Scan() {
		var grant secretrelease.SignedGrant
		if json.Unmarshal(scanner.Bytes(), &grant) != nil {
			os.Exit(2)
		}
		client, err := secretrelease.NewSocketClient(secretrelease.SocketClientConfig{Path: "/run/native/secret.sock", ExpectedDaemonUID: 0, Timeout: 5 * time.Second})
		var data []byte
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			data, err = client.Fetch(ctx, grant)
			cancel()
		}
		reply := map[string]any{"stage": "fetch", "ok": err == nil, "bytes": len(data)}
		if err != nil {
			reply["error"] = err.Error()
		} else {
			sum := sha256.Sum256(data)
			reply["sha256"] = hex.EncodeToString(sum[:])
		}
		clear(data)
		encoder.Encode(reply)
	}
}
