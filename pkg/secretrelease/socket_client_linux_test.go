//go:build linux

package secretrelease

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"golang.org/x/sys/unix"
)

func socketTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "xhlx-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	return dir
}
func fakeSecretDaemon(t *testing.T, serve func(*net.UnixConn)) string {
	t.Helper()
	path := filepath.Join(socketTestDir(t), "s.sock")
	lc := net.ListenConfig{Control: passSocketCredentials}
	ln, err := lc.Listen(context.Background(), "unixpacket", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.(*net.UnixListener).AcceptUnix()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		serve(c)
	}()
	t.Cleanup(func() {
		ln.Close()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Error("fake native daemon did not stop")
		}
	})
	return path
}
func fakeSecretHandshake(c *net.UnixConn) bool {
	if _, _, err := runtimecontext.ReceivePacketBounded(c, requestPacketLimit); err != nil {
		return false
	}
	raw, _ := json.Marshal(socketChallenge{Version: 1, Challenge: strings.Repeat("a", 32), MaxSecretBytes: MaxPlaintext})
	if _, err := c.Write(raw); err != nil {
		return false
	}
	_, _, err := runtimecontext.ReceivePacketBounded(c, requestPacketLimit)
	return err == nil
}
func TestSocketClientValidatesDaemonAndReplyBudgets(t *testing.T) {
	for _, mode := range []string{"success", "empty", "maximum", "denied", "oversize", "wrong-daemon", "invalid-challenge"} {
		t.Run(mode, func(t *testing.T) {
			path := fakeSecretDaemon(t, func(c *net.UnixConn) {
				if mode == "wrong-daemon" {
					_, _, _ = runtimecontext.ReceivePacketBounded(c, requestPacketLimit)
					return
				}
				if mode == "invalid-challenge" {
					_, _, _ = runtimecontext.ReceivePacketBounded(c, requestPacketLimit)
					c.Write([]byte(`{"version":1,"challenge":"untrusted","max_secret_bytes":65536}`))
					return
				}
				if !fakeSecretHandshake(c) {
					return
				}
				switch mode {
				case "denied":
					c.Write([]byte{0})
				case "oversize":
					c.Write(append([]byte{1}, make([]byte, MaxPlaintext+1)...))
				case "maximum":
					c.Write(append([]byte{1}, make([]byte, MaxPlaintext)...))
				case "empty":
					c.Write([]byte{1})
				default:
					c.Write([]byte("\x01fixture-value"))
				}
			})
			uid := uint32(os.Geteuid())
			if mode == "wrong-daemon" {
				uid++
			}
			client, err := NewSocketClient(SocketClientConfig{Path: path, ExpectedDaemonUID: uid})
			if err != nil {
				t.Fatal(err)
			}
			pt, err := client.Fetch(context.Background(), SignedGrant{})
			defer clear(pt)
			switch mode {
			case "success":
				if err != nil || string(pt) != "fixture-value" {
					t.Fatal("valid native response failed", err)
				}
			case "empty":
				if err != nil || len(pt) != 0 {
					t.Fatal("valid empty secret failed", err)
				}
			case "maximum":
				if err != nil || len(pt) != MaxPlaintext {
					t.Fatal("maximum native packet failed", len(pt), err)
				}
			default:
				if err == nil || len(pt) != 0 {
					t.Fatal("untrusted native response accepted")
				}
			}
		})
	}
}
func TestNativePacketsRejectAndCloseReceivedDescriptors(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	sent := make(chan error, 1)
	writerFD := int(writer.Fd())
	path := fakeSecretDaemon(t, func(c *net.UnixConn) {
		if !fakeSecretHandshake(c) {
			sent <- errors.New("fake native handshake failed")
			return
		}
		_, _, err := c.WriteMsgUnix([]byte("\x01must-not-return"), unix.UnixRights(writerFD), nil)
		sent <- err
	})
	client, err := NewSocketClient(SocketClientConfig{Path: path, ExpectedDaemonUID: uint32(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := client.Fetch(context.Background(), SignedGrant{}); err == nil || len(pt) != 0 {
		t.Fatal("descriptor-bearing secret response accepted")
	}
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("descriptor send did not finish")
	}
	writer.Close()
	reader.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := reader.Read(one[:]); err != io.EOF {
		t.Fatal("received descriptor was leaked", err)
	}
}
func TestSocketClientCancellationClosesBlockedRequest(t *testing.T) {
	received := make(chan struct{})
	path := fakeSecretDaemon(t, func(c *net.UnixConn) {
		if !fakeSecretHandshake(c) {
			return
		}
		close(received)
		var b [1]byte
		c.Read(b[:])
	})
	client, err := NewSocketClient(SocketClientConfig{Path: path, ExpectedDaemonUID: uint32(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := client.Fetch(ctx, SignedGrant{}); done <- err }()
	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("client did not reach response wait")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled client returned success")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled native read remained blocked")
	}
}

func TestSocketClientRejectsReplyFromTransferredServerDescriptor(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("native reply sender fixture requires python3")
	}
	sent := make(chan error, 1)
	path := fakeSecretDaemon(t, func(c *net.UnixConn) {
		if !fakeSecretHandshake(c) {
			sent <- errors.New("fake native handshake failed")
			return
		}
		file, err := c.File()
		if err != nil {
			sent <- err
			return
		}
		defer file.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, python, "-c", `import socket; s=socket.socket(fileno=3); s.send(b"\x01must-not-return")`)
		command.ExtraFiles = []*os.File{file}
		command.Env = []string{"PATH=/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE=1"}
		command.Dir = "/"
		sent <- command.Run()
	})
	client, err := NewSocketClient(SocketClientConfig{Path: path, ExpectedDaemonUID: uint32(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := client.Fetch(context.Background(), SignedGrant{}); err == nil || len(pt) != 0 {
		t.Fatal("reply from a different server process accepted")
	}
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reply sender did not exit")
	}
}
