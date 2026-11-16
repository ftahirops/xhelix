package identity

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestReadPAMRecordBoundsAndResynchronizes(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", maxPAMRecordBytes+100)+"\n{\"type\":\"session\"}\n"), pamReaderBytes)
	line, oversized, complete, err := readPAMRecord(r, maxPAMRecordBytes)
	if err != nil || !oversized || !complete || line != nil {
		t.Fatalf("oversized record result line=%q oversized=%v complete=%v err=%v", line, oversized, complete, err)
	}
	line, oversized, complete, err = readPAMRecord(r, maxPAMRecordBytes)
	if err != nil || oversized || !complete || string(line) != "{\"type\":\"session\"}\n" {
		t.Fatalf("following record line=%q oversized=%v complete=%v err=%v", line, oversized, complete, err)
	}
}

func TestReadPAMRecordDiscardsPartialEOF(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(`{"type":"session"}`))
	line, oversized, complete, err := readPAMRecord(r, maxPAMRecordBytes)
	if !errors.Is(err, io.EOF) || oversized || complete || line != nil {
		t.Fatalf("partial record result line=%q oversized=%v complete=%v err=%v", line, oversized, complete, err)
	}
}

func TestPAMBridgeCapsIdleConnectionsAndReportsLoss(t *testing.T) {
	b := NewPAMBridge(filepath.Join(t.TempDir(), "pam.sock"), "test")
	if err := b.Start(context.Background(), make(chan model.Event)); err != nil {
		t.Fatal(err)
	}
	clients := make([]net.Conn, 0, maxPAMConnections+1)
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
		_ = b.Stop(context.Background())
	}()
	for i := 0; i < maxPAMConnections+1; i++ {
		c, err := net.Dial("unix", b.SocketPath)
		if err != nil {
			t.Fatalf("connect %d: %v", i, err)
		}
		clients = append(clients, c)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if b.Health().DropCount > 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("connection limit did not report loss: %+v", b.Health())
}

func TestPAMBridgeJoinsIdleClientsAndRestarts(t *testing.T) {
	b := NewPAMBridge(filepath.Join(t.TempDir(), "pam.sock"), "test")
	for generation := 0; generation < 3; generation++ {
		ctx, cancel := context.WithCancel(context.Background())
		out := make(chan model.Event, 1)
		if err := b.Start(ctx, out); err != nil {
			t.Fatal(err)
		}
		clients := make([]net.Conn, 0, 8)
		for i := 0; i < 8; i++ {
			c, err := net.Dial("unix", b.SocketPath)
			if err != nil {
				t.Fatal(err)
			}
			clients = append(clients, c)
			if i == 0 {
				// A complete record confirms at least one accepted reader ran.
				_, _ = c.Write([]byte("{\"user\":\"test\"}\n"))
				select {
				case <-out:
				case <-time.After(time.Second):
					t.Fatal("reader never started")
				}
			} else {
				_, _ = c.Write([]byte("{\"user\":"))
			}
		}
		if generation%2 == 0 {
			cancel()
			waitDone(t, b.life.done)
		}
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
				defer stopCancel()
				if err := b.Stop(stopCtx); err != nil {
					t.Errorf("Stop: %v", err)
				}
			}()
		}
		wg.Wait()
		cancel()
		close(out)
		for _, c := range clients {
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			_, err := c.Read(make([]byte, 1))
			_ = c.Close()
			if err == nil {
				t.Fatal("idle client remained open")
			}
			if e, ok := err.(net.Error); ok && e.Timeout() {
				t.Fatal("idle client was not closed")
			}
		}
		if _, err := os.Lstat(b.SocketPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("socket still present: %v", err)
		}
	}
}

func TestPAMBridgePreservesUnrelatedSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pam.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	b := NewPAMBridge(path, "test")
	if err := b.Start(context.Background(), nil); err == nil {
		t.Fatal("replaced existing listener")
	}
	if err := b.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("unrelated listener lost: %v", err)
	}
	_ = c.Close()
}
