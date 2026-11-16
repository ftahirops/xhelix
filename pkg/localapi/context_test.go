package localapi

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestContextUnaryPreservesUint64AndPinsKernelPeerUID(t *testing.T) {
	path := tempSocket(t)
	s := NewServer(path)
	s.RegisterHandler("exact", func(context.Context, json.RawMessage) (any, error) {
		return struct {
			Birth uint64 `json:"birth"`
		}{^uint64(0)}, nil
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	c, err := DialContext(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := c.PeerUID()
	if err != nil || uid != uint32(os.Geteuid()) {
		t.Fatal("kernel daemon peer identity lost", uid, err)
	}
	var out struct {
		Birth uint64 `json:"birth"`
	}
	if err = c.CallContext(context.Background(), "exact", nil, &out); err != nil || out.Birth != ^uint64(0) {
		t.Fatal("context RPC lost exact integer", out, err)
	}
	if err = c.CallContext(context.Background(), "exact", nil, &out); err == nil {
		t.Fatal("consumed context connection reused")
	}
}
func TestContextUnaryDeadlineCancelsAndJoinsRemoteCooperativeHandler(t *testing.T) {
	path := tempSocket(t)
	joined := make(chan struct{})
	s := NewServer(path)
	s.RegisterHandler("wait", func(ctx context.Context, _ json.RawMessage) (any, error) {
		<-ctx.Done()
		close(joined)
		return nil, ctx.Err()
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	c, err := DialContext(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err = c.CallContext(ctx, "wait", nil, nil); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrCallUncertain) {
		t.Fatal("deadline lost uncertainty/cancellation", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("context RPC overran caller deadline")
	}
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("connection cancellation did not reach handler")
	}
}
func TestContextResponseParserDepthAndEncodingBounds(t *testing.T) {
	for _, raw := range [][]byte{append([]byte(`{"x":"`), 0xff, '"', '}'), []byte(`{} {}`), []byte(`{"x":` + strings.Repeat("[", 33) + "0" + strings.Repeat("]", 33) + "}")} {
		if validateContextJSON(raw) == nil {
			t.Fatal("invalid context response accepted")
		}
	}
}

func TestContextUnaryRejectsWrongMethodTerminatorAndOversizedReply(t *testing.T) {
	for _, which := range []string{"method", "end", "missing", "oversize", "duplicate"} {
		t.Run(which, func(t *testing.T) {
			path := tempSocket(t)
			listener, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, e := listener.Accept()
				if e != nil {
					return
				}
				defer conn.Close()
				var req frame
				if readFrame(conn, &req) != nil {
					return
				}
				switch which {
				case "oversize":
					var prefix [4]byte
					binary.BigEndian.PutUint32(prefix[:], ContextResponseLimit+1)
					conn.Write(prefix[:])
				case "duplicate":
					raw := []byte(`{"method":"wrong","method":"call","data":{"ok":true}}`)
					var prefix [4]byte
					binary.BigEndian.PutUint32(prefix[:], uint32(len(raw)))
					conn.Write(prefix[:])
					conn.Write(raw)
				default:
					reply := envelope{Method: "call", Data: map[string]bool{"ok": true}}
					if which == "method" {
						reply.Method = "other"
					}
					if which == "end" {
						reply.End = true
					}
					if which == "missing" {
						reply.Data = nil
					}
					_ = writeFrame(conn, reply)
				}
			}()
			client, err := DialContext(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				OK bool `json:"ok"`
			}
			if err = client.CallContext(context.Background(), "call", nil, &out); err == nil || !errors.Is(err, ErrCallUncertain) {
				t.Fatal("unqualified response accepted", err)
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("test server did not join")
			}
		})
	}
}
