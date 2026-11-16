package runtimecontext

import (
	"bufio"
	"bytes"
	"errors"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type responseWriter struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	writeErr error
	short    bool
}

func (w *responseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *responseWriter) WriteHeader(code int) {
	if code < 100 || code > 999 {
		panic("invalid status")
	}
	if code < 200 && code != 101 {
		return
	}
	if w.status == 0 {
		w.status = code
	}
}
func (w *responseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	if w.short && len(b) > 0 {
		return len(b) - 1, nil
	}
	return w.body.Write(b)
}

type capableResponseWriter struct {
	*responseWriter
	flushes   int
	flushErr  error
	pushes    int
	readFrom  int
	strings   int
	deadlines int
	duplex    int
	hijacked  bool
}

func (w *capableResponseWriter) Flush() {
	w.flushes++
	if w.status == 0 {
		w.status = 200
	}
}
func (w *capableResponseWriter) FlushError() error        { w.Flush(); return w.flushErr }
func (w *capableResponseWriter) CloseNotify() <-chan bool { return make(chan bool) }
func (w *capableResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.hijacked = true
	return nil, nil, nil
}
func (w *capableResponseWriter) ReadFrom(r io.Reader) (int64, error) {
	w.readFrom++
	return io.Copy(&w.body, r)
}
func (w *capableResponseWriter) WriteString(s string) (int, error) {
	w.strings++
	return w.Write([]byte(s))
}
func (w *capableResponseWriter) SetReadDeadline(time.Time) error  { w.deadlines++; return nil }
func (w *capableResponseWriter) SetWriteDeadline(time.Time) error { w.deadlines++; return nil }
func (w *capableResponseWriter) EnableFullDuplex() error          { w.duplex++; return nil }
func (w *capableResponseWriter) Push(string, *http.PushOptions) error {
	w.pushes++
	return http.ErrNotSupported
}

type flushErrorWriter struct {
	*responseWriter
	calls int
}

func (w *flushErrorWriter) FlushError() error { w.calls++; return errors.New("flush failed") }

func TestHTTPResponseStatusErrorsAndBodyCompleteness(t *testing.T) {
	for _, mode := range []string{"empty", "success", "client-error", "server-error", "nonstandard-error", "informational", "duplicate", "panic", "write-error", "short-write", "truncated", "head", "no-content", "not-modified", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			original := &responseWriter{}
			head := mode == "head"
			w, o := newHTTPObservation(original, head)
			returned, canceled := true, false
			switch mode {
			case "success":
				w.WriteHeader(201)
				w.Write([]byte("private-body"))
			case "client-error":
				w.WriteHeader(403)
			case "server-error":
				w.WriteHeader(503)
			case "nonstandard-error":
				w.WriteHeader(799)
			case "informational":
				w.WriteHeader(103)
				w.WriteHeader(201)
			case "duplicate":
				w.WriteHeader(503)
				w.WriteHeader(200)
			case "panic":
				returned = false
			case "write-error":
				original.writeErr = io.ErrClosedPipe
				if _, err := w.Write([]byte("x")); err != io.ErrClosedPipe {
					t.Fatal("write error changed", err)
				}
			case "short-write":
				original.short = true
				if n, err := w.Write([]byte("xx")); n != 1 || err != nil {
					t.Fatal("short-write result changed", n, err)
				}
			case "truncated", "head":
				w.Header().Set("Content-Length", "10")
				w.WriteHeader(200)
			case "no-content":
				w.Header().Set("Content-Length", "10")
				w.WriteHeader(204)
			case "not-modified":
				w.Header().Set("Content-Length", "10")
				w.WriteHeader(304)
			case "canceled":
				canceled = true
			}
			observed := o.finish(returned, canceled)
			want := "success"
			switch mode {
			case "client-error", "server-error", "nonstandard-error", "duplicate", "panic", "write-error", "short-write":
				want = "error"
			case "truncated":
				want = "unknown"
			case "canceled":
				want = "canceled"
			}
			if observed.Outcome() != want {
				t.Fatal("wrong completion", observed, observed.Outcome(), want)
			}
			if err := observed.validate(); err != nil {
				t.Fatal(err)
			}
			if mode == "informational" && observed.Status != 201 {
				t.Fatal("informational status hid final status", observed)
			}
			if mode == "success" && (observed.BytesAccepted != 12 || original.body.String() != "private-body") {
				t.Fatal("response bytes changed", observed)
			}
		})
	}
}
func interfaceSet(w http.ResponseWriter) [9]bool {
	_, a := w.(http.Flusher)
	_, b := w.(interface{ FlushError() error })
	_, c := w.(http.CloseNotifier)
	_, d := w.(http.Hijacker)
	_, e := w.(io.ReaderFrom)
	_, f := w.(interface {
		SetReadDeadline(time.Time) error
		SetWriteDeadline(time.Time) error
	})
	_, g := w.(interface{ EnableFullDuplex() error })
	_, h := w.(http.Pusher)
	_, i := w.(io.StringWriter)
	return [9]bool{a, b, c, d, e, f, g, h, i}
}
func TestHTTPWrapperPreservesOptionalInterfacesAndControllerBehavior(t *testing.T) {
	plain := &responseWriter{}
	w, _ := newHTTPObservation(plain, false)
	if interfaceSet(w) != interfaceSet(plain) {
		t.Fatal("wrapper advertised unsupported optional methods", interfaceSet(w))
	}
	if err := http.NewResponseController(w).Flush(); !errors.Is(err, http.ErrNotSupported) {
		t.Fatal("unsupported controller flush changed", err)
	}
	capable := &capableResponseWriter{responseWriter: &responseWriter{}}
	w, o := newHTTPObservation(capable, false)
	if interfaceSet(w) != interfaceSet(capable) {
		t.Fatal("writer capabilities hidden", interfaceSet(w))
	}
	if _, err := io.WriteString(w, "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.(io.ReaderFrom).ReadFrom(bytes.NewBufferString("two")); err != nil {
		t.Fatal(err)
	}
	control := http.NewResponseController(w)
	if err := control.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := control.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := control.SetWriteDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := control.EnableFullDuplex(); err != nil {
		t.Fatal(err)
	}
	if err := w.(http.Pusher).Push("/asset", nil); !errors.Is(err, http.ErrNotSupported) {
		t.Fatal("push behavior changed", err)
	}
	observed := o.finish(true, false)
	if observed.BytesAccepted != 6 || observed.Outcome() != "success" || capable.strings != 1 || capable.readFrom != 1 || capable.flushes != 1 || capable.deadlines != 2 || capable.duplex != 1 || capable.pushes != 1 {
		t.Fatal("capability forwarding/counting changed", observed, capable)
	}
	if _, _, err := control.Hijack(); err != nil {
		t.Fatal(err)
	}
	if observed := o.finish(true, false); !observed.Hijacked || observed.Outcome() != "unknown" {
		t.Fatal("hijacked lifecycle presented as complete", observed)
	}
	standalone := &flushErrorWriter{responseWriter: &responseWriter{}}
	w, o = newHTTPObservation(standalone, false)
	if interfaceSet(w) != interfaceSet(standalone) {
		t.Fatal("standalone FlushError interface changed")
	}
	if err := http.NewResponseController(w).Flush(); err == nil {
		t.Fatal("flush error hidden")
	}
	if result := o.finish(true, false); result.Outcome() != "error" || standalone.calls != 1 {
		t.Fatal("controller bypassed observation", result)
	}
}

func TestHTTPCompletionCannotContradictSignedFrameStageOrOutcome(t *testing.T) {
	base := Frame{Version: 1, NodeID: "node", BootID: "boot", Generation: 1, Process: workloadidentity.ProcessRef{PID: 2, StartBootNS: 1, CgroupID: 1}, Session: strings.Repeat("a", 32), Sequence: 2, EventBootNS: 2, Stage: "end", Context: Context{ID: strings.Repeat("b", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}, EndOutcome: "error", HTTP: &HTTPResponse{Status: 503, StatusSource: "explicit", HandlerReturned: true, BytesKnown: true}}
	if err := base.validate(); err != nil {
		t.Fatal(err)
	}
	contradictory := base
	contradictory.EndOutcome = "success"
	if err := contradictory.validate(); err == nil {
		t.Fatal("failed response claimed successful completion")
	}
	job := base
	job.Context.Kind = "job"
	if err := job.validate(); err == nil {
		t.Fatal("job acquired HTTP completion identity")
	}
	operation := base
	operation.Stage = "operation"
	if err := operation.validate(); err == nil {
		t.Fatal("HTTP result accepted outside end")
	}
}
