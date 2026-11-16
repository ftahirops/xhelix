// Package localapi is the local-socket interface xhelix exposes
// for the my-net-gate sibling UI. JSON-over-Unix-socket (the
// stdlib has no gRPC; this keeps the daemon CGO-free and the
// surface trivially scriptable).
//
// Protocol: one request → one or many responses on the same conn.
//
//	[4 bytes BE length][JSON payload]   repeated
//
// The server side dispatches request method names to registered
// handlers. Two-way streaming is supported by handlers that keep
// emitting frames until the client closes the conn.
//
// Pure-Go, stdlib only. mTLS-over-Unix is overkill for an LSM-
// path local socket; the kernel-enforced 0700 directory and 0660
// socket mode + getsockopt(SO_PEERCRED) for client uid checks are
// the appropriate trust model.
//
// Auth: callers pass an OptionAllowUIDs list. The server rejects
// any client whose peer credentials don't match. PID is logged
// for forensics but not used for auth (PIDs can be spoofed via
// timing; UIDs cannot without root).
package localapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// Server is the local-socket dispatcher.
type Server struct {
	path                 string
	allowUIDs            map[uint32]struct{}
	explicitUIDAllowlist bool
	allowWorldConnect    bool
	socketMode           os.FileMode
	maxConnections       int
	maxFrameSize         int
	ioTimeout            time.Duration
	mu                   sync.RWMutex
	handlers             map[string]Handler
	streamers            map[string]Streamer
	run                  *serverRun
	stopped              bool
}

type serverRun struct {
	ctx      context.Context
	cancel   context.CancelFunc
	listener *net.UnixListener
	socket   os.FileInfo
	conns    map[net.Conn]struct{} // guarded by Server.mu
	wg       sync.WaitGroup        // accept loop, connections, and stream callbacks
	done     chan struct{}
}

// Handler is a single-request → single-response method.
type Handler func(ctx context.Context, req json.RawMessage) (any, error)

// Streamer is a single-request → many-responses method. The
// handler writes onto out until it returns or ctx is cancelled. It may
// close out before returning. It must honor ctx and join any work it spawns
// before returning, as must unary handlers.
type Streamer func(ctx context.Context, req json.RawMessage, out chan<- any) error

// Option mutates the Server.
type Option func(*Server)

// OptionAllowUIDs adds uids to the accept-list. If never set, the
// server accepts only its own uid (the running daemon's).
func OptionAllowUIDs(uids ...uint32) Option {
	return func(s *Server) {
		s.explicitUIDAllowlist = true
		for _, u := range uids {
			s.allowUIDs[u] = struct{}{}
		}
	}
}

// OptionSocketMode sets the socket mode. The default remains 0660.
func OptionSocketMode(mode os.FileMode) Option {
	return func(s *Server) { s.socketMode = mode.Perm() }
}

// OptionWorldConnectForAllowlistedPeers permits mode 0666 only when an
// explicit UID allowlist is configured. SO_PEERCRED authorization still runs
// before request parsing; use a root-owned, non-writable socket directory.
func OptionWorldConnectForAllowlistedPeers() Option {
	return func(s *Server) { s.allowWorldConnect = true }
}

// OptionMaxConnections bounds accepted handlers for this server. Zero keeps
// the legacy unbounded behavior; values above 4096 are rejected at Start.
func OptionMaxConnections(max int) Option {
	return func(s *Server) { s.maxConnections = max }
}

// OptionIOTimeout bounds a connection's read/write lifetime. Zero leaves the
// legacy timeout behavior unchanged.
func OptionIOTimeout(timeout time.Duration) Option {
	return func(s *Server) { s.ioTimeout = timeout }
}

// OptionMaxFrameSize bounds one inbound JSON frame. Zero preserves the
// historical 16 MiB limit. Smaller per-server limits are useful for narrow
// protocols that accept only small unary requests.
func OptionMaxFrameSize(max int) Option {
	return func(s *Server) { s.maxFrameSize = max }
}

// NewServer returns a Server bound to path. Must be Start()ed
// before it accepts connections.
func NewServer(path string, opts ...Option) *Server {
	s := &Server{
		path:       path,
		allowUIDs:  map[uint32]struct{}{},
		handlers:   map[string]Handler{},
		streamers:  map[string]Streamer{},
		socketMode: 0o660,
	}
	for _, o := range opts {
		o(s)
	}
	if len(s.allowUIDs) == 0 {
		s.allowUIDs[uint32(os.Geteuid())] = struct{}{}
	}
	return s
}

// RegisterHandler binds a method name to a unary handler.
func (s *Server) RegisterHandler(method string, h Handler) {
	s.mu.Lock()
	s.handlers[method] = h
	s.mu.Unlock()
}

// RegisterStreamer binds a method name to a streaming handler.
func (s *Server) RegisterStreamer(method string, h Streamer) {
	s.mu.Lock()
	s.streamers[method] = h
	s.mu.Unlock()
}

// Start binds the socket and begins accepting connections in a
// background goroutine. Repeated calls while running are idempotent; the
// first context owns the server. The socket directory must be trusted and
// protected from concurrent path replacement. Existing paths are never removed.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return errors.New("localapi: server stopped")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.run != nil {
		return nil
	}
	mode := s.socketMode.Perm()
	if mode&0o200 == 0 {
		return errors.New("localapi: socket mode must permit owner connection")
	}
	if mode&0o007 != 0 && (!s.allowWorldConnect || mode != 0o666 || !s.explicitUIDAllowlist) {
		return errors.New("localapi: world-connectable socket requires mode 0666 and an explicit UID allowlist")
	}
	if s.maxConnections < 0 || s.maxConnections > 4096 {
		return errors.New("localapi: connection limit must be between 0 and 4096")
	}
	if s.ioTimeout < 0 || s.ioTimeout > time.Minute {
		return errors.New("localapi: I/O timeout must be between 0 and one minute")
	}
	if s.maxFrameSize < 0 || s.maxFrameSize > 16<<20 {
		return errors.New("localapi: frame limit must be between 0 and 16 MiB")
	}
	// Never unlink an existing path, even a seemingly stale socket: probing
	// and then removing it can race another server binding that path.
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.path, Net: "unix"})
	if err != nil {
		return fmt.Errorf("localapi: listen: %w", err)
	}
	ln.SetUnlinkOnClose(false)
	info, err := os.Lstat(s.path)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("localapi: stat socket: %w", err)
	}
	if err := os.Chmod(s.path, s.socketMode); err != nil {
		_ = ln.Close()
		removeSocket(s.path, info)
		return fmt.Errorf("localapi: chmod: %w", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	r := &serverRun{ctx: runCtx, cancel: cancel, listener: ln, socket: info,
		conns: make(map[net.Conn]struct{}), done: make(chan struct{})}
	s.run = r
	r.wg.Add(1)
	go s.serve(r)
	go func() {
		<-runCtx.Done()
		s.beginShutdown()
	}()
	go func() {
		r.wg.Wait()
		close(r.done)
	}()
	return nil
}

// Stop cancels all connections and waits up to five seconds for callbacks.
// Use Shutdown to supply the dependency teardown budget explicitly.
func (s *Server) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.Shutdown(ctx)
}

// Shutdown stops admission, cancels callbacks, closes accepted connections,
// and joins all server work. A nil return guarantees callbacks have exited.
// On ctx.Err(), uncooperative callbacks may still use dependencies: callers
// must not close those dependencies until a subsequent Shutdown succeeds.
// The server is single-use; Start after shutdown returns an error.
func (s *Server) Shutdown(ctx context.Context) error {
	r := s.beginShutdown()
	if r == nil {
		return nil
	}
	select {
	case <-r.done:
		return nil
	default:
	}
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("localapi: shutdown: %w", ctx.Err())
	}
}

func (s *Server) beginShutdown() *serverRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.run
	if s.stopped {
		return r
	}
	s.stopped = true
	if r != nil {
		r.cancel()
		_ = r.listener.Close()
		for conn := range r.conns {
			_ = conn.Close()
		}
		removeSocket(s.path, r.socket)
	}
	return r
}

func removeSocket(path string, owned os.FileInfo) {
	if current, err := os.Lstat(path); err == nil && os.SameFile(current, owned) {
		_ = os.Remove(path)
	}
}

func (s *Server) serve(r *serverRun) {
	defer r.wg.Done()
	defer s.beginShutdown()
	for {
		conn, err := r.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		shuttingDown := s.stopped || r.ctx.Err() != nil
		atCapacity := s.maxConnections > 0 && len(r.conns) >= s.maxConnections
		if shuttingDown || atCapacity {
			s.mu.Unlock()
			_ = conn.Close()
			if shuttingDown {
				return
			}
			continue
		}
		if s.ioTimeout > 0 {
			if err := conn.SetDeadline(time.Now().Add(s.ioTimeout)); err != nil {
				s.mu.Unlock()
				_ = conn.Close()
				continue
			}
		}
		r.conns[conn] = struct{}{}
		r.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer r.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(r.conns, conn)
				s.mu.Unlock()
			}()
			s.handleConn(r, conn)
		}()
	}
}

// peerUID returns the effective uid of the peer of a Unix-socket
// connection via SO_PEERCRED. Returns (0,false) on non-Unix or
// missing peer credentials.
func peerUID(conn net.Conn) (uint32, bool) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var cred *syscall.Ucred
	var credErr error
	err = raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || credErr != nil || cred == nil {
		return 0, false
	}
	return cred.Uid, true
}

func (s *Server) handleConn(r *serverRun, conn net.Conn) {
	defer conn.Close()
	uid, ok := peerUID(conn)
	if !ok {
		writeError(conn, "no_peer_creds")
		return
	}
	s.mu.RLock()
	_, allowed := s.allowUIDs[uid]
	s.mu.RUnlock()
	if !allowed {
		writeError(conn, "unauthorized_peer_uid")
		return
	}

	ctx, cancel := context.WithCancel(r.ctx)
	requests := make(chan frame)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer cancel()
		defer close(requests)
		for {
			var req frame
			maxFrameSize := s.maxFrameSize
			if maxFrameSize == 0 {
				maxFrameSize = 16 << 20
			}
			if err := readFrameLimit(conn, &req, uint32(maxFrameSize)); err != nil {
				return
			}
			select {
			case requests <- req:
			case <-ctx.Done():
				return
			}
		}
	}()
	defer func() {
		cancel()
		_ = conn.Close()
		<-readerDone
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case req, ok := <-requests:
			if !ok || ctx.Err() != nil {
				return
			}
			s.dispatch(ctx, r, conn, req)
		}
	}
}

// envelope is the unified wire format used in both directions.
//
//	Request:  {"method":"x", "params":<...>}
//	Response: {"method":"x", "data":<...>}            (unary)
//	Stream:   {"method":"x", "data":<...>}            (per item)
//	         {"method":"x", "end":true}              (terminator)
//	Error:    {"method":"x", "err":"..."}
type envelope struct {
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"` // request-side payload
	Data   any             `json:"data,omitempty"`   // response-side payload
	Err    string          `json:"err,omitempty"`
	End    bool            `json:"end,omitempty"`
}

// frame is the legacy name used by readFrame. Alias keeps the
// reader concise.
type frame = envelope

func (s *Server) dispatch(ctx context.Context, r *serverRun, conn net.Conn, req frame) {
	s.mu.RLock()
	h := s.handlers[req.Method]
	st := s.streamers[req.Method]
	s.mu.RUnlock()

	switch {
	case h != nil:
		out, err := h(ctx, req.Params)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			writeFrame(conn, envelope{Method: req.Method, Err: err.Error()})
			return
		}
		writeFrame(conn, envelope{Method: req.Method, Data: out})
	case st != nil:
		ch := make(chan any, 16)
		streamCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		// Run the streamer in a goroutine; all wire writes happen
		// from the dispatch goroutine so they can't interleave.
		errCh := make(chan error, 1)
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			errCh <- st(streamCtx, req.Params, ch)
		}()
		var streamErr error
	streamLoop:
		for {
			select {
			case <-ctx.Done():
				return
			case v, ok := <-ch:
				if !ok {
					ch = nil
					continue
				}
				if err := writeFrame(conn, envelope{Method: req.Method, Data: v}); err != nil {
					return
				}
			case streamErr = <-errCh:
				// The callback has exited; flush its buffered frames before End.
				for {
					select {
					case v, ok := <-ch:
						if !ok {
							break streamLoop
						}
						if ctx.Err() != nil {
							return
						}
						if err := writeFrame(conn, envelope{Method: req.Method, Data: v}); err != nil {
							return
						}
					default:
						break streamLoop
					}
				}
			}
		}
		if ctx.Err() != nil {
			return
		}
		if streamErr != nil {
			writeFrame(conn, envelope{Method: req.Method, Err: streamErr.Error(), End: true})
		} else {
			writeFrame(conn, envelope{Method: req.Method, End: true})
		}
	default:
		writeFrame(conn, envelope{Method: req.Method, Err: "unknown_method"})
	}
}

// ── wire helpers ──────────────────────────────────────────────

func readFrame(r io.Reader, f *frame) error {
	return readFrameLimit(r, f, 16<<20)
}

func readFrameLimit(r io.Reader, f *frame, maxSize uint32) error {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > maxSize {
		return errors.New("localapi: frame too large")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return decodeEnvelope(buf, f)
}

func writeFrame(w io.Writer, e envelope) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func writeError(w io.Writer, msg string) {
	_ = writeFrame(w, envelope{Err: msg})
}

// ── Client ────────────────────────────────────────────────────

// Client is the my-net-gate-side helper for talking to the
// daemon's LocalAPI.
type Client struct {
	conn net.Conn
}

// Dial connects to the daemon's local socket.
func Dial(path string) (*Client, error) {
	c, err := net.Dial("unix", path)
	if err != nil {
		return nil, err
	}
	return &Client{conn: c}, nil
}

// Close releases the connection.
func (c *Client) Close() error { return c.conn.Close() }

// Call issues a unary request and decodes the response into out
// (out may be nil to discard the payload).
func (c *Client) Call(method string, params any, out any) error {
	pb, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if err := writeFrame(c.conn, envelopeFrame(method, pb)); err != nil {
		return err
	}
	var resp envelope
	if err := readResponse(c.conn, &resp); err != nil {
		return err
	}
	if resp.Err != "" {
		return errors.New(resp.Err)
	}
	if out == nil {
		return nil
	}
	rb, _ := json.Marshal(resp.Data)
	return json.Unmarshal(rb, out)
}

// Stream issues a streaming request; emit is called for each
// inbound frame's Data. Returns when the server signals End.
func (c *Client) Stream(ctx context.Context, method string, params any, emit func(json.RawMessage) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Cancellation must interrupt a blocked read (including a silent stream).
	// Closing also tells the server to cancel its stream callback. A cancelled
	// or abandoned stream consumes the connection; it cannot be reused safely.
	cancelled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.conn.Close()
		close(cancelled)
	})
	defer func() {
		if !stop() {
			<-cancelled
		}
	}()
	pb, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if err := writeFrame(c.conn, envelopeFrame(method, pb)); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		var resp envelope
		if err := readResponse(c.conn, &resp); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if resp.Err != "" {
			return errors.New(resp.Err)
		}
		if resp.End {
			return nil
		}
		if resp.Data != nil && emit != nil {
			rb, _ := json.Marshal(resp.Data)
			if err := emit(rb); err != nil {
				_ = c.conn.Close()
				return err
			}
		}
	}
}

// envelopeFrame builds a request envelope.
func envelopeFrame(method string, params json.RawMessage) envelope {
	return envelope{Method: method, Params: params}
}

// readResponse decodes one envelope from the conn.
func readResponse(r io.Reader, e *envelope) error {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > 16<<20 {
		return errors.New("localapi: response too large")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return decodeEnvelope(buf, e)
}

// Preserve integer literals while carrying an untyped response payload. Unary
// typed/raw results and streaming callbacks must not round through float64.
func decodeEnvelope(raw []byte, out *envelope) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("localapi: trailing JSON")
	}
	return nil
}
