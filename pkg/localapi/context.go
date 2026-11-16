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
	"time"
	"unicode/utf8"
)

const ContextRequestLimit = 128 << 10
const ContextResponseLimit = 8 << 20
const contextCallTimeout = 10 * time.Second

// ErrCallUncertain means a request may have reached its handler. Cancellation,
// a lost reply or an explicit handler error cannot establish rollback of effects.
// CallContext never reconnects or retries; callers need fresh reviewed authority.
var ErrCallUncertain = errors.New("localapi: request commit outcome is uncertain")

// DialContext opens a caller-owned connection with a bounded dial. It does not
// authenticate a server path; privileged callers must protect its ancestry and
// check PeerUID before sending. CallContext consumes this connection exactly once.
func DialContext(ctx context.Context, path string) (*Client, error) {
	if ctx == nil {
		return nil, fmt.Errorf("localapi: caller context required")
	}
	bounded, cancel := context.WithTimeout(ctx, contextCallTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(bounded, "unix", path)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn}, nil
}

// PeerUID returns the kernel identity of the connected Unix peer, not a JSON claim.
func (c *Client) PeerUID() (uint32, error) {
	if c == nil || c.conn == nil {
		return 0, fmt.Errorf("localapi: connection required")
	}
	uid, ok := peerUID(c.conn)
	if !ok {
		return 0, fmt.Errorf("localapi: Unix peer credentials unavailable")
	}
	return uid, nil
}

// CallContext is a single-use unary exchange, with smaller independent bounds
// than the legacy UI client. It always closes its owned connection and joins its
// cancellation callback. No other Call/Stream may concurrently use the client.
// Closing cancels the remote connection; it cannot force an uncooperative remote
// handler to return or erase a commit which already happened there.
func (c *Client) CallContext(ctx context.Context, method string, params, out any) (err error) {
	if c == nil || c.conn == nil || ctx == nil {
		return fmt.Errorf("localapi: connection and caller context required")
	}
	defer c.conn.Close()
	bounded, cancel := context.WithTimeout(ctx, contextCallTimeout)
	defer cancel()
	if err = bounded.Err(); err != nil {
		return err
	}
	if method == "" || len(method) > 128 {
		return fmt.Errorf("localapi: bounded method required")
	}
	pb, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if len(pb) > ContextRequestLimit {
		return fmt.Errorf("localapi: request exceeds bounded call limit")
	}
	body, err := json.Marshal(envelopeFrame(method, pb))
	if err != nil {
		return err
	}
	if len(body) > ContextRequestLimit {
		return fmt.Errorf("localapi: request envelope exceeds bounded call limit")
	}
	if deadline, ok := bounded.Deadline(); ok {
		if err = c.conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	cancelled := make(chan struct{})
	stop := context.AfterFunc(bounded, func() { _ = c.conn.Close(); close(cancelled) })
	defer func() {
		if !stop() {
			<-cancelled
		}
	}()
	attempted := false
	defer func() {
		if err != nil && attempted {
			if bounded.Err() != nil {
				err = errors.Join(err, bounded.Err())
			} else if deadline, ok := bounded.Deadline(); ok && !time.Now().Before(deadline) {
				err = errors.Join(err, context.DeadlineExceeded)
			}
			err = errors.Join(ErrCallUncertain, err)
		}
	}()
	if err = bounded.Err(); err != nil {
		return err
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(body)))
	packet := append(prefix[:], body...)
	attempted = true
	for len(packet) > 0 {
		n, e := c.conn.Write(packet)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		packet = packet[n:]
	}
	if _, err = io.ReadFull(c.conn, prefix[:]); err != nil {
		return err
	}
	length := binary.BigEndian.Uint32(prefix[:])
	if length == 0 || length > ContextResponseLimit {
		return fmt.Errorf("localapi: bounded response required")
	}
	raw := make([]byte, length)
	if _, err = io.ReadFull(c.conn, raw); err != nil {
		return err
	}
	if err = validateContextJSON(raw); err != nil {
		return err
	}
	var response struct {
		Method string          `json:"method"`
		Data   json.RawMessage `json:"data"`
		Err    string          `json:"err"`
		End    bool            `json:"end"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&response); err != nil {
		return err
	}
	if response.Method != method || response.End {
		return fmt.Errorf("localapi: unexpected unary response method or terminator")
	}
	if response.Err != "" {
		return fmt.Errorf("localapi: remote request failed: %s", response.Err)
	}
	if len(response.Data) == 0 || bytes.Equal(response.Data, []byte("null")) {
		return fmt.Errorf("localapi: unary response data missing")
	}
	if err = bounded.Err(); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	d = json.NewDecoder(bytes.NewReader(response.Data))
	d.DisallowUnknownFields()
	if err = d.Decode(out); err != nil {
		return err
	}
	return bounded.Err()
}
func validateContextJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("localapi: invalid response encoding")
	}
	depth := 0
	quoted, escaped := false, false
	for _, b := range raw {
		if quoted {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				quoted = false
			}
			continue
		}
		switch b {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			if depth > 32 {
				return fmt.Errorf("localapi: response nesting exceeds bound")
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return fmt.Errorf("localapi: invalid response structure")
			}
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := 0
	var value func() error
	value = func() error {
		nodes++
		if nodes > 131072 {
			return fmt.Errorf("localapi: response JSON member budget exceeded")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return fmt.Errorf("localapi: duplicate response field")
				}
				seen[name] = true
				if err = value(); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err = value(); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("localapi: invalid response delimiter")
		}
		_, err = decoder.Token()
		return err
	}
	if err := value(); err != nil {
		return err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return fmt.Errorf("localapi: trailing response JSON")
	}
	return nil
}
