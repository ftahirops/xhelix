package runtimecontext

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"

	"github.com/felixge/httpsnoop"
)

// HTTPResponse describes handler/writer observations, never client receipt or
// business success. No URL, headers or body values are accepted in reports.
type HTTPResponse struct {
	Status             int    `json:"status"`
	StatusSource       string `json:"status_source"`
	HandlerReturned    bool   `json:"handler_returned"`
	Canceled           bool   `json:"canceled"`
	Hijacked           bool   `json:"hijacked"`
	WriteError         bool   `json:"write_error"`
	BytesAccepted      uint64 `json:"bytes_accepted"`
	BytesKnown         bool   `json:"bytes_known"`
	HeadRequest        bool   `json:"head_request"`
	ContentLengthKnown bool   `json:"content_length_known"`
	ContentLength      uint64 `json:"content_length"`
}

func (h HTTPResponse) Outcome() string {
	if h.Canceled {
		return "canceled"
	}
	if !h.HandlerReturned || h.WriteError {
		return "error"
	}
	if h.Hijacked || h.Status == http.StatusSwitchingProtocols || !h.BytesKnown {
		return "unknown"
	}
	bodyExpected := !h.HeadRequest && h.Status != http.StatusNoContent && h.Status != http.StatusNotModified
	if bodyExpected && h.ContentLengthKnown && h.ContentLength != h.BytesAccepted {
		return "unknown"
	}
	if h.Status < 200 || h.Status >= 400 {
		return "error"
	}
	return "success"
}
func (h HTTPResponse) validate() error {
	if h.Status != 0 && (h.Status < 100 || h.Status > 999) {
		return fmt.Errorf("invalid HTTP status observation")
	}
	switch h.StatusSource {
	case "none":
		if h.Status != 0 {
			return fmt.Errorf("HTTP status/source mismatch")
		}
	case "explicit", "implicit_write", "implicit_flush", "implicit_return":
		if h.Status == 0 {
			return fmt.Errorf("HTTP status/source mismatch")
		}
	default:
		return fmt.Errorf("invalid HTTP status source")
	}
	if h.StatusSource != "none" && h.StatusSource != "explicit" && h.Status != 200 {
		return fmt.Errorf("implicit HTTP status must be 200")
	}
	if !h.BytesKnown && h.BytesAccepted != 0 {
		return fmt.Errorf("unknown HTTP bytes cannot assert a count")
	}
	if !h.ContentLengthKnown && h.ContentLength != 0 {
		return fmt.Errorf("unknown HTTP content length cannot assert a count")
	}
	return nil
}

type httpObservation struct {
	mu        sync.Mutex
	response  HTTPResponse
	header    http.Header
	committed bool
}

func newHTTPObservation(w http.ResponseWriter, head bool) (http.ResponseWriter, *httpObservation) {
	o := &httpObservation{response: HTTPResponse{StatusSource: "none", BytesKnown: true, HeadRequest: head}, header: w.Header()}
	wrapped := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(code int) {
				next(code)
				o.mu.Lock()
				defer o.mu.Unlock()
				if code >= 200 || code == 101 {
					o.commitLocked(code, "explicit")
				}
			}
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(b []byte) (int, error) {
				o.implicit("implicit_write")
				n, err := next(b)
				o.wrote(int64(n), len(b), err)
				return n, err
			}
		},
		WriteString: func(next httpsnoop.WriteStringFunc) httpsnoop.WriteStringFunc {
			return func(s string) (int, error) {
				o.implicit("implicit_write")
				n, err := next(s)
				o.wrote(int64(n), len(s), err)
				return n, err
			}
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(src io.Reader) (int64, error) {
				n, err := next(src)
				if n > 0 {
					o.implicit("implicit_write")
				}
				o.wrote(n, -1, err)
				return n, err
			}
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() { o.implicit("implicit_flush"); next() }
		},
		FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error {
				o.implicit("implicit_flush")
				err := next()
				if err != nil {
					o.failed()
				}
				return err
			}
		},
		Hijack: func(next httpsnoop.HijackFunc) httpsnoop.HijackFunc {
			return func() (net.Conn, *bufio.ReadWriter, error) {
				conn, rw, err := next()
				o.mu.Lock()
				if err == nil {
					o.response.Hijacked = true
				} else {
					o.response.WriteError = true
				}
				o.mu.Unlock()
				return conn, rw, err
			}
		},
	})
	return wrapped, o
}
func (o *httpObservation) commitLocked(code int, source string) {
	if o.committed {
		return
	}
	o.committed = true
	o.response.Status = code
	o.response.StatusSource = source
	if value := o.header.Get("Content-Length"); value != "" {
		if n, err := strconv.ParseUint(value, 10, 63); err == nil {
			o.response.ContentLengthKnown = true
			o.response.ContentLength = n
		}
	}
}
func (o *httpObservation) implicit(source string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.commitLocked(200, source)
}
func (o *httpObservation) failed() { o.mu.Lock(); o.response.WriteError = true; o.mu.Unlock() }
func (o *httpObservation) wrote(n int64, want int, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err != nil || n < 0 || (want >= 0 && (n > int64(want) || n < int64(want))) {
		o.response.WriteError = true
	}
	if n < 0 || uint64(n) > math.MaxUint64-o.response.BytesAccepted {
		o.response.BytesKnown = false
		o.response.BytesAccepted = 0
		return
	}
	if o.response.BytesKnown {
		o.response.BytesAccepted += uint64(n)
	}
}
func (o *httpObservation) finish(returned, canceled bool) HTTPResponse {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.committed && returned && !o.response.Hijacked {
		o.commitLocked(200, "implicit_return")
	}
	h := o.response
	h.HandlerReturned = returned
	h.Canceled = canceled
	return h
}
