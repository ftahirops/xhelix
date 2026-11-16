// Package alert defines the alert bus and its sink implementations.
package alert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/model"
)

// StdoutSink emits a one-line text summary per alert to stdout.
type StdoutSink struct{}

func NewStdoutSink() *StdoutSink { return &StdoutSink{} }

func (s *StdoutSink) Name() string { return "stdout" }

func (s *StdoutSink) Send(ctx context.Context, a model.Alert) error {
	_, err := fmt.Fprintf(os.Stdout, "[%s] %-9s %-24s %s pid=%d comm=%s\n",
		a.Event.Time.UTC().Format("15:04:05"),
		a.Event.Severity.String(),
		a.RuleID,
		a.Reason,
		a.Event.PID,
		a.Event.Comm,
	)
	return err
}

func (s *StdoutSink) Close() error { return nil }

// FileSink writes one JSON-encoded alert per line to a file, with
// size-based rotation.
//
// Rotation policy: when the active file's tracked byte count exceeds
// MaxSizeBytes, the file is renamed with a .1 suffix; existing
// .N files are shifted to .N+1; .Keep is deleted if present. The
// active path is then reopened for append.
//
// Size is tracked in-memory via an atomic counter to avoid one
// stat() syscall per write. The counter is seeded from the file's
// current size at open time.
type FileSink struct {
	mu           sync.Mutex
	w            io.WriteCloser
	path         string
	maxBytes     int64
	keep         int
	writtenBytes atomic.Int64
}

// FileSinkOptions controls bounded rotation. Zero values select safe defaults;
// file sinks cannot disable rotation because they are part of a bounded
// evidence path.
type FileSinkOptions struct {
	// MaxSizeBytes triggers rotation when exceeded. 0 selects the safe default.
	MaxSizeBytes int64

	// Keep is the number of rotated files retained (.1 .. .Keep).
	// Must be >= 1 when MaxSizeBytes > 0; 0 selects the default of 7.
	Keep int
}

const (
	DefaultFileSinkMaxSizeBytes int64 = 64 << 20
	MaxFileSinkMaxSizeBytes     int64 = 1 << 30
	MaxFileSinkKeep                   = 64
)

var ErrAlertRecordTooLarge = errors.New("alert record exceeds file sink size limit")

// NewFileSink opens path for appending with bounded rotation. Callers that
// need a different retention policy can use NewFileSinkWithOptions.
func NewFileSink(path string) (*FileSink, error) {
	return NewFileSinkWithOptions(path, FileSinkOptions{MaxSizeBytes: DefaultFileSinkMaxSizeBytes, Keep: 7})
}

// NewFileSinkWithOptions opens path for appending with rotation
// controlled by opts. The directory is created (mode 0o750) if
// missing.
func NewFileSinkWithOptions(path string, opts FileSinkOptions) (*FileSink, error) {
	if opts.MaxSizeBytes == 0 {
		opts.MaxSizeBytes = DefaultFileSinkMaxSizeBytes
	}
	if opts.MaxSizeBytes < 0 {
		return nil, fmt.Errorf("file sink max size must not be negative")
	}
	if opts.Keep == 0 {
		opts.Keep = 7
	}
	if opts.MaxSizeBytes > MaxFileSinkMaxSizeBytes {
		return nil, fmt.Errorf("file sink max size %d exceeds limit %d", opts.MaxSizeBytes, MaxFileSinkMaxSizeBytes)
	}
	if opts.Keep > MaxFileSinkKeep {
		return nil, fmt.Errorf("file sink retention %d exceeds limit %d", opts.Keep, MaxFileSinkKeep)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("file sink mkdir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("file sink open: %w", err)
	}
	keep := opts.Keep
	if opts.MaxSizeBytes > 0 && keep < 1 {
		keep = 7
	}
	s := &FileSink{
		w:        f,
		path:     path,
		maxBytes: opts.MaxSizeBytes,
		keep:     keep,
	}
	// Seed the byte counter from the existing file size so rotation
	// doesn't miss a file that was already large at startup.
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("file sink stat: %w", err)
	}
	s.writtenBytes.Store(st.Size())
	return s, nil
}

func (s *FileSink) Name() string { return "file" }

func (s *FileSink) Send(ctx context.Context, a model.Alert) error {
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	line := append(body, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w == nil {
		if err := s.reopenLocked(); err != nil {
			return err
		}
	}
	if s.maxBytes > 0 && int64(len(line)) > s.maxBytes {
		return fmt.Errorf("%w: %d bytes exceeds %d-byte file cap", ErrAlertRecordTooLarge, len(line), s.maxBytes)
	}

	// Rotate BEFORE writing if this line would push us over the cap.
	// Done under the same lock so concurrent Sends can't race.
	if s.maxBytes > 0 && s.writtenBytes.Load() > s.maxBytes-int64(len(line)) {
		if err := s.rotateLocked(); err != nil {
			// Do not turn a storage/rotation failure into unbounded disk growth.
			// Reopen the active path so a later Send can retry; report that this
			// alert was not persisted to the file sink.
			if reopenErr := s.reopenLocked(); reopenErr != nil {
				return errors.Join(fmt.Errorf("file sink rotate; alert not written: %w", err), reopenErr)
			}
			return fmt.Errorf("file sink rotate; alert not written: %w", err)
		}
	}

	n, writeErr := s.w.Write(line)
	if n > 0 {
		s.writtenBytes.Add(int64(n))
	}
	if writeErr != nil {
		return fmt.Errorf("file sink write after %d/%d bytes: %w", n, len(line), writeErr)
	}
	if n != len(line) {
		return fmt.Errorf("file sink write: %w after %d/%d bytes", io.ErrShortWrite, n, len(line))
	}
	return nil
}

// rotateLocked closes the current writer, shifts .N → .N+1, renames
// the active file to .1, deletes the now-overflow file (if any),
// and reopens the active path. Caller must hold s.mu.
func (s *FileSink) rotateLocked() error {
	if s.w != nil {
		_ = s.w.Close()
		s.w = nil
	}

	// Walk highest-to-lowest so we never overwrite an existing index.
	// .keep → delete; (keep-1) → keep; ... ; .1 → .2.
	for i := s.keep; i >= 1; i-- {
		src := s.path + "." + strconv.Itoa(i)
		dst := s.path + "." + strconv.Itoa(i+1)
		if i == s.keep {
			// Delete the file that would otherwise overflow.
			if err := os.Remove(src); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("rotate remove %s: %w", src, err)
			}
			continue
		}
		_, err := os.Stat(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("rotate stat %s: %w", src, err)
		}
		if err := os.Rename(src, dst); err != nil {
			return fmt.Errorf("rotate %s → %s: %w", src, dst, err)
		}
	}

	// Move active → .1
	if _, err := os.Stat(s.path); err == nil {
		if err := os.Rename(s.path, s.path+".1"); err != nil {
			return fmt.Errorf("rotate active → .1: %w", err)
		}
	}

	// Reopen active for append.
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("rotate reopen: %w", err)
	}
	s.w = f
	s.writtenBytes.Store(0)
	return nil
}

// reopenLocked restores a usable writer after a partially failed rotation.
// Caller must hold s.mu.
func (s *FileSink) reopenLocked() error {
	if s.w != nil {
		return nil
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("file sink reopen after failed rotation: %w", err)
	}
	s.w = f
	st, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		s.w = nil
		return fmt.Errorf("file sink stat after rotation failure: %w", statErr)
	}
	s.writtenBytes.Store(st.Size())
	return nil
}

func (s *FileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w == nil {
		return nil
	}
	err := s.w.Close()
	s.w = nil
	return err
}
