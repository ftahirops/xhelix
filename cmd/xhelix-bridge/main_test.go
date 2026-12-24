package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func frame(payload []byte) []byte {
	var b bytes.Buffer
	var l [4]byte
	binary.LittleEndian.PutUint32(l[:], uint32(len(payload)))
	b.Write(l[:])
	b.Write(payload)
	return b.Bytes()
}

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeNativeMessage(&buf, map[string]any{"ok": true, "n": 3}); err != nil {
		t.Fatal(err)
	}
	got, err := readNativeMessage(&buf)
	if err != nil || string(got) != `{"n":3,"ok":true}` {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := readNativeMessage(&buf); err != io.EOF {
		t.Errorf("clean end of stream must be io.EOF (main() relies on it), got %v", err)
	}
}

func TestReadMultipleFramesInOrder(t *testing.T) {
	r := bytes.NewReader(append(frame([]byte(`{"a":1}`)), frame([]byte(`{"b":2}`))...))
	a, _ := readNativeMessage(r)
	b, _ := readNativeMessage(r)
	if string(a) != `{"a":1}` || string(b) != `{"b":2}` {
		t.Errorf("%s %s", a, b)
	}
}

func TestOversizedFrameRejectedBeforeAllocation(t *testing.T) {
	var l [4]byte
	binary.LittleEndian.PutUint32(l[:], 1<<22+1)
	// Only the 4-byte header is supplied: if the cap were applied after
	// allocating/reading we would see an EOF, not "too large".
	_, err := readNativeMessage(bytes.NewReader(l[:]))
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v", err)
	}
	binary.LittleEndian.PutUint32(l[:], 0xFFFFFFFF)
	if _, err := readNativeMessage(bytes.NewReader(l[:])); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("4GiB header: %v", err)
	}
}

func TestMaxSizeBoundaryAccepted(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 1<<22)
	got, err := readNativeMessage(bytes.NewReader(frame(payload)))
	if err != nil || len(got) != 1<<22 {
		t.Fatalf("len=%d err=%v", len(got), err)
	}
}

func TestTruncatedFrames(t *testing.T) {
	// short header
	if _, err := readNativeMessage(bytes.NewReader([]byte{1, 0})); err == nil || err == io.EOF {
		t.Errorf("short header should be an error other than clean EOF, got %v", err)
	}
	// body shorter than declared
	f := frame([]byte(`{"abc":1}`))
	if _, err := readNativeMessage(bytes.NewReader(f[:len(f)-3])); err == nil || err == io.EOF {
		t.Errorf("truncated body: %v", err)
	}
	// zero-length frame is a valid, empty message
	got, err := readNativeMessage(bytes.NewReader(frame(nil)))
	if err != nil || len(got) != 0 {
		t.Errorf("empty frame: %q %v", got, err)
	}
}

type failWriter struct{ after int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("boom")
	}
	f.after--
	return len(p), nil
}

func TestWriteErrorsPropagate(t *testing.T) {
	if err := writeNativeMessage(&failWriter{after: 0}, 1); err == nil {
		t.Error("header write error swallowed")
	}
	if err := writeNativeMessage(&failWriter{after: 1}, 1); err == nil {
		t.Error("body write error swallowed")
	}
	if err := writeNativeMessage(io.Discard, make(chan int)); err == nil {
		t.Error("unmarshalable value accepted")
	}
}
