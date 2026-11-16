package boundedline

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadDrainsOversizedAndResynchronizes(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 100)+"\nnext\n"), 8)
	line, complete, discarding, oversized, err := Read(r, nil, false, 32)
	if err != nil || !complete || discarding || !oversized || line != nil {
		t.Fatalf("oversized: line=%q complete=%t discard=%t oversized=%t err=%v", line, complete, discarding, oversized, err)
	}
	line, complete, discarding, oversized, err = Read(r, nil, false, 32)
	if err != nil || !complete || discarding || oversized || string(line) != "next\n" {
		t.Fatalf("next: line=%q complete=%t discard=%t oversized=%t err=%v", line, complete, discarding, oversized, err)
	}
}

func TestReadRetainsPartialAndDiscardStateAtEOF(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader("12345678"), 4)
	line, complete, discarding, oversized, err := Read(r, nil, false, 16)
	if !errors.Is(err, io.EOF) || complete || discarding || oversized || string(line) != "12345678" {
		t.Fatalf("partial: line=%q complete=%t discard=%t oversized=%t err=%v", line, complete, discarding, oversized, err)
	}
	r = bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 40)), 4)
	line, complete, discarding, oversized, err = Read(r, nil, false, 16)
	if !errors.Is(err, io.EOF) || complete || !discarding || !oversized || line != nil {
		t.Fatalf("overlong partial: line=%q complete=%t discard=%t oversized=%t err=%v", line, complete, discarding, oversized, err)
	}
}
