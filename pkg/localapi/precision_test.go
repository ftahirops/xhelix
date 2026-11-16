package localapi

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

type prefixOnlyReader struct {
	prefix []byte
	reads  int
}

func (r *prefixOnlyReader) Read(p []byte) (int, error) {
	r.reads++
	if len(r.prefix) == 0 {
		panic("attempted to read declared frame body")
	}
	n := copy(p, r.prefix)
	r.prefix = r.prefix[n:]
	return n, nil
}

func TestReadFrameLimitRejectsOversizedPrefixBeforeReadingBody(t *testing.T) {
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], 8<<20)
	reader := &prefixOnlyReader{prefix: prefix[:]}
	var decoded frame
	err := readFrameLimit(reader, &decoded, 4096)
	if err == nil || !strings.Contains(err.Error(), "frame too large") {
		t.Fatalf("oversized frame prefix was not rejected: %v", err)
	}
	if reader.reads != 1 {
		t.Fatalf("reader made %d reads; oversized frame should be rejected after its prefix", reader.reads)
	}
}

func TestReadFrameRetainsHistoricalDefaultLimit(t *testing.T) {
	var wire bytes.Buffer
	largeParams, _ := json.Marshal(strings.Repeat("x", 8<<10))
	if err := writeFrame(&wire, envelope{Method: "large-default", Params: largeParams}); err != nil {
		t.Fatal(err)
	}
	var decoded frame
	if err := readFrame(&wire, &decoded); err != nil {
		t.Fatalf("default frame limit rejected a payload below 16 MiB: %v", err)
	}
}

func TestFrameAndResponsePreserveExactEvidenceIntegers(t *testing.T) {
	for _, response := range []bool{false, true} {
		var wire bytes.Buffer
		if err := writeFrame(&wire, envelope{Method: "evidence", Data: json.RawMessage(`{"birth_ns":9007199254740993,"count":18446744073709551615}`)}); err != nil {
			t.Fatal(err)
		}
		var decoded envelope
		var err error
		if response {
			err = readResponse(&wire, &decoded)
		} else {
			err = readFrame(&wire, &decoded)
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(decoded.Data)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "9007199254740993") || !strings.Contains(string(raw), "18446744073709551615") {
			t.Fatal("API coerced exact identity/evidence through float64", string(raw))
		}
		var typed struct {
			Birth uint64 `json:"birth_ns"`
			Count uint64 `json:"count"`
		}
		if err := json.Unmarshal(raw, &typed); err != nil || typed.Birth != 9007199254740993 || typed.Count != ^uint64(0) {
			t.Fatal(typed, err)
		}
	}
	if err := decodeEnvelope([]byte(`{} {}`), &envelope{}); err == nil {
		t.Fatal("trailing JSON accepted")
	}
}
