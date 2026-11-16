package localapi

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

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
