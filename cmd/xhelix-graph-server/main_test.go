package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/source"
)

type listed struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Actor string `json:"actor"`
	Unit  string `json:"unit"`
	IP    string `json:"source_ip"`
	Par   string `json:"parent_anchor_id"`
}

func newStore(t *testing.T) *source.Store {
	t.Helper()
	st, err := source.Open(filepath.Join(t.TempDir(), "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func get(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestListAnchorsJSONAndLargeIDsAsStrings(t *testing.T) {
	st := newStore(t)
	big := lineage.LineageID(1<<60 + 12345) // beyond 2^53: must survive as a string
	if err := st.Put(context.Background(), source.Anchor{ID: big, Kind: source.KindSSH, Actor: "alice", SourceIP: "203.0.113.9",
		Unit: "sshd.service", CreatedAt: time.Unix(1700000000, 0)}); err != nil {
		t.Fatal(err)
	}
	rec := get(t, listAnchorsHandler(st), "GET", "/api/v1/source")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var out []listed
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, rec.Body)
	}
	if len(out) != 1 || out[0].ID != "1152921504606859321" || out[0].Kind != "ssh" || out[0].Actor != "alice" || out[0].IP != "203.0.113.9" {
		t.Errorf("out = %+v", out)
	}
}

func TestListAnchorsEmptyIsValidJSONArray(t *testing.T) {
	rec := get(t, listAnchorsHandler(newStore(t)), "GET", "/api/v1/source")
	var out []listed
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out) != 0 {
		t.Fatalf("%v %q", err, rec.Body)
	}
}

func TestListAnchorsRejectsMutatingMethods(t *testing.T) {
	h := listAnchorsHandler(newStore(t))
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if rec := get(t, h, m, "/api/v1/source"); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s -> %d", m, rec.Code)
		}
	}
}

// Actor / unit names come from the monitored host (user names, unit names
// in the case of attacker-controlled hosts), so whatever they contain the
// response must stay valid JSON and round-trip faithfully.
func TestListAnchorsHostileStringsStayValidJSON(t *testing.T) {
	cases := map[string]string{
		"quote":       `a"b`,
		"backslash":   `a\b`,
		"quote+bs":    `x\"y`,
		"newline":     "a\nb",
		"del":         "a\x7fb",
		"invalidutf8": "a\xffb",
		"closer":      `"}]`,
	}
	for name, actor := range cases {
		t.Run(name, func(t *testing.T) {
			st := newStore(t)
			st.Put(context.Background(), source.Anchor{ID: 42, Kind: source.KindCron, Actor: actor, Unit: actor})
			rec := get(t, listAnchorsHandler(st), "GET", "/api/v1/source")
			var out []listed
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("response is not valid JSON for actor %q: %v\n%s", actor, err, rec.Body)
			}
			if len(out) != 1 {
				t.Fatalf("len=%d", len(out))
			}
			// control characters are replaced by a space on purpose; invalid
			// UTF-8 can't round-trip through JSON.
			if name == "quote" || name == "backslash" || name == "quote+bs" || name == "closer" {
				if out[0].Actor != actor {
					t.Errorf("actor corrupted: got %q want %q", out[0].Actor, actor)
				}
			}
		})
	}
}

func TestCORSAndPreflight(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) })
	h := withCORS(inner)
	rec := get(t, h, "OPTIONS", "/x")
	if rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Methods") != "GET, HEAD, OPTIONS" {
		t.Errorf("preflight: %d %v", rec.Code, rec.Header())
	}
	rec = get(t, h, "GET", "/x")
	if rec.Code != 201 || rec.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Errorf("normal: %d %v", rec.Code, rec.Header())
	}
}
