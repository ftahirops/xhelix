//go:build linux

package runtimeadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/recorder"
	"github.com/xhelix/xhelix/pkg/recordwindow"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
)

func TestRealHTTPCompletionControlsWholeExecutionLearning(t *testing.T) {
	for _, mode := range []string{"success", "client-error", "server-error", "early-hints", "truncated", "head", "flush"} {
		t.Run(mode, func(t *testing.T) {
			_, reporter, out, registry := transportFixture(t)
			flag := recordwindow.New(filepath.Join(t.TempDir(), "record"))
			if err := flag.SetOpen(true); err != nil {
				t.Fatal(err)
			}
			store, err := recorder.NewStore(recorder.Options{Path: filepath.Join(t.TempDir(), "record.db")})
			if err != nil {
				t.Fatal(err)
			}
			acc := recorder.NewAccumulator(time.Minute)
			rec := recorder.New(acc, store)
			defer rec.Close()
			agg := baseline.NewAggregator(baseline.Config{})
			p := &pipeline.Pipeline{Workloads: registry, RecordWindow: flag, Recorder: rec, BaselineAgg: agg}
			handler := reporter.HTTP("GET /orders", "orders", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, err := reporter.ObserveSecret(r.Context(), runtimecontext.Secret{ID: "db/reader", Purpose: "query", Provider: "broker"}, func(context.Context) ([]byte, error) { return []byte("provider-private-value"), nil })
				if err != nil {
					t.Error(err)
				}
				switch mode {
				case "success":
					w.WriteHeader(201)
					io.WriteString(w, "response-private")
				case "client-error":
					w.WriteHeader(403)
				case "server-error":
					w.WriteHeader(503)
				case "early-hints":
					w.WriteHeader(103)
					w.WriteHeader(201)
					io.WriteString(w, "response-private")
				case "truncated":
					w.Header().Set("Content-Length", "50")
					io.WriteString(w, "short")
				case "head":
					w.Header().Set("Content-Length", "50")
					w.WriteHeader(200)
				case "flush":
					w.(http.Flusher).Flush()
					io.WriteString(w, "response-private")
				}
			}))
			server := httptest.NewServer(handler)
			defer server.Close()
			method := "GET"
			if mode == "head" {
				method = "HEAD"
			}
			request, err := http.NewRequest(method, server.URL+"/uri-private-value", nil)
			if err != nil {
				t.Fatal(err)
			}
			client := server.Client()
			client.Timeout = 5 * time.Second
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			if mode == "truncated" && readErr == nil {
				t.Fatal("fixture did not exercise truncated response")
			}
			if mode != "truncated" && readErr != nil {
				t.Fatal("application response changed", readErr)
			}
			if (mode == "success" || mode == "early-hints" || mode == "flush") && string(body) != "response-private" {
				t.Fatal("application body changed", string(body))
			}
			wantStatus := 200
			if mode == "success" || mode == "early-hints" {
				wantStatus = 201
			}
			if mode == "client-error" {
				wantStatus = 403
			}
			if mode == "server-error" {
				wantStatus = 503
			}
			if response.StatusCode != wantStatus {
				t.Fatal("application status changed", response.StatusCode, wantStatus)
			}
			endOutcome := ""
			for i := 0; i < 4; i++ {
				select {
				case event := <-out:
					raw, err := json.Marshal(event.Raw)
					if err != nil {
						t.Fatal(err)
					}
					for _, private := range []string{"provider-private-value", "response-private", "uri-private-value"} {
						if bytes.Contains(raw, []byte(private)) {
							t.Fatal("HTTP/secret values entered telemetry")
						}
					}
					if event.Tags["kind"] == "runtime_end" {
						endOutcome = event.Tags["runtime_end_outcome"]
						if event.Tags["http_status"] == "" {
							t.Fatal("missing observed HTTP completion")
						}
					}
					p.Handle(context.Background(), event)
				case <-time.After(time.Second):
					t.Fatal("missing signed runtime report")
				}
			}
			clean := mode != "client-error" && mode != "server-error" && mode != "truncated"
			if (endOutcome == "success") != clean {
				t.Fatal("HTTP completion misclassified", mode, endOutcome)
			}
			chains := acc.FlushAll()
			if (len(chains) == 1) != clean {
				t.Fatal("failed/partial HTTP execution entered clean recorder or clean chain lost", mode, len(chains))
			}
			windows := agg.FlushAll()
			if len(windows) != 1 {
				t.Fatal("missing hourly evidence", windows)
			}
			if !clean && (!windows[0].LearningExcluded || !windows[0].RuntimeCoverage.Rejected) {
				t.Fatal("failed HTTP execution became normal hourly evidence", windows[0])
			}
			if clean && (windows[0].LearningExcluded || windows[0].RuntimeCoverage.Rejected || windows[0].RuntimeCoverage.Completed != 1) {
				t.Fatal("clean HTTP execution lost coverage", windows[0])
			}
		})
	}
}

// Cancellation commonly happens at the end of a request (client disconnect,
// timeout, or server shutdown). The terminal execution report must still be
// sent on its bounded background context so the receiver can close the active
// request and mark its evidence canceled rather than leaving it open until
// session expiry.
func TestCanceledHTTPRequestStillReportsTerminalExecution(t *testing.T) {
	_, reporter, out, _ := transportFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	handler := reporter.HTTP("GET /orders", "orders", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cancel()
		w.WriteHeader(http.StatusRequestTimeout)
	}))
	request := httptest.NewRequest(http.MethodGet, "/orders", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestTimeout {
		t.Fatalf("instrumentation changed application response: %d", response.Code)
	}
	var events []model.Event
	for len(events) < 2 {
		select {
		case event := <-out:
			events = append(events, event)
		case <-time.After(2 * time.Second):
			t.Fatal("canceled request did not deliver begin and terminal reports")
		}
	}
	if events[0].Execution == nil || events[0].Execution.Stage != "begin" || events[1].Execution == nil || events[1].Execution.Stage != "end" {
		t.Fatalf("unexpected execution report lifecycle: %+v %+v", events[0].Execution, events[1].Execution)
	}
	if events[1].Execution.EndOutcome != "canceled" || events[1].Tags["learning_exclusion"] == "" {
		t.Fatalf("canceled execution was not excluded from clean learning: %+v", events[1].Execution)
	}
}
