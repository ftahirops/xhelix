package workflowchain

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/lineage"
)

func TestCompute_WebRequest_Learnable(t *testing.T) {
	in := Inputs{
		AppID:            "shop:site-a.com",
		RootID:           7,
		RootType:         lineage.RootWeb,
		RequestID:        "req-abc",
		RequestVerified:  true,
		AdminShell:       false,
		RedZone:          false,
		RecordWindowOpen: true,
	}
	got := Compute(in)

	if got.ChainID == "" {
		t.Fatal("ChainID must be non-empty")
	}
	if got.RootID != "7" {
		t.Errorf("RootID = %q, want \"7\"", got.RootID)
	}
	if got.RootType != "web" {
		t.Errorf("RootType = %q, want \"web\"", got.RootType)
	}
	if got.Phase != "request" {
		t.Errorf("Phase = %q, want \"request\"", got.Phase)
	}
	if got.Fidelity != "precise" {
		t.Errorf("Fidelity = %q, want \"precise\" (request_id present)", got.Fidelity)
	}
	if !got.Learnable {
		t.Error("Learnable must be true: app_scoped + chain_scoped + record window + no red zone + not admin")
	}
}

func TestCompute_ChainID_StableAndRequestSensitive(t *testing.T) {
	base := Inputs{AppID: "a", RootID: 7, RootType: lineage.RootWeb, RecordWindowOpen: true}

	a := Compute(base)
	b := Compute(base) // identical inputs → identical id
	if a.ChainID != b.ChainID {
		t.Error("ChainID must be deterministic for identical inputs")
	}

	withReq := base
	withReq.RequestID = "req-1"
	c := Compute(withReq)
	if c.ChainID == a.ChainID {
		t.Error("ChainID must differ when a request_id splits the workflow")
	}

	withReq2 := base
	withReq2.RequestID = "req-2"
	if Compute(withReq2).ChainID == c.ChainID {
		t.Error("Different request_ids must yield different chain_ids")
	}

	withJob := base
	withJob.JobID = "job-1"
	d := Compute(withJob)
	if d.ChainID == a.ChainID {
		t.Error("ChainID must differ when a job_id splits the workflow")
	}

	withJob2 := base
	withJob2.JobID = "job-2"
	if Compute(withJob2).ChainID == d.ChainID {
		t.Error("Different job_ids must yield different chain_ids")
	}
}

func TestCompute_LineageFallback_NoRequestID(t *testing.T) {
	// No request/job id → lineage-granular: fidelity coarse, chain bound to root only.
	in := Inputs{AppID: "a", RootID: 42, RootType: lineage.RootCron, RecordWindowOpen: true}
	got := Compute(in)
	if got.Fidelity != "coarse" {
		t.Errorf("Fidelity = %q, want \"coarse\"", got.Fidelity)
	}
	if got.Phase != "job" {
		t.Errorf("Phase = %q, want \"job\"", got.Phase)
	}
}

func TestCompute_Learnable_FalseCases(t *testing.T) {
	ok := Inputs{AppID: "a", RootID: 7, RootType: lineage.RootWeb, RecordWindowOpen: true}
	if !Compute(ok).Learnable {
		t.Fatal("baseline must be learnable")
	}
	cases := map[string]func(*Inputs){
		"no app boundary":   func(i *Inputs) { i.AppID = "" },
		"no chain root":     func(i *Inputs) { i.RootID = 0 },
		"red zone":          func(i *Inputs) { i.RedZone = true },
		"admin shell noise": func(i *Inputs) { i.AdminShell = true },
		"record closed":     func(i *Inputs) { i.RecordWindowOpen = false },
	}
	for name, mut := range cases {
		in := ok
		mut(&in)
		if Compute(in).Learnable {
			t.Errorf("%s: Learnable must be false", name)
		}
	}
}

func TestResult_Apply_WritesExpectedTags(t *testing.T) {
	r := Result{
		ChainID: "deadbeef", RootID: "7", RootType: "web",
		RequestID: "req-1", Phase: "request", Learnable: true, Fidelity: "precise",
	}
	tags := map[string]string{"app_id": "shop"}
	r.Apply(tags)

	want := map[string]string{
		"chain_id":   "deadbeef",
		"root_id":    "7",
		"root_type":  "web",
		"request_id": "req-1",
		"phase":      "request",
		"learnable":  "true",
		"fidelity":   "precise",
		"app_id":     "shop", // untouched
	}
	for k, v := range want {
		if tags[k] != v {
			t.Errorf("tags[%q] = %q, want %q", k, tags[k], v)
		}
	}
	if _, ok := tags["job_id"]; ok {
		t.Error("empty job_id must not be written")
	}
}

func TestCompute_PhaseFallback_UnknownRoot(t *testing.T) {
	// RootUnknown (value 0) exercises the fallback branches in phase().
	base := Inputs{AppID: "a", RootID: 7, RootType: lineage.RootUnknown, RecordWindowOpen: true}

	// (a) no request/job id → background
	got := Compute(base)
	if got.Phase != "background" {
		t.Errorf("(no req/job) Phase = %q, want \"background\"", got.Phase)
	}

	// (b) JobID set → job
	withJob := base
	withJob.JobID = "j-1"
	got = Compute(withJob)
	if got.Phase != "job" {
		t.Errorf("(job id) Phase = %q, want \"job\"", got.Phase)
	}

	// (c) RequestID set → request
	withReq := base
	withReq.RequestID = "r-1"
	got = Compute(withReq)
	if got.Phase != "request" {
		t.Errorf("(request id) Phase = %q, want \"request\"", got.Phase)
	}
}

func TestResult_Apply_JobID(t *testing.T) {
	// Non-empty JobID must be written; empty RequestID must NOT be written.
	r := Result{
		ChainID:   "aabbccdd",
		RootID:    "7",
		RootType:  "unknown",
		RequestID: "", // empty — must not be written
		JobID:     "job-9",
		Phase:     "job",
		Learnable: false,
		Fidelity:  "coarse",
	}
	tags := map[string]string{}
	r.Apply(tags)

	if tags["job_id"] != "job-9" {
		t.Errorf("tags[\"job_id\"] = %q, want \"job-9\"", tags["job_id"])
	}
	if _, ok := tags["request_id"]; ok {
		t.Error("empty request_id must not be written to tags")
	}
}

func TestResult_Apply_NilMapIsNoOp(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Apply on nil map must not panic: %v", r)
		}
	}()
	Result{ChainID: "x"}.Apply(nil)
}

func TestRequestIDAloneDoesNotProvePrecision(t *testing.T) {
	in := Inputs{AppID: "app", RootID: 1, RootType: lineage.RootWeb, RequestID: "caller-supplied", RecordWindowOpen: true}
	if Compute(in).Fidelity != "coarse" {
		t.Fatal("request string upgraded evidence precision")
	}
	in.Ambiguous = true
	if Compute(in).Learnable {
		t.Fatal("ambiguous provenance became learnable")
	}
}

// Root 0 must never produce a shared constant chain: two unrelated unrooted
// events (with or without colliding request ids) get NO chain_id, and Apply
// removes any stale chain_id rather than writing "".
func TestCompute_UnrootedEventsGetNoChain(t *testing.T) {
	for _, in := range []Inputs{
		{AppID: "a"},
		{AppID: "b", RequestID: "1"},
		{JobID: "j"},
	} {
		r := Compute(in)
		if r.ChainID != "" {
			t.Fatalf("unrooted %+v got chain %q; want none", in, r.ChainID)
		}
		if r.Learnable {
			t.Fatalf("unrooted %+v must never be learnable", in)
		}
		tags := map[string]string{"chain_id": "stale"}
		r.Apply(tags)
		if _, ok := tags["chain_id"]; ok {
			t.Fatalf("Apply kept chain_id for an unrooted event: %v", tags)
		}
		if tags["root_id"] != "0" {
			t.Fatalf("root_id = %q, want explicit 0", tags["root_id"])
		}
	}
	if Compute(Inputs{RootID: 7}).ChainID == "" {
		t.Fatal("a rooted event must still get a chain")
	}
}

// A request root whose request has ended yields phase=request_tail on the SAME
// chain, never learnable (P2b-E).
func TestComputeRequestTail(t *testing.T) {
	in := Inputs{AppID: "app", RootID: 42, RootType: lineage.RootWeb, RequestID: "f1.x.1", RecordWindowOpen: true}
	live := Compute(in)
	in.RequestTail = true
	tail := Compute(in)
	if live.Phase != "request" || tail.Phase != "request_tail" {
		t.Fatalf("phases %q %q", live.Phase, tail.Phase)
	}
	if live.ChainID != tail.ChainID || tail.ChainID == "" {
		t.Fatalf("tail must stay on the request's chain: %q vs %q", live.ChainID, tail.ChainID)
	}
	if tail.Learnable {
		t.Fatal("post-response activity must not be learnable")
	}
	in.RootID = 0
	if r := Compute(in); r.Phase == "request_tail" {
		t.Fatal("no root, no tail chain")
	}
}

func TestRequestChainNotLearnableUnlessOptedIn(t *testing.T) {
	base := Inputs{AppID: "shop", RootID: 5, RootType: lineage.RootWeb, RequestID: "f1", RecordWindowOpen: true, RequestChain: true}
	if Compute(base).Learnable {
		t.Fatal("request-root effects must not be learnable by default")
	}
	opt := base
	opt.LearnRequestChains = true
	if !Compute(opt).Learnable {
		t.Fatal("opt-in must restore learnability")
	}
	opt.ChainSuspect = true
	if Compute(opt).Learnable {
		t.Fatal("a suspect (warn-or-higher) event must not be learnable")
	}
	tail := base
	tail.LearnRequestChains, tail.RequestTail = true, true
	if r := Compute(tail); r.Learnable || r.Phase != "request_tail" {
		t.Fatalf("request_tail never learnable: %+v", r)
	}
}
