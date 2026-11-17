package model

import (
	"encoding/json"
	"testing"
)

func TestAttributionSnapshotDetachesPointersAndCannotAuthenticateJSON(t *testing.T) {
	e := NewEvent("test", SeverityInfo)
	e.KernelIdentity = &KernelIdentity{Observed: true, BootID: "boot", StartBootNS: 10, EventBootNS: 20}
	e.Workload = &WorkloadContext{Authenticated: true, Application: "app", Generation: 2, NativeReplica: &NativeReplicaIdentity{BindingID: "original"}}
	snapshot, err := e.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	e.KernelIdentity.StartBootNS = 99
	e.Workload.Application = "changed"
	e.Workload.NativeReplica.BindingID = "mutated"
	if snapshot.KernelIdentity.StartBootNS != 10 || snapshot.Workload.Application != "app" || snapshot.Workload.NativeReplica.BindingID != "original" {
		t.Fatal("snapshot aliases trusted attribution")
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.KernelIdentity.Observed || decoded.Workload.Authenticated {
		t.Fatal("stored or untrusted JSON self-authenticated a live source")
	}
}
