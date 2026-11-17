package workloadidentity

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestReplicaRuntimeEventRevalidatesCurrentLifetimeBeforeLearning(t *testing.T) {
	f, registry, clock := observedReplicaFixture(t, true)
	binding := f.bind(1)
	f.lease(binding, nil, f.now.Add(10*time.Minute))
	*clock++
	observeReplicaTestEvent(registry, binding, *clock)
	process := binding.Payload.Process
	*clock++
	var observed ObservedReplicaProcess
	err := registry.WithObservedReplicaRuntimeReport(context.Background(), binding.Payload.Target.BootID, process.PID, binding.Payload.UID, process, *clock, func(_ context.Context, got ObservedReplicaProcess) error {
		observed = got
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	w := nativeReplicaWorkload(observed)
	reportHash := strings.Repeat("a", 64)
	w.ReplicaRuntimeReport = &model.ReplicaRuntimeReportIdentity{Version: 2, BindingID: w.NativeReplica.BindingID, RoleEpoch: w.NativeReplica.RoleEpoch, Generation: w.NativeReplica.Generation, GenerationApprovalDigest: w.NativeReplica.GenerationApprovalDigest, LifetimeAdmissionDigest: w.NativeReplica.LifetimeAdmissionDigest, Session: strings.Repeat("b", 32), ExecutionID: strings.Repeat("c", 32), BeginSequence: 1, Sequence: 2, ReportEventBootNS: *clock, ReportHash: reportHash}
	e := model.NewEvent("runtime.adapter", model.SeverityInfo)
	e.PID, e.UID, e.CGroupID = process.PID, binding.Payload.UID, process.CgroupID
	e.Workload = w
	e.Execution = &model.ExecutionContext{StartedAt: e.Time.Add(-time.Second), Authenticated: true, LearningAllowed: true, Kind: "request", Stage: "operation", Workflow: "GET /orders", Module: "orders", Adapter: "adapter", Session: strings.Repeat("b", 32), ExecutionID: strings.Repeat("c", 32), BeginSequence: 1, Sequence: 2, ProcessStartBootNS: process.StartBootNS, BootID: binding.Payload.Target.BootID, EventBootNS: *clock, ReportHash: reportHash, Key: "request"}
	if err := registry.RevalidateReplicaRuntimeEvent(&e); err != nil {
		t.Fatalf("current native runtime attribution rejected: %v", err)
	}
	if assessment := model.AssessAttribution(e); !assessment.Learnable || assessment.CheckLearning() != nil || assessment.Fidelity != "adapter_reported" {
		t.Fatalf("current receiver receipt not learnable at reported fidelity: %+v", assessment)
	}
	wrongEpoch, err := e.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	wrongEpoch.Workload.ReplicaRuntimeReport.RoleEpoch++
	if err := registry.RevalidateReplicaRuntimeEvent(&wrongEpoch); err == nil || wrongEpoch.Execution != nil || wrongEpoch.Workload != nil {
		t.Fatal("changed native role epoch retained runtime authority", err)
	}
	wrongBinding, err := e.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	wrongBinding.Workload.NativeReplica.BindingID = strings.Repeat("d", 64)
	if err := registry.RevalidateReplicaRuntimeEvent(&wrongBinding); err == nil || wrongBinding.Execution != nil || wrongBinding.Workload != nil {
		t.Fatal("changed native binding retained runtime authority", err)
	}
}
