package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func initWorkloadRegistry(cfg config.Config) (*workloadidentity.Registry, error) {
	if !cfg.WorkloadIdentity.Enabled {
		return nil, nil
	}
	policyPath := cfg.WorkloadIdentity.TrustPolicyPath
	if policyPath == "" {
		policyPath = "/etc/xhelix/identity/trust-policy.json"
	}
	policy, err := workloadidentity.LoadPolicy(policyPath)
	if err != nil {
		return nil, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	path := cfg.WorkloadIdentity.StorePath
	if path == "" {
		path = filepath.Join(cfg.Agent.StateDir, "workload-identity.json")
	}
	return workloadidentity.Open(workloadidentity.Config{Path: path, NodeID: behaviorApprovalTarget(), BootID: strings.TrimSpace(string(boot)), Policy: policy})
}

func registerWorkloadIdentityAPI(server *localapi.Server, registry *workloadidentity.Registry, emit func(model.Alert)) {
	server.RegisterHandler("identity.workloads", func(_ context.Context, raw json.RawMessage) (any, error) {
		if registry == nil {
			return nil, fmt.Errorf("workload identity disabled")
		}
		if len(raw) > 0 && string(raw) != "null" {
			var req struct{}
			if err := decodeBehaviorRequest(raw, &req); err != nil {
				return nil, err
			}
		}
		return registry.Status(), nil
	})
	server.RegisterHandler("identity.apply", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if registry == nil {
			return nil, fmt.Errorf("workload identity disabled")
		}
		var req workloadidentity.SignedManifest
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := registry.Apply(req)
		if err != nil {
			return nil, err
		}
		if emit != nil {
			ev := model.NewEvent("identity.control", model.SeverityNotice)
			ev.Raw = entry.Signed
			ev.Tags["manifest_hash"] = workloadidentity.Hash(entry.Signed)
			ev.Tags["app_id"] = entry.Signed.Manifest.Scope.Application
			emit(model.Alert{Event: ev, RuleID: "identity.intent_applied", Reason: "authenticated deployment intent recorded; no permission or incident release implied", Mode: model.ModeDetect, Action: "log", Class: 1})
		}
		return entry, nil
	})
}
