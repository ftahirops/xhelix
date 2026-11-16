package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/releasehealth"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// Read all provisioned authority before startup can create a PID file or start
// background work. Observing the current boot is a target comparison, never a
// substitute for provisioned namespace, artifact or signing-key expectations.
func loadConfiguredNativeRelease(cfg config.Config) (*secretrelease.BootstrapPolicy, error) {
	if !cfg.NativeRelease.Enabled {
		return nil, nil
	}
	p, err := secretrelease.LoadBootstrapPolicy(cfg.NativeRelease.PolicyPath)
	if err != nil {
		return nil, fmt.Errorf("native release protected policy: %w", err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, fmt.Errorf("native release current boot: %w", err)
	}
	if p.NodeID != behaviorApprovalTarget() || p.BootID != strings.TrimSpace(string(boot)) {
		return nil, fmt.Errorf("native release policy targets a different node or boot")
	}
	return p, nil
}

// Unknown organization/tenant cannot establish exclusion from other subjects.
// Keep the restriction conservative rather than inventing an exact tenant.
func nativeIncidentScope(scope baseline.IncidentScope) nativecontrol.Scope {
	if scope.Kind != "application" || scope.Organization == "" || scope.Tenant == "" || scope.Application == "" || len(scope.Organization) > 256 || len(scope.Tenant) > 256 || len(scope.Application) > 256 {
		return nativecontrol.Scope{Kind: "host"}
	}
	for _, value := range []string{scope.Organization, scope.Tenant, scope.Application} {
		if !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
			return nativecontrol.Scope{Kind: "host"}
		}
	}
	return nativecontrol.Scope{Kind: "application", Subject: nativecontrol.Subject{Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application}}
}

func syncNativeLearningRestrictions(control *baseline.Scorer, authority *nativecontrol.Store) error {
	if authority == nil {
		return nil
	}
	if control == nil {
		return fmt.Errorf("native release requires persistent detector incident control")
	}
	state, err := control.IncidentState()
	if err != nil {
		// This durable host hold is independent of any damaged incident record.
		_, holdErr := authority.OpenHold(nativecontrol.Scope{Kind: "host"}, "behavior.incidents", "Persistent behavior incident evidence is unavailable", "behavior-incident-state-unavailable")
		return errors.Join(err, holdErr)
	}
	return importNativeIncidentState(state, authority)
}

func importNativeIncidentState(state baseline.IncidentState, authority *nativecontrol.Store) error {
	if authority == nil {
		return fmt.Errorf("native incident authority unavailable")
	}
	for _, incident := range state.Records {
		// Coalescing a later report into this incident must require a new
		// native review; an earlier recovery cannot cover evidence added later.
		// Import retained history even if baseline recovery happened before
		// native startup. Baseline recovery is not native recovery authority.
		incident.ReleasedAt = time.Time{}
		incident.Release = nil
		incident.EvidenceIDs = append([]string(nil), incident.EvidenceIDs...)
		sort.Strings(incident.EvidenceIDs)
		raw, err := json.Marshal(incident)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(append([]byte("xhelix.native.behavior-incident.v1\x00"), raw...))
		_, err = authority.OpenHold(nativeIncidentScope(incident.Scope), "behavior.incidents", "Behavior incident requires separately reviewed native recovery", "behavior-incident:"+hex.EncodeToString(hash[:]))
		if err != nil {
			return err
		}
	}
	// Baseline recovery never clears a native hold. Native recovery requires its
	// own signature over the exact current native revision/hash.
	return nil
}

func restrictRuntimeAndNative(control *baseline.Scorer, authority *nativecontrol.Store, event model.Event) (string, error) {
	if control == nil {
		return "", fmt.Errorf("persistent detector incident control unavailable")
	}
	id, err := control.RestrictRuntimeViolation(event)
	if event.Execution == nil || !event.Execution.Authenticated || event.Workload == nil || !event.Workload.Authenticated || event.Tags["runtime_contract_violation"] != "true" {
		return id, err
	}
	return id, errors.Join(err, syncNativeLearningRestrictions(control, authority))
}

func nativeBehaviorHealthSources(control *baseline.Scorer, intelligence func() error) []releasehealth.Source {
	return []releasehealth.Source{
		{Name: "behavior_incidents", Check: func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if control == nil {
				return fmt.Errorf("persistent behavior incidents unavailable")
			}
			_, err := control.IncidentState()
			return err
		}},
		{Name: "behavior_intelligence", Check: func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if intelligence == nil {
				return fmt.Errorf("behavior intelligence admission unavailable")
			}
			return intelligence()
		}},
	}
}

func nativeBehaviorAdmission(control *baseline.Scorer, authority func() *nativecontrol.Store) func(context.Context, workloadidentity.ObservedProcess, secretrelease.Grant, func(context.Context) error) error {
	return func(ctx context.Context, observed workloadidentity.ObservedProcess, _ secretrelease.Grant, action func(context.Context) error) error {
		w := observed.Workload
		if !w.Authenticated || control == nil || authority == nil || action == nil {
			return fmt.Errorf("authenticated native behavior scope required")
		}
		subject := &baseline.Subject{Organization: w.Organization, Tenant: w.Tenant, Application: w.Application, Version: w.DeploymentDigest, Generation: w.Generation, Role: w.Role}
		return control.WithIncidentAdmissionState(ctx, subject, func(admitted context.Context, state baseline.IncidentState) error {
			// Import the same fresh snapshot while its cross-writer custody is
			// held. A released record written outside this daemon cannot skip
			// independently reviewed native recovery. A new hold cancels the
			// enclosing native authority admission before any delivery.
			if err := importNativeIncidentState(state, authority()); err != nil {
				return err
			}
			if err := admitted.Err(); err != nil {
				return err
			}
			return action(admitted)
		})
	}
}

// V3 incidents are scoped only from the identity joined by the replica
// provider. Grant/request fields cannot select the baseline subject.
func nativeReplicaBehaviorAdmission(control *baseline.Scorer, authority func() *nativecontrol.Store) func(context.Context, workloadidentity.ObservedReplicaProcess, secretrelease.NativeGrantV3, func(context.Context) error) error {
	return func(ctx context.Context, observed workloadidentity.ObservedReplicaProcess, _ secretrelease.NativeGrantV3, action func(context.Context) error) error {
		p := observed.Binding.Payload
		t := p.Target
		if ctx == nil || action == nil || control == nil || authority == nil || observed.NodeID != t.NodeID || observed.BootID != t.BootID || p.Generation == 0 || p.DeploymentDigest == "" || t.Scope.Organization == "" || t.Scope.Tenant == "" || t.Scope.Application == "" || t.Scope.Role == "" {
			return fmt.Errorf("actual authenticated V3 behavior scope required")
		}
		subject := &baseline.Subject{AuthenticatedIntent: true, IdentitySource: "signed_intent", Fidelity: "process_observed", AttributionConfidence: "process_bound", Organization: t.Scope.Organization, Tenant: t.Scope.Tenant, Application: t.Scope.Application, Version: p.DeploymentDigest, Generation: p.Generation, Role: t.Scope.Role}
		return control.WithIncidentAdmissionState(ctx, subject, func(admitted context.Context, state baseline.IncidentState) error {
			if err := importNativeIncidentState(state, authority()); err != nil {
				return err
			}
			if err := admitted.Err(); err != nil {
				return err
			}
			return action(admitted)
		})
	}
}

// The native release socket has no management operations. These local control
// methods accept only independently signed ownership/recovery mutations.
func registerNativeReleaseAPI(server *localapi.Server, runtime *nativeReleaseRuntime) {
	registerNativeLaunchAdmissionAPI(server, runtime)
	server.RegisterHandler("native.release.status", func(_ context.Context, raw json.RawMessage) (any, error) {
		if err := decodeBehaviorRequest(raw, &struct{}{}); err != nil {
			return nil, err
		}
		if runtime == nil {
			return map[string]bool{"enabled": false}, nil
		}
		return runtime.Status(), nil
	})
	server.RegisterHandler("native.authority.inspect", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := decodeBehaviorRequest(raw, &struct{}{}); err != nil {
			return nil, err
		}
		if runtime == nil {
			return nil, fmt.Errorf("native release disabled")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return runtime.Authority().Snapshot()
	})
	server.RegisterHandler("native.authority.ownership", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if runtime == nil {
			return nil, fmt.Errorf("native release disabled")
		}
		var request nativecontrol.Lease
		if err := decodeBehaviorRequest(raw, &request); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := runtime.Authority().ApplyOwnership(request); err != nil {
			return nil, err
		}
		return runtime.Authority().Snapshot()
	})
	server.RegisterHandler("native.authority.recover", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if runtime == nil {
			return nil, fmt.Errorf("native release disabled")
		}
		var request nativecontrol.Recovery
		if err := decodeBehaviorRequest(raw, &request); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := runtime.Authority().Recover(request); err != nil {
			return nil, err
		}
		return runtime.Authority().Snapshot()
	})
}
