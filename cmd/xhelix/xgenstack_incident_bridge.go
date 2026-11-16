package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func validateXGenStackIncidentSocketParent(path string) error {
	if filepath.Dir(path) != "/run/xhelix-runtime" {
		return errors.New("xgenstack incident bridge: socket must be in the dedicated runtime directory")
	}
	return validateRootOwnedSocketDirectory(filepath.Dir(path))
}

func validateRootOwnedSocketDirectory(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("xgenstack incident bridge: inspect socket directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o005 != 0o005 {
		return errors.New("xgenstack incident bridge: socket directory must be a root-owned non-writable directory traversable by the peer")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errors.New("xgenstack incident bridge: socket directory must be root-owned")
	}
	return nil
}

const (
	xgenStackIncidentMethod     = "xgenstack.behavior.incidents.v1"
	xgenStackIncidentMethodV2   = "xgenstack.behavior.incidents.v2"
	xgenStackIncidentSchema     = "xhelix.behavior.incidents.v1"
	xgenStackIncidentSchemaV2   = "xhelix.behavior.incidents.v2"
	xgenStackIncidentFreshness  = 10 * time.Second
	maxXGenStackIncidentPayload = 1 << 20
	maxXGenStackIncidentRecords = 1024
	maxXGenStackIncidentRequest = 64
	maxXGenStackIncidentFrame   = 4 << 10
)

type xgenStackIncidentRestriction struct {
	ID         string                 `json:"id"`
	Scope      baseline.IncidentScope `json:"scope"`
	State      string                 `json:"state"`
	OpenedAt   time.Time              `json:"opened_at"`
	ReleasedAt *time.Time             `json:"released_at,omitempty"`
}

// xgenStackIncidentSnapshot is deliberately a read-only projection. It omits
// actors, rationale, and evidence identifiers while retaining the exact scope
// and durable revision/hash required for a recovery/deployer hold decision.
type xgenStackIncidentSnapshot struct {
	Schema       string    `json:"schema"`
	Target       string    `json:"target"`
	Revision     uint64    `json:"revision"`
	StateHash    string    `json:"state_hash"`
	SnapshotHash string    `json:"snapshot_hash"`
	ObservedAt   time.Time `json:"observed_at"`
	// ValidUntil is present in v2; clients should fail closed at or after it.
	ValidUntil   *time.Time                     `json:"valid_until,omitempty"`
	Restrictions []xgenStackIncidentRestriction `json:"restrictions"`
}

func xgenStackIncidentSnapshotHash(snapshot xgenStackIncidentSnapshot) (string, error) {
	// Canonicalize record order here as well as at projection time so callers
	// verifying independently constructed snapshots get the same digest.
	restrictions := append([]xgenStackIncidentRestriction(nil), snapshot.Restrictions...)
	sort.Slice(restrictions, func(i, j int) bool { return restrictions[i].ID < restrictions[j].ID })
	var domain string
	switch snapshot.Schema {
	case xgenStackIncidentSchema:
		if snapshot.ValidUntil != nil {
			return "", errors.New("xgenstack incident bridge: v1 snapshot cannot carry a freshness deadline")
		}
		domain = "xhelix.xgenstack.incident-snapshot.v1"
	case xgenStackIncidentSchemaV2:
		if snapshot.ObservedAt.IsZero() || snapshot.ValidUntil == nil || !snapshot.ValidUntil.Equal(snapshot.ObservedAt.Add(xgenStackIncidentFreshness)) {
			return "", errors.New("xgenstack incident bridge: v2 snapshot has invalid freshness deadline")
		}
		domain = "xhelix.xgenstack.incident-snapshot.v2"
	default:
		return "", errors.New("xgenstack incident bridge: unsupported snapshot schema")
	}
	canonical, err := json.Marshal(struct {
		Domain       string                         `json:"domain"`
		Schema       string                         `json:"schema"`
		Target       string                         `json:"target"`
		Revision     uint64                         `json:"revision"`
		StateHash    string                         `json:"state_hash"`
		ObservedAt   time.Time                      `json:"observed_at"`
		ValidUntil   *time.Time                     `json:"valid_until,omitempty"`
		Restrictions []xgenStackIncidentRestriction `json:"restrictions"`
	}{domain, snapshot.Schema, snapshot.Target, snapshot.Revision, snapshot.StateHash, snapshot.ObservedAt, snapshot.ValidUntil, restrictions})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:]), nil
}

func registerXGenStackIncidentBridge(server *localapi.Server, scorer *baseline.Scorer, target string) {
	// Keep v1 wire/hash behavior stable. Consumers that need a freshness
	// deadline opt into v2, where that deadline is part of the content hash.
	server.RegisterHandler(xgenStackIncidentMethod, func(ctx context.Context, raw json.RawMessage) (any, error) {
		return xgenStackIncidentSnapshotForRequest(ctx, raw, scorer, target, xgenStackIncidentSchema, false)
	})
	server.RegisterHandler(xgenStackIncidentMethodV2, func(ctx context.Context, raw json.RawMessage) (any, error) {
		return xgenStackIncidentSnapshotForRequest(ctx, raw, scorer, target, xgenStackIncidentSchemaV2, true)
	})
}

func xgenStackIncidentSnapshotForRequest(ctx context.Context, raw json.RawMessage, scorer *baseline.Scorer, target, schema string, withFreshness bool) (any, error) {
	if scorer == nil {
		return nil, errors.New("xgenstack incident bridge: scorer unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateXGenStackIncidentRequest(raw); err != nil {
		return nil, err
	}
	if strings.TrimSpace(target) == "" || len(target) > 1024 {
		return nil, errors.New("xgenstack incident bridge: configured target unavailable")
	}
	state, err := scorer.IncidentBridgeState()
	if err != nil {
		return nil, fmt.Errorf("xgenstack incident bridge: restriction state unavailable: %w", err)
	}
	if state.Revision > 0 && (state.Version != 1 || len(state.Hash) != 64) {
		return nil, errors.New("xgenstack incident bridge: invalid durable state version or hash")
	}
	if state.Revision > 0 {
		if _, err := hex.DecodeString(state.Hash); err != nil {
			return nil, errors.New("xgenstack incident bridge: invalid durable state hash encoding")
		}
	}
	if len(state.Records) > maxXGenStackIncidentRecords {
		return nil, errors.New("xgenstack incident bridge: restriction record limit exceeded")
	}
	snapshot := xgenStackIncidentSnapshot{
		Schema:       schema,
		Target:       target,
		Revision:     state.Revision,
		StateHash:    state.Hash,
		ObservedAt:   time.Now().UTC(),
		Restrictions: make([]xgenStackIncidentRestriction, 0, len(state.Records)),
	}
	if withFreshness {
		validUntil := snapshot.ObservedAt.Add(xgenStackIncidentFreshness)
		snapshot.ValidUntil = &validUntil
	}
	for _, record := range state.Records {
		if record.ID == "" || record.Scope.Validate() != nil || record.OpenedAt.IsZero() {
			return nil, errors.New("xgenstack incident bridge: invalid restriction record")
		}
		status := "active"
		var releasedAt *time.Time
		if !record.ReleasedAt.IsZero() {
			status = "released"
			released := record.ReleasedAt.UTC()
			releasedAt = &released
		}
		snapshot.Restrictions = append(snapshot.Restrictions, xgenStackIncidentRestriction{
			ID: record.ID, Scope: record.Scope, State: status, OpenedAt: record.OpenedAt.UTC(), ReleasedAt: releasedAt,
		})
	}
	sort.Slice(snapshot.Restrictions, func(i, j int) bool { return snapshot.Restrictions[i].ID < snapshot.Restrictions[j].ID })
	if snapshot.StateHash == "" {
		// An absent incident file in a validated persistent store is the
		// initial empty state. Give it a stable content digest for clients'
		// revision/hash cursors; this is not a signature or anti-rollback anchor.
		canonical, err := json.Marshal(struct {
			Domain   string `json:"domain"`
			Target   string `json:"target"`
			Revision uint64 `json:"revision"`
		}{"xhelix.behavior.incident-empty.v1", target, 0})
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(canonical)
		snapshot.StateHash = hex.EncodeToString(digest[:])
	}
	snapshot.SnapshotHash, err = xgenStackIncidentSnapshotHash(snapshot)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	if len(encoded) > maxXGenStackIncidentPayload {
		return nil, errors.New("xgenstack incident bridge: response exceeds byte limit")
	}
	return snapshot, nil
}

// The bridge has exactly one query and no caller-controlled inputs. Keep its
// request grammar deliberately smaller than the generic local API grammar:
// only an empty JSON object is valid (not null, arrays, unknown fields, or
// arbitrarily large whitespace/payloads).
func validateXGenStackIncidentRequest(raw json.RawMessage) error {
	if len(raw) == 0 || len(raw) > maxXGenStackIncidentRequest {
		return errors.New("xgenstack incident bridge: invalid request size")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil || len(fields) != 0 {
		return errors.New("xgenstack incident bridge: request must be an empty object")
	}
	return nil
}
