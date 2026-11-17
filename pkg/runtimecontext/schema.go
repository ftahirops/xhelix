// Package runtimecontext implements authenticated, assertion-scoped runtime
// telemetry. Its reports never grant database, secret or kernel permissions.
package runtimecontext

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const MaxFrame = 64 << 10
const MaxActive = 1024

// MaxSessions bounds aggregate receiver state even when a transport accepts
// more connections than expected. Each session separately bounds active
// contexts and pending operation identities.
const MaxSessions = 64

type Database struct {
	System         string `json:"system"`
	Database       string `json:"database"`
	Principal      string `json:"principal"`
	Object         string `json:"object"`
	Verb           string `json:"verb"`
	StatementShape string `json:"statement_shape,omitempty"` // shape hash only; never SQL or parameters
	RowsKnown      bool   `json:"rows_known,omitempty"`
	BytesKnown     bool   `json:"bytes_known,omitempty"`
	RowsKind       string `json:"rows_kind,omitempty"`    // consumed or affected
	ResultState    string `json:"result_state,omitempty"` // unknown, partial, complete
	Rows           uint64 `json:"rows,omitempty"`
	Bytes          uint64 `json:"bytes,omitempty"`
}
type Secret struct {
	ID       string `json:"id"`
	Purpose  string `json:"purpose"`
	Provider string `json:"provider"`
}
type Operation struct {
	ID       string    `json:"id,omitempty"` // paired attempt/result identity within execution
	Kind     string    `json:"kind"`         // database or secret
	Outcome  string    `json:"outcome"`      // attempt, success, denied, error
	Database *Database `json:"database,omitempty"`
	Secret   *Secret   `json:"secret,omitempty"`
}
type Context struct {
	ID            string `json:"id"`
	BeginSequence uint64 `json:"begin_sequence"`
	Kind          string `json:"kind"`     // request or job
	Workflow      string `json:"workflow"` // explicitly instrumented class, never URL/header
	Module        string `json:"module"`
}
type Frame struct {
	Version       int                         `json:"version"`
	NodeID        string                      `json:"node_id"`
	BootID        string                      `json:"boot_id"`
	Scope         workloadidentity.Scope      `json:"scope"`
	Generation    uint64                      `json:"generation"`
	Process       workloadidentity.ProcessRef `json:"process"`
	Session       string                      `json:"session"`
	Sequence      uint64                      `json:"sequence"`
	EventBootNS   uint64                      `json:"event_boot_ns"`
	HTTP          *HTTPResponse               `json:"http,omitempty"`
	EndOutcome    string                      `json:"end_outcome,omitempty"` // explicit execution completion assertion
	Stage         string                      `json:"stage"`                 // begin, operation, end
	Context       Context                     `json:"context"`
	HandoffTarget *workloadidentity.Scope     `json:"handoff_target,omitempty"`
	HandoffToken  string                      `json:"handoff_token,omitempty"`
	Operation     *Operation                  `json:"operation,omitempty"`
}
type SignedFrame struct {
	Frame     Frame  `json:"frame"`
	Signer    string `json:"signer"`
	Signature string `json:"signature"`
}
type ModuleRule struct {
	RequireHTTPCompletion bool       `json:"require_http_completion,omitempty"`
	Module                string     `json:"module"`
	Workflows             []string   `json:"workflows"`
	Databases             []Database `json:"databases"` // exact identity; optional exact statement-shape SHA-256
	Secrets               []Secret   `json:"secrets"`   // exact ID/purpose/provider
}
type Grant struct {
	PublicKey      ed25519.PublicKey        `json:"public_key"`
	UIDs           []uint32                 `json:"uids"`
	Scope          workloadidentity.Scope   `json:"scope"`
	HandoffTargets []workloadidentity.Scope `json:"handoff_targets,omitempty"`
	Modules        []ModuleRule             `json:"modules"`
	AllowLearning  bool                     `json:"allow_learning"`
}
type Policy struct {
	Version int              `json:"version"`
	Signers map[string]Grant `json:"signers"`
}
type Credentials struct {
	PID uint32
	UID uint32
}
type Hello struct {
	Version  int    `json:"version"`
	Session  string `json:"session"`
	MaxFrame int    `json:"max_frame"`
}
type Ack struct {
	Sequence     uint64 `json:"sequence"`
	Accepted     bool   `json:"accepted"`
	Error        string `json:"error,omitempty"`
	HandoffToken string `json:"handoff_token,omitempty"`
}

func bounded(v string, n int) bool {
	return strings.TrimSpace(v) != "" && len(v) <= n && !strings.ContainsAny(v, "\x00\r\n")
}
func validID(v string) bool {
	if len(v) != 32 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func payload(s SignedFrame) []byte {
	s.Signature = ""
	raw, _ := json.Marshal(s)
	return append([]byte("xhelix.runtime.report.v1\x00"), raw...)
}
func Hash(s SignedFrame) string { h := sha256.Sum256(payload(s)); return hex.EncodeToString(h[:]) }
func Sign(f Frame, signer string, key ed25519.PrivateKey) (SignedFrame, error) {
	if len(key) != ed25519.PrivateKeySize || !bounded(signer, 128) {
		return SignedFrame{}, fmt.Errorf("invalid runtime signer")
	}
	f.Version = 1
	if err := f.validate(); err != nil {
		return SignedFrame{}, err
	}
	if f.HTTP != nil {
		h := *f.HTTP
		f.HTTP = &h
	}
	if f.HandoffTarget != nil {
		target := *f.HandoffTarget
		f.HandoffTarget = &target
	}
	if f.Operation != nil {
		op := *f.Operation
		if op.Database != nil {
			d := *op.Database
			op.Database = &d
		}
		if op.Secret != nil {
			s := *op.Secret
			op.Secret = &s
		}
		f.Operation = &op
	}
	s := SignedFrame{Frame: f, Signer: signer}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload(s)))
	return s, nil
}
func (f Frame) validate() error {
	if f.Version != 1 || !bounded(f.NodeID, 128) || !bounded(f.BootID, 36) || f.Generation == 0 || f.Process.PID <= 1 || f.Process.StartBootNS == 0 || f.Process.CgroupID == 0 || !validID(f.Session) || f.Sequence == 0 || f.EventBootNS == 0 {
		return fmt.Errorf("invalid runtime source identity")
	}
	if f.Stage != "end" && f.EndOutcome != "" {
		return fmt.Errorf("completion outcome outside end")
	}
	if f.Stage == "handoff" {
		if f.HandoffTarget == nil || f.HandoffToken != "" || f.Operation != nil {
			return fmt.Errorf("handoff requires target scope only")
		}
		if err := validateHandoffScope(*f.HandoffTarget); err != nil {
			return err
		}
	} else if f.HandoffTarget != nil {
		return fmt.Errorf("handoff target outside handoff stage")
	}
	if f.HandoffToken != "" && (f.Stage != "begin" || !validID(f.HandoffToken)) {
		return fmt.Errorf("handoff token only allowed on a begin")
	}
	if f.Stage == "end" && f.EndOutcome != "" && f.EndOutcome != "success" && f.EndOutcome != "error" && f.EndOutcome != "canceled" && f.EndOutcome != "unknown" {
		return fmt.Errorf("invalid execution completion outcome")
	}
	if f.HTTP != nil {
		if f.Stage != "end" || f.Context.Kind != "request" {
			return fmt.Errorf("HTTP completion requires request end")
		}
		if err := f.HTTP.validate(); err != nil {
			return err
		}
		if f.EndOutcome != f.HTTP.Outcome() {
			return fmt.Errorf("HTTP completion outcome mismatch")
		}
	}
	if f.Stage == "ping" {
		if f.Operation != nil || f.Context != (Context{}) {
			return fmt.Errorf("ping carries unexpected payload")
		}
		return nil
	}
	if !validID(f.Context.ID) || f.Context.BeginSequence == 0 || !bounded(f.Context.Workflow, 256) || !bounded(f.Context.Module, 256) {
		return fmt.Errorf("invalid runtime execution identity")
	}
	if f.Context.Kind != "request" && f.Context.Kind != "job" {
		return fmt.Errorf("unsupported runtime context kind")
	}
	if f.Stage != "begin" && f.Stage != "operation" && f.Stage != "end" && f.Stage != "heartbeat" && f.Stage != "handoff" {
		return fmt.Errorf("unsupported runtime stage")
	}
	if f.Stage == "begin" && f.Context.BeginSequence != f.Sequence {
		return fmt.Errorf("begin sequence mismatch")
	}
	if (f.Stage == "operation") != (f.Operation != nil) {
		return fmt.Errorf("operation payload/stage mismatch")
	}
	if f.Operation != nil {
		return f.Operation.validate()
	}
	return nil
}

func validateHandoffScope(scope workloadidentity.Scope) error {
	for _, value := range []string{scope.Organization, scope.Tenant, scope.Application} {
		if !bounded(value, 256) {
			return fmt.Errorf("handoff target requires exact organization, tenant and application")
		}
	}
	if scope.Role != "" && !bounded(scope.Role, 128) {
		return fmt.Errorf("invalid handoff target role")
	}
	return nil
}

func (o Operation) validate() error {
	if o.ID != "" && !validID(o.ID) {
		return fmt.Errorf("invalid operation identity")
	}
	if o.Outcome != "attempt" && o.Outcome != "success" && o.Outcome != "denied" && o.Outcome != "error" {
		return fmt.Errorf("invalid operation outcome")
	}
	if o.Kind == "database" && o.Database != nil && o.Secret == nil {
		d := o.Database
		if (d.Rows != 0 && !d.RowsKnown) || (d.Bytes != 0 && !d.BytesKnown) {
			return fmt.Errorf("nonzero result counts require explicit known flags")
		}
		if d.RowsKind != "" && d.RowsKind != "consumed" && d.RowsKind != "affected" {
			return fmt.Errorf("unsupported row measurement kind")
		}
		if d.RowsKnown && d.RowsKind == "" {
			return fmt.Errorf("known rows require measurement kind")
		}
		if d.ResultState != "" && d.ResultState != "unknown" && d.ResultState != "partial" && d.ResultState != "complete" {
			return fmt.Errorf("unsupported result completeness")
		}
		if o.Outcome == "attempt" && (d.Rows != 0 || d.Bytes != 0 || d.RowsKnown || d.BytesKnown || d.ResultState != "") {
			return fmt.Errorf("attempt cannot assert result measurements")
		}
		for _, v := range []string{d.System, d.Database, d.Principal, d.Object, d.Verb} {
			if !bounded(v, 512) {
				return fmt.Errorf("complete bounded database identity required")
			}
		}
		if d.StatementShape != "" {
			if len(d.StatementShape) != 64 || d.StatementShape != strings.ToLower(d.StatementShape) {
				return fmt.Errorf("statement shape must be canonical lowercase SHA-256")
			}
			if _, err := hex.DecodeString(d.StatementShape); err != nil {
				return err
			}
		}
		return nil
	}
	if o.Kind == "secret" && o.Secret != nil && o.Database == nil {
		for _, v := range []string{o.Secret.ID, o.Secret.Purpose, o.Secret.Provider} {
			if !bounded(v, 512) {
				return fmt.Errorf("bounded logical secret identity required")
			}
		}
		return nil
	}
	return fmt.Errorf("unsupported or ambiguous sensitive operation")
}
