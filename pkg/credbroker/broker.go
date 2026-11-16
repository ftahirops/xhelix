package credbroker

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
	"time"
)

// Broker authenticates version-2 sealed objects and evaluates explicit legacy
// lineage policies. It denies absent policy and unsupported attestation gates.
// Lineage assertions do not establish isolated module or tenant identity.
type Broker struct {
	sealer       Sealer
	contract     *Contract       // Layer-1: image-regex × class (defaults)
	appContracts *AppContractSet // Layer-2: path-anchored per-app

	mu    sync.RWMutex
	audit []AuditRecord // ring buffer; xhelixctl credbroker history reads from this
	cap   int           // max audit records retained
}

// NewBroker constructs a broker with bounded in-memory diagnostic history.
// A nil sealer disables release; a nil contract denies authorization.
func NewBroker(sealer Sealer, cap int) *Broker {
	if sealer != nil {
		v := reflect.ValueOf(sealer)
		if v.Kind() == reflect.Pointer && v.IsNil() {
			sealer = nil
		}
	}
	if cap <= 0 {
		cap = 1024
	}
	return &Broker{
		sealer: sealer,
		cap:    cap,
	}
}

// WithContract sets the Layer-1 (image-regex × class) policy contract.
// Returns broker for chaining.
func (b *Broker) WithContract(c *Contract) *Broker {
	b.contract = c
	return b
}

// WithAppContracts sets the Layer-2 (path-anchored per-app) contract
// set. When a sealed-file path is claimed by any AppContract,
// authorisation is exclusive: only matching AppContracts can authorise
// access; Layer-1 image-regex fallback is bypassed for that path.
// This is what makes "developer ships their contract with the app"
// work — once declared, only the declared callers can open the file.
func (b *Broker) WithAppContracts(s *AppContractSet) *Broker {
	b.appContracts = s
	return b
}

// AppContracts returns the loaded Layer-2 set (may be nil).
func (b *Broker) AppContracts() *AppContractSet { return b.appContracts }

// Seal encrypts plaintext under sealer, embeds meta, returns the
// SealedFile ready for Write. The caller chooses where to write it
// (typically the original path with ".sealed" suffix).
// Seal always creates a metadata-authenticated version-2 envelope. A version-1
// caller input is upgraded; unsupported future formats are never downgraded.
func (b *Broker) Seal(plaintext []byte, meta Meta) (*SealedFile, error) {
	if b.sealer == nil {
		return nil, fmt.Errorf("broker sealer unavailable")
	}
	if len(plaintext) > MaxSecretPlaintext || meta.Version < 0 || meta.Version > 2 {
		return nil, fmt.Errorf("unsupported or oversized sealed object")
	}
	meta.Version = 2
	if meta.Created.IsZero() {
		meta.Created = time.Now().UTC()
	} else {
		meta.Created = meta.Created.UTC()
	}
	if meta.KeyID == "" {
		meta.KeyID = b.sealer.KeyID()
	}
	if meta.KeyID != b.sealer.KeyID() {
		return nil, fmt.Errorf("sealing key identity mismatch")
	}
	aad, err := metadataAAD(meta)
	if err != nil {
		return nil, err
	}
	sealer, ok := b.sealer.(metadataSealer)
	if !ok {
		return nil, fmt.Errorf("sealer lacks authenticated metadata support")
	}
	ct, err := sealer.SealAAD(plaintext, aad)
	if err != nil {
		return nil, err
	}
	return &SealedFile{Meta: meta, Ciphertext: ct}, nil
}

type metadataSealer interface {
	SealAAD([]byte, []byte) ([]byte, error)
	UnsealAAD([]byte, []byte) ([]byte, error)
}

const MaxSecretPlaintext = 4 << 20

func metadataAAD(meta Meta) ([]byte, error) {
	switch meta.Class {
	case ClassAPIKey, ClassCredentials, ClassPaymentTok, ClassBackup, ClassSourceCode, ClassCanary:
	default:
		return nil, fmt.Errorf("unsupported sealed metadata class")
	}
	if meta.Version != 2 || meta.Created.IsZero() || len(meta.Purpose) > 4096 || len(meta.Issuer) > 1024 || len(meta.OrigPath) > 4096 || meta.KeyID == "" || len(meta.KeyID) > 256 {
		return nil, fmt.Errorf("invalid sealed metadata")
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	return append([]byte("xhelix.sealed.metadata.v2\x00"), raw...), nil
}

// Unseal authenticates all policy metadata and ciphertext before returning data.
// It is an operator/provider primitive; application authorization is separate.
func (b *Broker) Unseal(sf *SealedFile) ([]byte, error) {
	if b.sealer == nil || sf == nil {
		return nil, fmt.Errorf("broker sealer/object unavailable")
	}
	if sf.Meta.KeyID != b.sealer.KeyID() {
		return nil, fmt.Errorf("sealed object key identity mismatch")
	}
	aad, err := metadataAAD(sf.Meta)
	if err != nil {
		return nil, err
	}
	if len(sf.Ciphertext) > MaxSecretPlaintext+64 {
		return nil, fmt.Errorf("sealed ciphertext too large")
	}
	sealer, ok := b.sealer.(metadataSealer)
	if !ok {
		return nil, fmt.Errorf("sealer lacks authenticated metadata support")
	}
	return sealer.UnsealAAD(sf.Ciphertext, aad)
}

// RecoverLegacy is an explicit operator migration primitive, never a broker
// authorization fallback. Version-2 ciphertext cannot downgrade through it.
func (b *Broker) RecoverLegacy(sf *SealedFile) ([]byte, error) {
	if b.sealer == nil || sf == nil || sf.Meta.Version != 1 || len(sf.Ciphertext) > MaxSecretPlaintext+64 {
		return nil, fmt.Errorf("bounded legacy recovery object required")
	}
	return b.sealer.Unseal(sf.Ciphertext)
}

// Decide denies absent/unsupported authorization. Caller lineage is a legacy
// adapter assertion, not independently verified module/tenant identity.
func (b *Broker) Decide(sf *SealedFile, req Request) Result {
	if req.Now.IsZero() {
		req.Now = time.Now().UTC()
	}
	rec := AuditRecord{Time: req.Now, SealedPath: req.SealedPath, PID: req.PID, Lineage: append([]LineageNode(nil), req.Lineage...), Reason: req.Reason}
	if len(req.Lineage) > 0 {
		rec.Comm = req.Lineage[0].Comm
		rec.Image = req.Lineage[0].Image
		rec.UID = req.Lineage[0].UID
	}
	deny := func(reason string) Result {
		rec.Outcome = OutcomeDeny
		rec.Reason = reason
		b.recordAudit(rec)
		return Result{Outcome: OutcomeDeny, Reason: reason, Audit: rec}
	}
	if sf == nil || b.sealer == nil {
		return deny("broker object/sealer unavailable")
	}
	pt, err := b.Unseal(sf)
	if err != nil {
		return deny("sealed object authentication unavailable or failed")
	}
	rec.Class = sf.Meta.Class
	rec.MetadataVerified = true
	keep := false
	defer func() {
		if !keep {
			clear(pt)
		}
	}()
	allow := func(reason string) Result {
		keep = true
		rec.Outcome = OutcomeAllow
		rec.Reason = reason
		b.recordAudit(rec)
		return Result{Outcome: OutcomeAllow, Plaintext: pt, Reason: reason, Audit: rec}
	}
	if b.appContracts != nil && b.appContracts.HasContractFor(req.SealedPath) {
		match := b.appContracts.Match(req.Lineage, req.SealedPath, req.Now)
		if !match.Matched {
			return deny("application credential contract mismatch")
		}
		return allow(match.Reason)
	}
	if b.contract == nil {
		return deny("credential authorization contract unavailable")
	}
	match := b.contract.Match(req.Lineage, sf.Meta.Class)
	if !match.Matched {
		return deny("no credential authorization rule matches requester")
	}
	if match.AttestRequired || match.MaxFreshness != 0 {
		return deny("required attestation/freshness verifier unavailable")
	}
	return allow("matched credential rule=" + match.RuleName)
}

// History returns a copy of the audit ring buffer (newest last).
// xhelixctl credbroker history reads this.
func (b *Broker) History() []AuditRecord {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]AuditRecord, len(b.audit))
	for i, r := range b.audit {
		out[i] = r
		out[i].Lineage = append([]LineageNode(nil), r.Lineage...)
	}
	return out
}

func (b *Broker) recordAudit(r AuditRecord) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r.Lineage = append([]LineageNode(nil), r.Lineage...)
	b.audit = append(b.audit, r)
	if len(b.audit) > b.cap {
		// Drop the oldest. O(n) shift is fine for cap=1024; we'll
		// switch to a ring buffer if profiling justifies it.
		b.audit = b.audit[len(b.audit)-b.cap:]
	}
}

// ─────────────────────── master-key custody ──────────────────────

// LoadOrCreateMasterKey reads the master key from path, generating
// a fresh one if the file doesn't exist. Returns the 32-byte key.
//
// Honest scope: USG.1a stores the master key as a file on disk
// (mode 0600, root-only). This is the weakest possible custody
// model — a root attacker can read it. The
// LOW_FALSE_POSITIVE_ARCHITECTURE doc §7.1 explicitly names this
// as a v1 acceptable starting point, with TPM/KMS custody as
// follow-on work. Keyguard's existing Signer interface (file →
// TPM → KMS) is the model we'll extend in USG.1d.
func LoadOrCreateMasterKey(path string) ([]byte, error) { return loadOrCreateMasterKey(path) }
