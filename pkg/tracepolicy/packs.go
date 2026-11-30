package tracepolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

//go:embed packs/*.yaml
var builtinPackFS embed.FS

type Mode string

const (
	ModeMonitor Mode = "monitor"
	ModeEnforce Mode = "enforce"
)

type Pack struct {
	Version        int             `yaml:"version" json:"version"`
	Name           string          `yaml:"name" json:"name"`
	UseCase        string          `yaml:"use_case" json:"use_case"`
	Mode           Mode            `yaml:"mode" json:"mode"`
	RequiredHooks  []string        `yaml:"required_hooks" json:"required_hooks"`
	KnownLimits    []string        `yaml:"known_limits" json:"known_limits"`
	BenignControls []string        `yaml:"benign_controls" json:"benign_controls"`
	Promotion      *PromotionProof `yaml:"promotion,omitempty" json:"promotion,omitempty"`
	Policy         Policy          `yaml:"policy" json:"policy"`
}

type PromotionProof struct {
	Operator   string    `yaml:"operator" json:"operator"`
	PromotedAt time.Time `yaml:"promoted_at" json:"promoted_at"`
	Signature  string    `yaml:"signature" json:"signature"`
}

func (p Pack) Validate() error {
	return p.ValidateTargets(nil)
}

func (p Pack) ValidateTargets(allowedTargets []string) error {
	if p.Version != 1 || !validPackName(p.Name) || len(p.UseCase) < 10 || len(p.UseCase) > 512 {
		return fmt.Errorf("invalid policy pack identity or use case")
	}
	if len(p.KnownLimits) == 0 || len(p.BenignControls) == 0 {
		return fmt.Errorf("pack %q must declare known limits and benign controls", p.Name)
	}
	if p.Mode != ModeMonitor && p.Mode != ModeEnforce {
		return fmt.Errorf("pack %q has unsupported mode %q", p.Name, p.Mode)
	}
	if p.Mode == ModeEnforce && (p.Promotion == nil || strings.TrimSpace(p.Promotion.Operator) == "" || p.Promotion.PromotedAt.IsZero() || p.Promotion.Signature == "") {
		return fmt.Errorf("pack %q requires explicit operator promotion for enforcement", p.Name)
	}
	if p.Policy.Version != SchemaVersion {
		return fmt.Errorf("pack %q policy schema mismatch", p.Name)
	}
	if err := p.Policy.Validate(allowedTargets); err != nil {
		return fmt.Errorf("pack %q: %w", p.Name, err)
	}
	if len(p.RequiredHooks) == 0 {
		return fmt.Errorf("pack %q must declare required hooks", p.Name)
	}
	available := map[string]bool{}
	for _, h := range p.Policy.Hooks {
		available[h.Symbol] = true
	}
	for _, required := range p.RequiredHooks {
		if !available[required] {
			return fmt.Errorf("pack %q required hook %q is absent from policy", p.Name, required)
		}
	}
	return nil
}

// PromotePack produces an enforce-mode pack only with an explicit Ed25519
// operator signature. Runtime attachment still requires TET-06 lifecycle support.
func PromotePack(pack Pack, operator string, key ed25519.PrivateKey) (Pack, error) {
	if pack.Mode != ModeMonitor {
		return Pack{}, fmt.Errorf("only monitor packs can be promoted")
	}
	if operator == "" || len(key) != ed25519.PrivateKeySize {
		return Pack{}, fmt.Errorf("operator and Ed25519 private key are required")
	}
	pack.Mode = ModeEnforce
	pack.Promotion = &PromotionProof{Operator: operator, PromotedAt: time.Now().UTC()}
	pack.Promotion.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, promotionPayload(pack)))
	return pack, nil
}

func VerifyPromotion(pack Pack, public ed25519.PublicKey) error {
	return VerifyPromotionTargets(pack, public, nil)
}

func VerifyPromotionTargets(pack Pack, public ed25519.PublicKey, allowedTargets []string) error {
	if pack.Mode != ModeEnforce || pack.Promotion == nil || len(public) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid promotion proof")
	}
	sig, err := base64.StdEncoding.DecodeString(pack.Promotion.Signature)
	if err != nil || !ed25519.Verify(public, promotionPayload(pack), sig) {
		return fmt.Errorf("policy pack promotion signature invalid")
	}
	return pack.ValidateTargets(allowedTargets)
}

func promotionPayload(pack Pack) []byte {
	pack.Promotion = &PromotionProof{Operator: pack.Promotion.Operator, PromotedAt: pack.Promotion.PromotedAt}
	raw, _ := json.Marshal(pack)
	return append([]byte("xhelix.tracepolicy.promotion.v1\x00"), raw...)
}

func GeneratePromotionKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func validPackName(name string) bool {
	if name == "" || len(name) > 48 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func BuiltinPacks() ([]Pack, error) {
	paths, err := fs.Glob(builtinPackFS, "packs/*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	packs := make([]Pack, 0, len(paths))
	for _, path := range paths {
		data, err := builtinPackFS.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var pack Pack
		if err := yaml.Unmarshal(data, &pack); err != nil {
			return nil, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
		}
		if err := pack.Validate(); err != nil {
			return nil, err
		}
		packs = append(packs, pack)
	}
	return packs, nil
}
