package review

import "github.com/xhelix/xhelix/pkg/tier"

// Small exported views of the package's strict-decoding and identity rules,
// used by pkg/cagepolicy (P4) so the policy store applies exactly the same
// checks as the candidate store instead of re-implementing them.

// RejectDuplicateKeys fails on a repeated JSON key (exact or case-variant)
// at any depth, or on nesting deeper than the package limit.
func RejectDuplicateKeys(raw []byte) error { return rejectDuplicateKeys(raw) }

// ValidUnitName reports whether s is a safe single path component for a unit.
func ValidUnitName(s string) bool { return safeComponent(s) }

// ValidSHA256 reports whether s is 64 lowercase hex characters.
func ValidSHA256(s string) bool { return shaPattern.MatchString(s) }

// ValidSignerID reports whether s is an acceptable key / operator id.
func ValidSignerID(s string) bool { return byPattern.MatchString(s) }

// OwnerAliasesItem reports whether the owner-added spec overlaps the
// behaviour identity of a stored candidate item (the same alias rules the
// review applies when an owner item is added).
func OwnerAliasesItem(spec OwnerSpec, it CandItem) bool {
	a := aliasOfKey(it.Kind, it.Key, it.Evidence)
	return spec.aliases(a, it.Tier == tier.Critical)
}
