//go:build !linux

package baseline

import "fmt"

// ValidateEvidenceDirectory is unavailable outside the supported Linux platform.
func ValidateEvidenceDirectory(string) error {
	return fmt.Errorf("baseline evidence custody requires Linux")
}
func ensureEvidenceDirectory(path string) error { return ValidateEvidenceDirectory(path) }
