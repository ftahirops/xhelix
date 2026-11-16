//go:build !linux

package baseline

import "fmt"

func openEvidenceFile(string, string, int64) (*evidenceFile, error) {
	return nil, fmt.Errorf("pinned baseline evidence reads require Linux")
}
