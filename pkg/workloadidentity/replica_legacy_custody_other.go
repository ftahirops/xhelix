//go:build !linux

package workloadidentity

import "fmt"

type legacyReplicaCustody struct{ initialized bool }

func (*legacyReplicaCustody) check() error { return fmt.Errorf("replica migration requires Linux") }

func refuseLegacyReplicaMarkers(string) error { return fmt.Errorf("replica migration requires Linux") }
func openLegacyReplicaCustody(string, int) (*legacyReplicaCustody, error) {
	return nil, fmt.Errorf("replica migration requires Linux")
}
func (*legacyReplicaCustody) read() ([]byte, error) {
	return nil, fmt.Errorf("replica migration requires Linux")
}
func (*legacyReplicaCustody) write([]byte, bool) error {
	return fmt.Errorf("replica migration requires Linux")
}
func (*legacyReplicaCustody) close(bool) error { return nil }
