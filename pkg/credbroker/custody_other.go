//go:build !linux

package credbroker

import "fmt"

func protectedParent(string) error { return fmt.Errorf("protected credential custody requires Linux") }
func ReadMasterKey(string) ([]byte, error) {
	return nil, fmt.Errorf("protected credential custody requires Linux")
}
func loadOrCreateMasterKey(string) ([]byte, error) {
	return nil, fmt.Errorf("protected credential custody requires Linux")
}
func readSealedBytes(string) ([]byte, error) {
	return nil, fmt.Errorf("protected credential custody requires Linux")
}
func syncCredentialDir(string) error {
	return fmt.Errorf("protected credential custody requires Linux")
}
