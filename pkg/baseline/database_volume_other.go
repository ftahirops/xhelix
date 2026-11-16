//go:build !linux

package baseline

import "fmt"

func lockDatabaseVolume(string) (func(), error) {
	return nil, fmt.Errorf("persistent database volume supported only on Linux")
}
func readDatabaseVolume(string, int) ([]byte, error) {
	return nil, fmt.Errorf("persistent database volume supported only on Linux")
}
func readDatabaseFastJournal(string) ([]byte, error) {
	return nil, fmt.Errorf("persistent database volume supported only on Linux")
}
func appendDatabaseFastJournal(string, []byte, int) (bool, error) {
	return false, fmt.Errorf("persistent database volume supported only on Linux")
}
func resetDatabaseFastJournal(string) error {
	return fmt.Errorf("persistent database volume supported only on Linux")
}
