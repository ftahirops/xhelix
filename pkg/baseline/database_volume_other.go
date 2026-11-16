//go:build !linux

package baseline

import "fmt"

func lockDatabaseVolume(string) (func(), error) {
	return nil, fmt.Errorf("persistent database volume supported only on Linux")
}
func readDatabaseVolume(string, int) ([]byte, error) {
	return nil, fmt.Errorf("persistent database volume supported only on Linux")
}
