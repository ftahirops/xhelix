//go:build !linux

package intel

import "fmt"

func readStaticPolicy(string) ([]byte, error) {
	return nil, fmt.Errorf("trusted IOC policy loading requires Linux")
}
