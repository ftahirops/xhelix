//go:build !linux

package secretrelease

import "fmt"

func openReplicaOriginDisk(string) (replicaOriginDisk, []byte, bool, error) {
	return nil, nil, false, fmt.Errorf("protected native origin store requires Linux")
}
