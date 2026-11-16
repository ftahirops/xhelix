//go:build !linux

package workloadidentity

import "fmt"

const replicaStoreByteLimit = 16 << 20

type replicaDisk struct{ failed bool }

func openReplicaDisk(string) (*replicaDisk, []byte, error) {
	return nil, nil, fmt.Errorf("protected replica ledger requires Linux")
}
func (*replicaDisk) check() error       { return fmt.Errorf("protected replica ledger requires Linux") }
func (*replicaDisk) write([]byte) error { return fmt.Errorf("protected replica ledger requires Linux") }
func (*replicaDisk) release()           {}
func (*replicaDisk) closeClean() error  { return fmt.Errorf("protected replica ledger requires Linux") }
