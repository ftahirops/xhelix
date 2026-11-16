//go:build !linux

package baseline

import "fmt"

func appendRateRegistry(string, []byte) (int, error) {
	return 0, fmt.Errorf("durable rate checkpoints require Linux file custody primitives")
}
