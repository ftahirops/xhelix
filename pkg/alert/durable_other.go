//go:build !linux

package alert

import "fmt"

func prepareDurableJournal(string) error {
	return fmt.Errorf("durable alert journal supported only on Linux")
}
