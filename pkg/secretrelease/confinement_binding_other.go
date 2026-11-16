//go:build !linux

package secretrelease

import "fmt"

func openConfinementBindingDisk(AppArmorConfinementConfig) (confinementBindingDisk, ConfinementBindingState, error) {
	return nil, ConfinementBindingState{}, fmt.Errorf("protected measured binding store requires Linux")
}
