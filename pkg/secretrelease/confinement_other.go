//go:build !linux

package secretrelease

import "fmt"

func NewAppArmorConfinement(AppArmorConfinementConfig) (*AppArmorConfinement, error) {
	return nil, fmt.Errorf("native AppArmor confinement requires qualified 64-bit Linux")
}
