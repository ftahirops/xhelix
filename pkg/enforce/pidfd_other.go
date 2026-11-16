//go:build !linux

package enforce

import "errors"

func openProcessHandle(uint32) (processHandle, uint64, error) {
	return nil, 0, errors.New("enforce: kernel process handles require Linux")
}
