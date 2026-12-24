//go:build !linux

package main

import "errors"

func freeBytesOf(string) (uint64, error) {
	return 0, errors.New("free space is only measured on Linux")
}
