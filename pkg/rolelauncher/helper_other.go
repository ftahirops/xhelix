//go:build !linux

package rolelauncher

import "fmt"

func RunHelper() error { return fmt.Errorf("protected role helper requires qualified Linux") }

func RunWatchdog() error { return fmt.Errorf("protected role watchdog requires qualified Linux") }
