//go:build linux && xhelix_launch_helper

// Command xhelix-launch-helper is a fixed-mode trusted pre-exec helper. It has
// no flags, config paths, key handling, policy loading or application imports.
package main

import (
	"github.com/xhelix/xhelix/pkg/rolelauncher"
	"os"
	"runtime"
)

func main() {
	runtime.LockOSThread()
	var err error
	switch {
	case len(os.Args) == 1:
		err = rolelauncher.RunHelper()
	case len(os.Args) == 2 && os.Args[1] == "--watchdog-v1":
		err = rolelauncher.RunWatchdog()
	default:
		os.Exit(2)
	}
	if err != nil {
		os.Exit(1)
	}
}
