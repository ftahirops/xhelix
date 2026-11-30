//go:build !unix

package cagepolicy

import "io/fs"

func inodeOf(fs.FileInfo) uint64 { return 0 }
