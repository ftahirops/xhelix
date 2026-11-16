package main

import (
	"github.com/xhelix/xhelix/pkg/intel"
	"net"
)

// Negative-only evidence. No match never establishes benignity, source freshness
// or coverage; those remain separate promotion/readiness requirements.
func baselineIOCCheck(manager *intel.Manager) func(string, string) bool {
	return func(hash, destination string) bool {
		if manager == nil {
			return false
		}
		if manager.IsBadSHA256(hash) {
			return true
		}
		ip := net.ParseIP(destination)
		return ip != nil && manager.IsBad(ip)
	}
}
