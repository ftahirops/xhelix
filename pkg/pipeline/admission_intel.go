package pipeline

import (
	"github.com/xhelix/xhelix/pkg/model"
	"net"
)

func (p *Pipeline) knownMaliciousIndicator(e model.Event) bool {
	if p.IntelMgr == nil {
		return false
	}
	if p.IntelMgr.IsBadSHA256(e.Tags["exe_sha256"]) {
		return true
	}
	if e.Sensor != "ebpf.net" || (e.Tags["kind"] != "net_connect" && e.Tags["outbound"] != "true") {
		return false
	}
	ip := net.ParseIP(e.Tags["dst_ip"])
	return ip != nil && p.IntelMgr.IsBad(ip)
}
