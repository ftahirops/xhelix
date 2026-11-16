package baseline

import (
	"net"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/model"
)

// PeerKey keeps local detection identity separate from fleet CIDR cohorts.
// Loopback and Unix peers matter for application/database access and are kept.
func PeerKey(e model.Event) string {
	if socket := e.Tags["dst_socket"]; socket != "" {
		return "unix:" + socket
	}
	ip := net.ParseIP(e.Tags["dst_ip"])
	port, err := strconv.Atoi(e.Tags["dst_port"])
	if ip == nil || err != nil || port < 1 || port > 65535 {
		return ""
	}
	protocol := strings.ToLower(e.Tags["protocol"])
	if protocol == "" {
		protocol = "unknown"
	}
	return protocol + "://" + net.JoinHostPort(ip.String(), strconv.Itoa(port))
}

func scoringEndpoints(w *Window) map[string]uint64 {
	if w.Peers != nil {
		return w.Peers
	}
	return w.Endpoints // legacy observations; never equal a versioned peer key
}
