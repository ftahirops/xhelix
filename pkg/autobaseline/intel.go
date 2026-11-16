package autobaseline

import (
	"net"
	"strings"
)

func (m *Manager) matchIOC(image string, b Behavior) (bool, string, string) {
	if m == nil || m.iocCheck == nil {
		return false, "", ""
	}
	fields := strings.Fields(image)
	if len(fields) == 0 {
		return false, "", ""
	}
	image = fields[0]
	bare, sha := image, ""
	if index := strings.LastIndex(image, "|sha:"); index >= 0 {
		bare, sha = image[:index], image[index+5:]
	}
	destination := ""
	if b.Action == "outbound" || b.Action == "net_connect" {
		if detail, ok := strings.CutPrefix(b.Detail, "v2:"); ok {
			protocol, endpoint, found := strings.Cut(detail, ":")
			if found && protocol != "unix" {
				if host, _, err := net.SplitHostPort(endpoint); err == nil {
					if ip := net.ParseIP(host); ip != nil {
						destination = ip.String()
					}
				}
			}
		}
	}
	if sha == "" && destination == "" {
		return false, bare, sha
	}
	return m.iocCheck(sha, destination), bare, sha
}

// RejectIOC checks explicit negative intelligence independently of observation
// mode. Callbacks run outside Manager locks. No-match is not a health/benignity
// verdict. The pipeline retains the rejected observation with an exclusion.
func (m *Manager) RejectIOC(image string, b Behavior) bool {
	matched, bare, sha := m.matchIOC(image, b)
	if matched && m.poisonAlert != nil {
		m.poisonAlert(bare, sha, "baseline_poisoning_attempt: known malicious indicator match")
	}
	return matched
}
