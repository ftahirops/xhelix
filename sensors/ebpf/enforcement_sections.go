package ebpf

import "strings"

// isEnforcementOnlySection reports whether an object section is an enforcement
// hook the observation loader intentionally does not attach (currently the XDP
// drop program). Such sections are not "skipped coverage".
func isEnforcementOnlySection(sec string) bool {
	return sec == "xdp" || strings.HasPrefix(sec, "xdp/")
}
