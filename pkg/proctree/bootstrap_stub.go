//go:build !linux

package proctree

// BootstrapFromProc is a no-op on non-Linux. /proc only exists on Linux;
// daemons on other platforms run only for build-green purposes.
func (g *Graph) BootstrapFromProc() int { return 0 }

// ProcStartBootNS is unavailable off Linux.
func ProcStartBootNS(pid uint32) (startNS, tickNS uint64) { return 0, 0 }

// newOSProcSource: no /proc off Linux; reconciliation is a no-op.
func newOSProcSource() ProcSource { return nil }
