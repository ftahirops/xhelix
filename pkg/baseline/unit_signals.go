package baseline

import (
	"sort"

	"github.com/xhelix/xhelix/pkg/tier"
)

// Phase L3 per-item signal flags recorded by unit learning.
//
// The pipeline's detectors (lolbin, revshell, webshell argv, YARA, shm exec,
// cloud metadata, beacon, CDN fronting, intel IP, no-SNI TLS) fire per event
// and are not otherwise stored with the learned item. The pipeline passes
// the detector verdicts for an event as a typed UnitSignal mask (never via
// event tags), and the aggregator records them per destination / exec as
// bounded counters (fixed vocabulary, so the maps can never exceed 12 keys).
//
// UnitObservation.SignalSources says which detectors were ACTIVE for the
// event; the window keeps the intersection (Window.SignalSources) so the
// tier engine can tell "detector saw nothing" from "detector was off". A
// window without the "flags_v1" marker predates L3: every flag is then
// "signal unavailable", never "clean".
type UnitSignal uint32

const (
	UnitSigTLSNoSNI UnitSignal = 1 << iota
	UnitSigCDNFronting
	UnitSigBeacon
	UnitSigIMDSUnexpected
	UnitSigIntelBadIP
	UnitSigRevshell
	UnitSigWebshell
	UnitSigYara
	UnitSigLolbinMedium
	UnitSigLolbinHigh
	UnitSigShmExec
	// UnitSigTLSSNIUnobserved is a per-destination flag: a TLS-port flow
	// whose SNI could not be observed (see tier.FlagTLSSNIUnobserved).
	UnitSigTLSSNIUnobserved
	// UnitSigDNSAttribution is a SOURCE-only bit (never counted as a flag):
	// the event's process generation had its DNS resolution observed through
	// the Phase L2.5 kernel capture (or the event is not an outbound event
	// to a public destination, where the question does not apply), so an
	// egress item without names really was not resolved. Set only through
	// Pipeline.UnitDNSAttribution (wired to dnscapture.Tracker.Observed).
	UnitSigDNSAttribution
	// UnitSigRecorded marks a window recorded with L3 flag extraction.
	UnitSigRecorded UnitSignal = 1 << 31

	unitDestSignals = UnitSigTLSNoSNI | UnitSigCDNFronting | UnitSigBeacon | UnitSigIMDSUnexpected | UnitSigIntelBadIP | UnitSigTLSSNIUnobserved
	unitExecSignals = UnitSigRevshell | UnitSigWebshell | UnitSigYara | UnitSigLolbinMedium | UnitSigLolbinHigh | UnitSigShmExec
	// unitFlaggedReserve: extra item slots beyond the per-window caps for
	// items that carry a flag, so flooding a window with benign items
	// cannot evict the evidence of a flagged one.
	unitFlaggedReserve = 32
)

var unitSignalNames = []struct {
	sig  UnitSignal
	name string
}{
	{UnitSigTLSNoSNI, tier.FlagTLSNoSNI},
	{UnitSigCDNFronting, tier.FlagCDNFronting},
	{UnitSigBeacon, tier.FlagBeacon},
	{UnitSigIMDSUnexpected, tier.FlagIMDSUnexpected},
	{UnitSigIntelBadIP, tier.FlagIntelBadIP},
	{UnitSigRevshell, tier.FlagRevshell},
	{UnitSigWebshell, tier.FlagWebshell},
	{UnitSigYara, tier.FlagYara},
	{UnitSigLolbinMedium, tier.FlagLolbinMedium},
	{UnitSigLolbinHigh, tier.FlagLolbinHigh},
	{UnitSigShmExec, tier.FlagShmExec},
	{UnitSigTLSSNIUnobserved, tier.FlagTLSSNIUnobserved},
	{UnitSigDNSAttribution, tier.SourceDNSAttribution},
	{UnitSigRecorded, tier.SourceFlagsRecorded},
}

// UnitSignalNames lists the names of the set bits (sorted).
func UnitSignalNames(m UnitSignal) []string {
	var out []string
	for _, s := range unitSignalNames {
		if m&s.sig != 0 {
			out = append(out, s.name)
		}
	}
	sort.Strings(out)
	return out
}

// UnitSignalFromNames is the inverse of UnitSignalNames (unknown names are
// ignored).
func UnitSignalFromNames(names []string) UnitSignal {
	var m UnitSignal
	for _, n := range names {
		for _, s := range unitSignalNames {
			if s.name == n {
				m |= s.sig
			}
		}
	}
	return m
}

// addUnitSignals counts each set flag. The vocabulary is fixed, so the map
// is bounded by construction; its bytes are still charged to the budget.
func (a *Aggregator) addUnitSignals(w *Window, m *map[string]uint64, sig UnitSignal) {
	if sig == 0 {
		return
	}
	if *m == nil {
		*m = map[string]uint64{}
	}
	for _, s := range unitSignalNames {
		if sig&s.sig == 0 || s.sig == UnitSigRecorded || s.sig == UnitSigDNSAttribution {
			continue
		}
		if _, ok := (*m)[s.name]; !ok {
			w.reservedBytes += unitReserveCounter
			a.memoryBytes += unitReserveCounter
		}
		(*m)[s.name]++
	}
}

// noteUnitSignalSources keeps the intersection of active detector sources
// across the window's events (configuration is static per daemon run, so
// this normally equals the first event's set).
func noteUnitSignalSources(w *Window, src UnitSignal) {
	src |= UnitSigRecorded
	if !w.signalMaskSet {
		w.signalMask, w.signalMaskSet = src, true
		w.SignalSources = UnitSignalNames(src)
		return
	}
	if next := w.signalMask & src; next != w.signalMask {
		w.signalMask = next
		w.SignalSources = UnitSignalNames(next)
	}
}
