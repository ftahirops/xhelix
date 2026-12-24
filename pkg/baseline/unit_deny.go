package baseline

import (
	"strconv"
	"strings"
)

// DenyJudge tells the learner which destinations the workload cage only ever
// denied (pkg/cagedeny.Ledger). A denied connect() still leaves an ordinary
// net_connect event in the kernel sensor, so without this a compromised
// workload's blocked attempts would be learned as its normal behaviour and a
// reviewer could be asked to approve attacker traffic into the policy.
//
// "Only denied" means at least one attempt was denied and none succeeded: a
// destination with any allowed attempt is real behaviour and is learned, and
// one that is allowed after a policy change is learned again from then on.
type DenyJudge interface {
	DeniedOnly(workload, ip string, port uint16) bool
	DeniedBindOnly(workload string, port uint16) bool
}

// pruneDenied removes, from a unit window about to be flushed, every
// destination and listen port the cage only denied, and records how many
// attempts were removed in DeniedNotLearned (so the operator can still see
// that the workload tried). It runs at flush rather than per event: the
// kernel verdict is read by polling and can lag the event by a poll interval,
// but a window flushes at least an hour after its last event.
//
// Without a judge (observe mode, no cage armed) nothing changes.
func (a *Aggregator) pruneDenied(w *Window) {
	if !a.cfg.UnitLearning || a.cfg.DenyJudge == nil || !strings.HasPrefix(w.Binary, WorkloadKeyPrefix) {
		return
	}
	judge := a.cfg.DenyJudge()
	if judge == nil {
		return
	}
	name := strings.TrimPrefix(w.Binary, WorkloadKeyPrefix)
	note := func(key string, n uint64) {
		if w.DeniedNotLearned == nil {
			w.DeniedNotLearned = map[string]uint64{}
		}
		if n == 0 {
			n = 1
		}
		w.DeniedNotLearned[key] += n
	}
	var dropped []*NetOutStat
	for key, d := range w.NetOut {
		if judge.DeniedOnly(name, d.IP, d.Port) {
			note(key, d.Connects+d.ConnectSyscalls)
			dropped = append(dropped, d)
			delete(w.NetOut, key)
		}
	}
	// The cohort endpoint keys are /16 buckets: drop one only when no kept
	// destination falls in the same bucket.
	for _, d := range dropped {
		ek := EndpointKey(d.IP, strconv.Itoa(int(d.Port)))
		if ek == "" {
			continue
		}
		shared := false
		for _, k := range w.NetOut {
			if EndpointKey(k.IP, strconv.Itoa(int(k.Port))) == ek {
				shared = true
				break
			}
		}
		if !shared {
			delete(w.Endpoints, ek)
		}
	}
	for key := range w.ListenPorts {
		i := strings.LastIndexByte(key, ':')
		if i < 0 {
			continue
		}
		port, err := strconv.ParseUint(key[i+1:], 10, 16)
		if err == nil && judge.DeniedBindOnly(name, uint16(port)) {
			note("bind|"+key[i+1:], w.ListenPorts[key])
			delete(w.ListenPorts, key)
		}
	}
}
