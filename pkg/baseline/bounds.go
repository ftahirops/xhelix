package baseline

import "time"

// Accounting conservatively budgets key bytes plus per-entry/map overhead.
// It is an admission budget, not a measurement of Go's total heap use.
func (a *Aggregator) getWindow(binary string, subject *Subject, hour time.Time) *Window {
	w, ok := a.lookupOrCreateWindow(binary, subject, hour)
	if !ok {
		a.droppedEvents++
	}
	return w
}

// lookupOrCreateWindow is getWindow without the global dropped-events
// accounting, so unit learning can account capacity loss per unit.
func (a *Aggregator) lookupOrCreateWindow(binary string, subject *Subject, hour time.Time) (*Window, bool) {
	size := len(binary)
	if subject != nil {
		size += len(subject.Application) + len(subject.Tenant) + len(subject.Version) + len(subject.Phase) + len(subject.Workflow) + len(subject.IdentitySource)
	}
	if size > 8192 {
		return nil, false
	}
	id := ProfileKey(&Window{Binary: binary, Subject: subject})
	k := key{binary: id, hour: hour.Unix()}
	if w := a.tracks[k]; w != nil {
		return w, true
	}
	reserve := uint64(1024 + size + len(id))
	if len(a.tracks)+len(a.flushQ) >= a.cfg.MaxWindows || a.memoryBytes+reserve > uint64(a.cfg.MaxBytes) {
		return nil, false
	}
	w := newWindow(binary, hour)
	a.runtimeNextID++
	w.runtimeID = a.runtimeNextID
	w.Subject = cloneSubject(subject)
	w.reservedBytes = reserve
	a.memoryBytes += reserve
	a.tracks[k] = w
	return w, true
}

func (a *Aggregator) lostFeature(w *Window) {
	w.Incomplete = true
	w.DroppedKeys++
	a.noteFeatureDrop(w)
}

// maxDropProfiles bounds the per-profile loss map; further profiles share
// "(other)".
const maxDropProfiles = 256

// noteFeatureDrop counts one lost feature globally and against the window's
// profile (caller holds a.mu).
func (a *Aggregator) noteFeatureDrop(w *Window) {
	a.droppedFeatures++
	if a.droppedByProfile == nil {
		a.droppedByProfile = map[string]uint64{}
	}
	id := w.Binary
	if _, ok := a.droppedByProfile[id]; !ok && len(a.droppedByProfile) >= maxDropProfiles {
		id = "(other)"
	}
	a.droppedByProfile[id]++
}

func (a *Aggregator) increment(w *Window, values map[string]uint64, value string) {
	a.observedFeatures++
	if _, exists := values[value]; exists {
		values[value]++
		return
	}
	reserve := uint64(128 + len(value))
	if len(value) > 4096 || len(values) >= a.cfg.MaxKeysPerWindow || a.memoryBytes+reserve > uint64(a.cfg.MaxBytes) {
		a.lostFeature(w)
		return
	}
	values[value] = 1
	w.reservedBytes += reserve
	a.memoryBytes += reserve
}

func (a *Aggregator) incrementUID(w *Window, uid uint32) {
	a.observedFeatures++
	if _, exists := w.UIDs[uid]; exists {
		w.UIDs[uid]++
		return
	}
	if len(w.UIDs) >= a.cfg.MaxKeysPerWindow || a.memoryBytes+128 > uint64(a.cfg.MaxBytes) {
		a.lostFeature(w)
		return
	}
	w.UIDs[uid] = 1
	w.reservedBytes += 128
	a.memoryBytes += 128
}

func (a *Aggregator) release(w *Window) {
	if w.reservedBytes > a.memoryBytes {
		a.memoryBytes = 0
	} else {
		a.memoryBytes -= w.reservedBytes
	}
	w.reservedBytes = 0
}
