// Package ml provides a bounded statistical event-volume detector. It is a
// supporting signal; executable identity and event volume do not establish
// that an application's actions are authorized.
package ml

import (
	"math"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// AnomalyDetector compares the current hour's event count with completed
// hourly buckets. Profiles are keyed by process name and uid, not application
// or request identity. A full history is required before scoring.
type AnomalyDetector struct {
	windowSize int
	threshold  float64
	mu         sync.RWMutex
	profiles   map[profileKey]*profile
	now        func() time.Time
	lastSweep  time.Time
}

type profileKey struct {
	comm string
	uid  uint32
}
type profile struct {
	eventCounts []int // bounded completed-hour counts
	hour        time.Time
	current     int
	excluded    bool
}

func NewDetector(windowSize int, threshold float64) *AnomalyDetector {
	if windowSize < 2 {
		windowSize = 24
	}
	if windowSize > 1024 {
		windowSize = 1024
	}
	if threshold <= 0 || math.IsNaN(threshold) || math.IsInf(threshold, 0) {
		threshold = 3
	}
	return &AnomalyDetector{windowSize: windowSize, threshold: threshold, profiles: map[profileKey]*profile{}, now: time.Now}
}

// Observe scores against prior hours, before admitting the current bucket.
// Local time controls buckets so untrusted event timestamps cannot train or
// advance the model. Quiet hours are represented explicitly on the next event.
func (d *AnomalyDetector) Observe(ev model.Event) bool {
	// Adapter lifecycle reports use the application-scoped hourly detector,
	// whose learning gate requires completed executions. Counting them as
	// process events would mix module/tenant scopes and train partial requests.
	if ev.Sensor == "runtime.adapter" || ev.Execution != nil && ev.Execution.Authenticated {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now().UTC().Truncate(time.Hour)
	// Bound idle profile retention. Do not retain event histories forever.
	if now.After(d.lastSweep) {
		for key, p := range d.profiles {
			if now.Sub(p.hour) > time.Duration(d.windowSize+1)*time.Hour {
				delete(d.profiles, key)
			}
		}
		d.lastSweep = now
	}
	key := profileKey{comm: ev.Comm, uid: ev.UID}
	p := d.profiles[key]
	if p == nil {
		if len(d.profiles) >= 4096 {
			var oldestKey profileKey
			var oldest time.Time
			for k, candidate := range d.profiles {
				if oldest.IsZero() || candidate.hour.Before(oldest) {
					oldestKey, oldest = k, candidate.hour
				}
			}
			delete(d.profiles, oldestKey)
		}
		p = &profile{hour: now}
		d.profiles[key] = p
	}
	if now.After(p.hour) {
		gap := int(now.Sub(p.hour) / time.Hour)
		if gap > d.windowSize {
			gap = d.windowSize
		}
		if !p.excluded {
			p.eventCounts = append(p.eventCounts, p.current)
		}
		if !p.excluded {
			for i := 1; i < gap; i++ {
				p.eventCounts = append(p.eventCounts, 0)
			}
		}
		if len(p.eventCounts) > d.windowSize {
			p.eventCounts = append([]int(nil), p.eventCounts[len(p.eventCounts)-d.windowSize:]...)
		}
		p.hour, p.current, p.excluded = now, 0, false
	}
	p.current++
	abnormal := d.zscore(p) > d.threshold
	p.excluded = p.excluded || abnormal || ev.Tags["learning_exclusion"] != ""
	return abnormal
}

func (d *AnomalyDetector) zscore(p *profile) float64 {
	if p == nil || len(p.eventCounts) < d.windowSize {
		return 0
	}
	mean, stddev := meanStddev(p.eventCounts)
	if stddev < 1 {
		stddev = 1
	}
	// A partial current bucket cannot establish an anomalous rate decrease.
	return math.Max(0, (float64(p.current)-mean)/stddev)
}

// Score returns a supporting score from 0 to 100 for the current bucket.
func (d *AnomalyDetector) Score(comm string, uid uint32) float64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	p := d.profiles[profileKey{comm: comm, uid: uid}]
	if p == nil || !d.now().UTC().Truncate(time.Hour).Equal(p.hour) {
		return 0
	}
	return math.Min(d.zscore(p)/d.threshold*50, 100)
}

func meanStddev(vals []int) (mean, stddev float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	for _, v := range vals {
		mean += float64(v)
	}
	mean /= float64(len(vals))
	for _, v := range vals {
		diff := float64(v) - mean
		stddev += diff * diff
	}
	return mean, math.Sqrt(stddev / float64(len(vals)))
}
