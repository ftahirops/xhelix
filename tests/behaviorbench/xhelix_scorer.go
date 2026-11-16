package behaviorbench

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
)

const (
	MaxScorerWindowFeatures = 4096
	MaxScorerProfiles       = 4096
)

// XhelixScorerDetector adapts xhelix's production set-diff Scorer to the
// behaviorbench Detector interface. Each observation is one complete hourly
// workload window with one feature. Multiple features in an hour must be
// represented as separate observations only after aggregation; this adapter
// rejects duplicate workload/hour inputs rather than advancing hysteresis
// multiple times for one production window.
//
// The adapter uses legacy unauthenticated baseline subjects because the
// behaviorbench Observation schema carries identity fields but no signed
// workload proof. It is therefore useful for detector regression and replay,
// not for proving authenticated production attribution.
type XhelixScorerDetector struct {
	WarmupHours int

	baselineDir string
	scorer      *baseline.Scorer
	seenHours   map[string]struct{}
	lastTrain   time.Time
	closed      bool
}

func NewXhelixScorerDetector() (*XhelixScorerDetector, error) {
	dir, err := os.MkdirTemp("", "xhelix-behaviorbench-")
	if err != nil {
		return nil, fmt.Errorf("create scorer evidence directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("protect scorer evidence directory: %w", err)
	}
	return &XhelixScorerDetector{baselineDir: dir, WarmupHours: 1, seenHours: make(map[string]struct{})}, nil
}

func (d *XhelixScorerDetector) Train(observations []Observation) error {
	if d == nil || d.baselineDir == "" || d.closed {
		return errors.New("open xhelix scorer detector required")
	}
	if d.scorer != nil {
		return errors.New("xhelix scorer detector can be trained only once")
	}
	if len(observations) == 0 {
		return errors.New("training observations required")
	}
	if len(observations) > MaxTraceSamples {
		return errors.New("training observations exceed sample count budget")
	}
	profiles := make(map[profileIdentity]*baseline.Window)
	for _, observation := range observations {
		if err := validateScorerObservation(observation); err != nil {
			return err
		}
		profile := identityOf(observation)
		window := profiles[profile]
		if window == nil {
			if len(profiles) >= MaxScorerProfiles {
				return errors.New("training workloads exceed scorer profile budget")
			}
			window = &baseline.Window{
				Binary: "behaviorbench",
				Subject: &baseline.Subject{
					Organization:          profile.org,
					Tenant:                profile.tenant,
					Application:           profile.app,
					Version:               profile.version,
					Role:                  profile.role,
					IdentitySource:        "behaviorbench",
					Fidelity:              "unknown",
					AttributionConfidence: "unknown",
				},
				Hour:   observation.At.UTC().Truncate(time.Hour),
				Events: 1,
				Peers:  map[string]uint64{}, Children: map[string]uint64{},
				FileWrites: map[string]uint64{}, Syscalls: map[string]uint64{},
			}
			profiles[profile] = window
		}
		if observation.At.UTC().Truncate(time.Hour).After(window.Hour) {
			window.Hour = observation.At.UTC().Truncate(time.Hour)
		}
		if err := addObservationFeature(window, observation.Feature); err != nil {
			return err
		}
		if observation.At.After(d.lastTrain) {
			d.lastTrain = observation.At
		}
	}

	profilesSorted := make([]*baseline.Window, 0, len(profiles))
	for _, window := range profiles {
		profilesSorted = append(profilesSorted, window)
	}
	sort.Slice(profilesSorted, func(i, j int) bool {
		if profilesSorted[i].Hour.Equal(profilesSorted[j].Hour) {
			return baseline.ProfileKey(profilesSorted[i]) < baseline.ProfileKey(profilesSorted[j])
		}
		return profilesSorted[i].Hour.Before(profilesSorted[j].Hour)
	})
	store, err := baseline.NewStore(d.baselineDir, nil)
	if err != nil {
		return fmt.Errorf("create scorer baseline store: %w", err)
	}
	store.WriteSync(profilesSorted)
	store.Stop()
	if stats := store.Stats(); stats.WriteErr > 0 || stats.Written != uint64(len(profilesSorted)) {
		return fmt.Errorf("persist scorer baseline: wrote %d/%d windows, errors=%d", stats.Written, len(profilesSorted), stats.WriteErr)
	}
	warmup := d.WarmupHours
	if warmup < 1 {
		warmup = 1
	}
	d.scorer = baseline.NewScorer(baseline.ScorerConfig{
		BaselineDir:       d.baselineDir,
		LookbackDays:      36500,
		WarmupHours:       warmup,
		HysteresisN:       2,
		MinFeatureClasses: 1,
	})
	if _, err := d.scorer.LoadBaseline(d.lastTrain.Add(48 * time.Hour)); err != nil {
		return fmt.Errorf("load xhelix scorer baseline: %w", err)
	}
	return nil
}

func (d *XhelixScorerDetector) Detect(observation Observation) (bool, error) {
	if d == nil || d.scorer == nil || d.closed {
		return false, errors.New("trained xhelix scorer detector required")
	}
	if err := validateScorerObservation(observation); err != nil {
		return false, err
	}
	profile := identityOf(observation)
	hour := observation.At.UTC().Truncate(time.Hour)
	key := profile.key() + "\x00" + hour.Format(time.RFC3339)
	if _, exists := d.seenHours[key]; exists {
		return false, errors.New("xhelix scorer adapter requires one aggregated observation per workload/hour")
	}
	if len(d.seenHours) >= MaxTraceSamples {
		return false, errors.New("xhelix scorer detector exceeds sample count budget")
	}
	d.seenHours[key] = struct{}{}
	if !hour.After(d.lastTrain.UTC().Truncate(time.Hour)) {
		return false, errors.New("test window must follow all training windows")
	}
	window := &baseline.Window{
		Binary: "behaviorbench",
		Subject: &baseline.Subject{
			Organization:          profile.org,
			Tenant:                profile.tenant,
			Application:           profile.app,
			Version:               profile.version,
			Role:                  profile.role,
			IdentitySource:        "behaviorbench",
			Fidelity:              "unknown",
			AttributionConfidence: "unknown",
		},
		Hour:   hour,
		Events: 1,
		Peers:  map[string]uint64{}, Children: map[string]uint64{},
		FileWrites: map[string]uint64{}, Syscalls: map[string]uint64{},
	}
	if err := addObservationFeature(window, observation.Feature); err != nil {
		return false, err
	}
	verdict := d.scorer.Score(window, observation.At)
	return verdict != nil && (len(verdict.NewEndpoints)+len(verdict.NewChildren)+len(verdict.NewFileWrites)+len(verdict.NewSyscalls) > 0), nil
}

func (d *XhelixScorerDetector) Close() error {
	if d == nil || d.closed {
		return nil
	}
	d.closed = true
	return os.RemoveAll(d.baselineDir)
}

type profileIdentity struct {
	org, tenant, app, version, role string
}

func identityOf(observation Observation) profileIdentity {
	return profileIdentity{org: observation.Org, tenant: observation.Tenant, app: observation.App, version: observation.Version, role: observation.Role}
}

func validateScorerObservation(observation Observation) error {
	if observation.At.IsZero() || observation.Org == "" || observation.Tenant == "" || observation.App == "" || observation.Version == "" || observation.Role == "" || observation.Feature == "" {
		return errors.New("scorer observation identity, feature, and timestamp are required")
	}
	if len(observation.Org)+len(observation.Tenant)+len(observation.App)+len(observation.Version)+len(observation.Role)+len(observation.Feature) > 8192 {
		return errors.New("scorer observation exceeds size budget")
	}
	for _, value := range []string{observation.Org, observation.Tenant, observation.App, observation.Version, observation.Role, observation.Feature} {
		if strings.ContainsAny(value, "\x00\r\n") {
			return errors.New("scorer observation contains a forbidden control character")
		}
	}
	return nil
}

func (p profileIdentity) key() string {
	return strings.Join([]string{p.org, p.tenant, p.app, p.version, p.role}, "\x00")
}

func addObservationFeature(window *baseline.Window, feature string) error {
	if len(feature) > 8192 || strings.ContainsAny(feature, "\x00\r\n") {
		return errors.New("xhelix scorer feature exceeds size or character constraints")
	}
	class, value, ok := strings.Cut(feature, "=")
	if !ok || value == "" {
		return fmt.Errorf("xhelix scorer feature must use class=value syntax: %q", feature)
	}
	switch class {
	case "peer":
		if _, exists := window.Peers[value]; !exists && len(window.Peers) >= MaxScorerWindowFeatures {
			return errors.New("peer features exceed scorer window budget")
		}
		window.Peers[value]++
	case "child":
		if _, exists := window.Children[value]; !exists && len(window.Children) >= MaxScorerWindowFeatures {
			return errors.New("child features exceed scorer window budget")
		}
		window.Children[value]++
	case "file_write":
		if _, exists := window.FileWrites[value]; !exists && len(window.FileWrites) >= MaxScorerWindowFeatures {
			return errors.New("file-write features exceed scorer window budget")
		}
		window.FileWrites[value]++
	case "syscall":
		if _, exists := window.Syscalls[value]; !exists && len(window.Syscalls) >= MaxScorerWindowFeatures {
			return errors.New("syscall features exceed scorer window budget")
		}
		window.Syscalls[value]++
	default:
		return fmt.Errorf("unsupported xhelix scorer feature class %q", class)
	}
	return nil
}

var _ Detector = (*XhelixScorerDetector)(nil)
