package baseline

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultRateCheckpointBytes = 64 << 20
	maxRateCheckpointBytes     = 128 << 20
	rateCheckpointVersion      = 1
	rateRegistryMarkerVersion  = 1
	rateRegistryDomain         = "xhelix.rate-detector.registry.v1\x00"
)

var errRateRegistryCommitAmbiguous = fmt.Errorf("rate registry commit durability is ambiguous")

type rateCalibration struct {
	Alpha                  float64 `json:"alpha"`
	SigmaThreshold         float64 `json:"sigma_threshold"`
	MinHistory             int     `json:"min_history"`
	MinAbsoluteEvents      uint64  `json:"min_absolute_events"`
	SeasonalMinHistory     int     `json:"seasonal_min_history"`
	SeasonalSigmaThreshold float64 `json:"seasonal_sigma_threshold"`
	MinSeasonalDelta       uint64  `json:"min_seasonal_delta"`
	MaxProfiles            int     `json:"max_profiles"`
}

type seasonalRateCheckpoint struct {
	Count uint32  `json:"count"`
	Mean  float64 `json:"mean"`
	VarEW float64 `json:"var_ew"`
}

// Checkpoint DTOs intentionally export every field. Runtime tracker fields
// are private and must never silently serialize as empty JSON objects.
type rateTrackCheckpoint struct {
	Binary             string                      `json:"binary"`
	Count              int                         `json:"count"`
	Mean               float64                     `json:"mean"`
	VarEW              float64                     `json:"var_ew"`
	ReferenceCount     int                         `json:"reference_count"`
	ReferenceMean      float64                     `json:"reference_mean"`
	ReferenceM2        float64                     `json:"reference_m2"`
	ReferenceReady     bool                        `json:"reference_ready"`
	Seasonal           [168]seasonalRateCheckpoint `json:"seasonal"`
	Last               time.Time                   `json:"last"`
	CheckpointRevision uint64                      `json:"checkpoint_revision"`
	AllHist            []uint64                    `json:"all_hist"`
}

type rateProfilePayload struct {
	Version     int                 `json:"version"`
	Calibration rateCalibration     `json:"calibration"`
	ProfileKey  string              `json:"profile_key"`
	Revision    uint64              `json:"revision"`
	Track       rateTrackCheckpoint `json:"track"`
}

type rateProfileCheckpoint struct {
	Payload rateProfilePayload `json:"payload"`
	SHA256  string             `json:"sha256"`
}

type rateRegistryMarker struct {
	Version int    `json:"version"`
	Count   int    `json:"count"`
	Bytes   int    `json:"bytes"`
	Chain   string `json:"chain"`
}

// OpenRateDetector opts a rate detector into durable, single-writer state.
// An empty Path intentionally returns an in-memory detector, preserving the
// legacy behavior of NewRateDetector. Corrupt or incompatible checkpoints
// fail startup; they are never silently replaced with a fresh baseline.
func OpenRateDetector(cfg RateConfig) (*RateDetector, error) {
	d := newRateDetector(cfg)
	if cfg.Path == "" {
		return d, nil
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultRateCheckpointBytes
	}
	if maxBytes < 1024 || maxBytes > maxRateCheckpointBytes || len(cfg.Path) > 4096 || strings.ContainsAny(cfg.Path, "\x00\r\n") {
		return nil, fmt.Errorf("invalid rate checkpoint path or byte limit")
	}
	path := filepath.Clean(cfg.Path)
	if !filepath.IsAbs(path) || path != cfg.Path || path == string(filepath.Separator) {
		return nil, fmt.Errorf("invalid rate checkpoint path")
	}
	if err := ensureEvidenceDirectory(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("rate checkpoint directory custody: %w", err)
	}
	unlock, err := lockDatabaseVolume(path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock rate checkpoint: %w", err)
	}
	d.persistencePath = path
	d.persistenceMaxBytes = maxBytes
	d.persistenceUnlock = unlock
	d.persistenceRegistry = map[string]struct{}{}
	d.persistenceSizes = map[string]int{}
	if d.inventoryErr != nil {
		unlock()
		return nil, fmt.Errorf("rate detector shared inventory unavailable: %w", d.inventoryErr)
	}
	if err := d.loadRateCheckpoints(); err != nil {
		unlock()
		return nil, err
	}
	d.mu.Lock()
	accountErr := d.accountRestoredRateTracks()
	d.mu.Unlock()
	if accountErr != nil {
		unlock()
		return nil, accountErr
	}
	return d, nil
}

func rateCalibrationFor(cfg RateConfig) rateCalibration {
	return rateCalibration{
		Alpha: cfg.Alpha, SigmaThreshold: cfg.SigmaThreshold, MinHistory: cfg.MinHistory,
		MinAbsoluteEvents: cfg.MinAbsoluteEvents, SeasonalMinHistory: cfg.SeasonalMinHistory,
		SeasonalSigmaThreshold: cfg.SeasonalSigmaThreshold, MinSeasonalDelta: cfg.MinSeasonalDelta,
		MaxProfiles: cfg.MaxProfiles,
	}
}

func rateProfileDir(path string) string { return path + ".profiles" }

func rateProfileFilename(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:]) + ".json"
}

func (d *RateDetector) loadRateCheckpoints() error {
	markerPath := d.persistencePath + ".initialized"
	markerRaw, markerErr := readDatabaseVolume(markerPath, 1024)
	if markerErr != nil && !os.IsNotExist(markerErr) {
		return fmt.Errorf("read rate checkpoint marker: %w", markerErr)
	}
	registryRaw, registryErr := readDatabaseVolume(d.persistencePath, d.persistenceMaxBytes)
	profileDir := rateProfileDir(d.persistencePath)
	if os.IsNotExist(markerErr) {
		if registryErr == nil {
			return fmt.Errorf("rate registry exists without its commit marker")
		}
		if !os.IsNotExist(registryErr) {
			return fmt.Errorf("read rate registry: %w", registryErr)
		}
		if _, err := os.Lstat(profileDir); err == nil {
			return fmt.Errorf("rate profile directory exists without commit marker")
		} else if !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	var marker rateRegistryMarker
	markerDecoder := json.NewDecoder(bytes.NewReader(markerRaw))
	markerDecoder.DisallowUnknownFields()
	if err := markerDecoder.Decode(&marker); err != nil {
		return fmt.Errorf("decode rate checkpoint marker: %w", err)
	}
	markerCanonical, err := json.Marshal(marker)
	if err != nil || !bytes.Equal(markerRaw, markerCanonical) {
		return fmt.Errorf("rate checkpoint marker is not canonical")
	}
	if marker.Version != rateRegistryMarkerVersion || marker.Count < 0 || marker.Count > d.cfg.MaxProfiles || marker.Bytes < 0 || marker.Bytes > d.persistenceMaxBytes || marker.Chain == "" {
		return fmt.Errorf("invalid rate checkpoint marker fields")
	}
	genesis := rateRegistryGenesis()
	if marker.Count == 0 && (marker.Bytes != 0 || marker.Chain != genesis) || marker.Count > 0 && (marker.Bytes == 0 || marker.Chain == genesis) {
		return fmt.Errorf("invalid empty/nonempty rate registry marker")
	}
	if os.IsNotExist(registryErr) {
		if marker.Count != 0 || marker.Bytes != 0 {
			return fmt.Errorf("committed rate registry is missing")
		}
		registryRaw = nil
	} else if registryErr != nil {
		return fmt.Errorf("read rate checkpoint registry: %w", registryErr)
	}
	if len(registryRaw) < marker.Bytes {
		return fmt.Errorf("rate registry is shorter than committed marker")
	}
	committedRaw := registryRaw[:marker.Bytes]
	committedKeys, committedHash, err := parseRateRegistry(committedRaw, d.cfg.MaxProfiles)
	if err != nil {
		return err
	}
	if len(committedKeys) != marker.Count || committedHash != marker.Chain {
		return fmt.Errorf("rate registry does not match committed marker")
	}
	if marker.Bytes > 0 && committedRaw[len(committedRaw)-1] != '\n' {
		return fmt.Errorf("committed rate registry ends mid-entry")
	}

	completeEnd := len(registryRaw)
	if completeEnd > 0 && registryRaw[completeEnd-1] != '\n' {
		last := bytes.LastIndexByte(registryRaw, '\n')
		completeEnd = last + 1
	}
	completeRaw := registryRaw[:completeEnd]
	allKeys, chain, err := parseRateRegistry(completeRaw, d.cfg.MaxProfiles)
	if err != nil {
		return err
	}
	if len(allKeys) < marker.Count || !bytes.Equal(completeRaw[:marker.Bytes], committedRaw) {
		return fmt.Errorf("rate registry committed prefix changed")
	}
	d.persistenceInitialized = true
	d.persistenceBytes = len(completeRaw)
	d.persistenceRegistryHash = chain
	d.persistenceRegistryCount = len(allKeys)
	d.persistenceRegistry = make(map[string]struct{}, len(allKeys))
	d.persistenceSizes = make(map[string]int, len(allKeys))
	if len(allKeys) > 0 {
		if err := ensureEvidenceDirectory(profileDir); err != nil {
			return fmt.Errorf("rate profile directory custody: %w", err)
		}
	}
	registeredFiles := make(map[string]struct{}, len(allKeys))
	var revisionSum uint64
	for _, key := range allKeys {
		path := filepath.Join(profileDir, rateProfileFilename(key))
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("registered rate profile checkpoint missing or unsafe")
		}
		remaining := d.persistenceMaxBytes - d.persistenceBytes
		if remaining < 1 {
			return fmt.Errorf("rate checkpoints exceed byte budget")
		}
		raw, err := readDatabaseVolume(path, remaining)
		if err != nil {
			return fmt.Errorf("read rate profile checkpoint: %w", err)
		}
		stored, err := decodeRateProfile(raw)
		if err != nil {
			return err
		}
		if stored.Payload.ProfileKey != key || stored.Payload.Calibration != rateCalibrationFor(d.cfg) || stored.Payload.Version != rateCheckpointVersion || stored.Payload.Revision == 0 || stored.Payload.Track.CheckpointRevision != stored.Payload.Revision || !validRateTrack(stored.Payload.Track, d.cfg) {
			return fmt.Errorf("rate profile checkpoint identity, calibration, or state mismatch")
		}
		if ^uint64(0)-revisionSum < stored.Payload.Revision {
			return fmt.Errorf("rate checkpoint revision total overflow")
		}
		revisionSum += stored.Payload.Revision
		d.tracks[key] = stored.Payload.Track.runtime()
		d.persistenceRegistry[key] = struct{}{}
		d.persistenceSizes[key] = len(raw)
		d.persistenceBytes += len(raw)
		registeredFiles[rateProfileFilename(key)] = struct{}{}
	}
	d.persistenceRevision = revisionSum
	if err := cleanRateOrphans(profileDir, registeredFiles); err != nil {
		return err
	}
	if completeEnd != len(registryRaw) {
		if err := replaceDurable(d.persistencePath, completeRaw); err != nil {
			return fmt.Errorf("truncate incomplete rate registry append: %w", err)
		}
	}
	if marker.Count != len(allKeys) || marker.Bytes != len(completeRaw) || marker.Chain != chain {
		if err := d.writeRateRegistryMarker(rateRegistryMarker{Version: rateRegistryMarkerVersion, Count: len(allKeys), Bytes: len(completeRaw), Chain: chain}); err != nil {
			return fmt.Errorf("advance recovered rate registry marker: %w", err)
		}
	}
	return nil
}

func (d *RateDetector) writeRateRegistryMarker(marker rateRegistryMarker) error {
	raw, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	return replaceDurable(d.persistencePath+".initialized", raw)
}

func parseRateRegistry(raw []byte, maxProfiles int) ([]string, string, error) {
	genesis := rateRegistryGenesis()
	if len(raw) == 0 {
		return nil, genesis, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, "", fmt.Errorf("rate registry parser requires complete lines")
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) > maxProfiles {
		return nil, "", fmt.Errorf("rate checkpoint registry exceeds profile bound")
	}
	keys := make([]string, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	chain := genesis
	for _, line := range lines {
		var key string
		if err := json.Unmarshal(line, &key); err != nil || key == "" || len(key) > 16<<10 {
			return nil, "", fmt.Errorf("invalid rate checkpoint registry entry")
		}
		canonical, err := json.Marshal(key)
		if err != nil || !bytes.Equal(line, canonical) {
			return nil, "", fmt.Errorf("noncanonical rate checkpoint registry entry")
		}
		if _, ok := seen[key]; ok {
			return nil, "", fmt.Errorf("duplicate rate checkpoint registry entry")
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
		chain = rateRegistryNextHash(chain, append(append([]byte(nil), line...), '\n'))
	}
	return keys, chain, nil
}

func rateRegistryGenesis() string {
	sum := sha256.Sum256([]byte(rateRegistryDomain))
	return hex.EncodeToString(sum[:])
}

func rateRegistryNextHash(previous string, line []byte) string {
	prior, _ := hex.DecodeString(previous)
	h := sha256.New()
	_, _ = h.Write(prior)
	_, _ = h.Write(line)
	return hex.EncodeToString(h.Sum(nil))
}

func cleanRateOrphans(dir string, registered map[string]struct{}) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) && len(registered) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	changed := false
	for _, entry := range entries {
		if _, ok := registered[entry.Name()]; ok {
			continue
		}
		if !entry.Type().IsRegular() || len(entry.Name()) != 69 || !strings.HasSuffix(entry.Name(), ".json") {
			return fmt.Errorf("unexpected file in rate profile directory")
		}
		if _, err := hex.DecodeString(strings.TrimSuffix(entry.Name(), ".json")); err != nil {
			return fmt.Errorf("unexpected rate profile filename")
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		return syncCheckpointDir(dir)
	}
	return nil
}

func decodeRateProfile(raw []byte) (rateProfileCheckpoint, error) {
	var checkpoint rateProfileCheckpoint
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&checkpoint); err != nil {
		return checkpoint, fmt.Errorf("decode rate profile checkpoint: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return checkpoint, fmt.Errorf("trailing rate profile checkpoint data")
	}
	canonical, err := json.Marshal(checkpoint)
	if err != nil || !bytes.Equal(raw, canonical) {
		return checkpoint, fmt.Errorf("rate profile checkpoint is not canonical")
	}
	payloadRaw, err := json.Marshal(checkpoint.Payload)
	if err != nil {
		return checkpoint, err
	}
	digest := sha256.Sum256(payloadRaw)
	if checkpoint.SHA256 != hex.EncodeToString(digest[:]) {
		return checkpoint, fmt.Errorf("rate profile checkpoint digest mismatch")
	}
	return checkpoint, nil
}

func validRateTrack(t rateTrackCheckpoint, cfg RateConfig) bool {
	if t.Binary == "" || len(t.Binary) > 8192 || t.Count < 1 || t.ReferenceCount < 1 || t.ReferenceCount > t.Count ||
		t.ReferenceReady != (t.ReferenceCount >= cfg.MinHistory) ||
		len(t.AllHist) == 0 || len(t.AllHist) > 1024 || len(t.AllHist) > t.Count ||
		t.Last.IsZero() || !t.Last.Equal(t.Last.Truncate(time.Hour)) || t.CheckpointRevision == 0 ||
		!validRateFloat(t.Mean) || !validRateFloat(t.VarEW) || t.VarEW < 0 ||
		!validRateFloat(t.ReferenceMean) || !validRateFloat(t.ReferenceM2) || t.ReferenceM2 < 0 {
		return false
	}
	for _, s := range t.Seasonal {
		if s.Count > 1<<30 || !validRateFloat(s.Mean) || !validRateFloat(s.VarEW) || s.VarEW < 0 {
			return false
		}
		if s.Count == 0 && (s.Mean != 0 || s.VarEW != 0) {
			return false
		}
	}
	return true
}

func validRateFloat(x float64) bool { return !math.IsNaN(x) && !math.IsInf(x, 0) }

func (t *rateTrack) checkpoint() rateTrackCheckpoint {
	var out rateTrackCheckpoint
	if t == nil {
		return out
	}
	out.Binary, out.Count, out.Mean, out.VarEW = t.binary, t.count, t.mean, t.varEW
	out.ReferenceCount, out.ReferenceMean, out.ReferenceM2, out.ReferenceReady = t.referenceCount, t.referenceMean, t.referenceM2, t.referenceReady
	out.Last, out.CheckpointRevision = t.last, t.checkpointRevision
	out.AllHist = append([]uint64(nil), t.allHist...)
	for i, s := range t.seasonal {
		out.Seasonal[i] = seasonalRateCheckpoint{Count: s.count, Mean: s.mean, VarEW: s.varEW}
	}
	return out
}

func (t rateTrackCheckpoint) runtime() *rateTrack {
	out := &rateTrack{binary: t.Binary, count: t.Count, mean: t.Mean, varEW: t.VarEW, referenceCount: t.ReferenceCount, referenceMean: t.ReferenceMean, referenceM2: t.ReferenceM2, referenceReady: t.ReferenceReady, last: t.Last, checkpointRevision: t.CheckpointRevision, allHist: append([]uint64(nil), t.AllHist...)}
	for i, s := range t.Seasonal {
		out.seasonal[i] = seasonalRate{count: s.Count, mean: s.Mean, varEW: s.VarEW}
	}
	return out
}

func cloneRateTrack(t *rateTrack) *rateTrack {
	if t == nil {
		return nil
	}
	out := *t
	out.allHist = append([]uint64(nil), t.allHist...)
	return &out
}

func (d *RateDetector) persistMutationLocked(profileKey string, newProfile bool) error {
	if d.persistencePath == "" {
		return nil
	}
	if d.persistenceBlocked != nil || d.persistenceClosed {
		return fmt.Errorf("rate detector persistence is blocked")
	}
	if d.persistenceRevision == ^uint64(0) {
		return fmt.Errorf("rate checkpoint revision exhausted")
	}
	track := d.tracks[profileKey]
	if track == nil {
		return fmt.Errorf("rate checkpoint profile disappeared")
	}
	if newProfile {
		if _, exists := d.persistenceRegistry[profileKey]; exists {
			return fmt.Errorf("rate checkpoint profile already registered")
		}
		if len(d.persistenceRegistry) >= d.cfg.MaxProfiles {
			return fmt.Errorf("rate checkpoint profile limit reached")
		}
	} else if _, exists := d.persistenceRegistry[profileKey]; !exists {
		return fmt.Errorf("rate checkpoint profile is not registered")
	}
	if track.checkpointRevision == ^uint64(0) {
		return fmt.Errorf("rate profile checkpoint revision exhausted")
	}
	nextRevision := track.checkpointRevision + 1
	track.checkpointRevision = nextRevision
	payload := rateProfilePayload{Version: rateCheckpointVersion, Calibration: rateCalibrationFor(d.cfg), ProfileKey: profileKey, Revision: nextRevision, Track: track.checkpoint()}
	payloadRaw, err := json.Marshal(payload)
	if err != nil {
		track.checkpointRevision--
		return err
	}
	digest := sha256.Sum256(payloadRaw)
	raw, err := json.Marshal(rateProfileCheckpoint{Payload: payload, SHA256: hex.EncodeToString(digest[:])})
	if err != nil {
		track.checkpointRevision--
		return err
	}
	oldSize := d.persistenceSizes[profileKey]
	registryLine, err := json.Marshal(profileKey)
	if err != nil {
		track.checkpointRevision--
		return err
	}
	registryDelta := 0
	if newProfile {
		registryDelta = len(registryLine) + 1
	}
	if d.persistenceBytes-oldSize+len(raw)+registryDelta > d.persistenceMaxBytes {
		track.checkpointRevision--
		return fmt.Errorf("rate detector persistent byte budget exceeded")
	}
	if !d.persistenceInitialized {
		if err := d.writeRateRegistryMarker(rateRegistryMarker{Version: rateRegistryMarkerVersion, Chain: rateRegistryGenesis()}); err != nil {
			track.checkpointRevision--
			return fmt.Errorf("write rate checkpoint marker: %w", err)
		}
		d.persistenceInitialized = true
	}
	if err := ensureEvidenceDirectory(rateProfileDir(d.persistencePath)); err != nil {
		track.checkpointRevision--
		return fmt.Errorf("create rate profile directory: %w", err)
	}
	profilePath := filepath.Join(rateProfileDir(d.persistencePath), rateProfileFilename(profileKey))
	writer := d.checkpointWriter
	if writer == nil {
		writer = replaceDurable
	}
	if err := writer(profilePath, raw); err != nil {
		track.checkpointRevision--
		return err
	}
	if newProfile {
		line := append(append([]byte(nil), registryLine...), '\n')
		if _, err := appendRateRegistry(d.persistencePath, line); err != nil {
			if errors.Is(err, errRateRegistryCommitAmbiguous) {
				// The whole line reached the registry file. Its durability may be
				// uncertain, so retain this process's admitted state but freeze
				// further learning; startup will validate whichever state survived.
				chain := rateRegistryNextHash(d.persistenceRegistryHashOrGenesis(), line)
				d.persistenceRegistry[profileKey] = struct{}{}
				d.persistenceRegistryCount++
				d.persistenceRegistryHash = chain
				d.persistenceBytes += registryDelta + len(raw) - oldSize
				d.persistenceSizes[profileKey] = len(raw)
				d.persistenceRevision++
				d.blockPersistenceLocked(err)
				return nil
			}
			track.checkpointRevision--
			return fmt.Errorf("append rate checkpoint registry: %w", err)
		}
		// A synced complete registry line is the new-profile commit point.
		chain := rateRegistryNextHash(d.persistenceRegistryHashOrGenesis(), append(append([]byte(nil), registryLine...), '\n'))
		d.persistenceRegistry[profileKey] = struct{}{}
		d.persistenceRegistryCount++
		d.persistenceRegistryHash = chain
		d.persistenceBytes += registryDelta
	}
	d.persistenceSizes[profileKey] = len(raw)
	d.persistenceBytes += len(raw) - oldSize
	d.persistenceRevision++
	if newProfile {
		registryBytes := d.persistenceBytes - sumProfileSizes(d.persistenceSizes)
		if err := d.writeRateRegistryMarker(rateRegistryMarker{Version: rateRegistryMarkerVersion, Count: d.persistenceRegistryCount, Bytes: registryBytes, Chain: d.persistenceRegistryHash}); err != nil {
			// Registry append committed the profile. Keep its state in memory and
			// freeze future learning; startup can advance this stale marker.
			d.blockPersistenceLocked(fmt.Errorf("refresh rate registry marker: %w", err))
		}
	}
	return nil
}

func (d *RateDetector) persistenceRegistryHashOrGenesis() string {
	if d.persistenceRegistryHash == "" {
		return rateRegistryGenesis()
	}
	return d.persistenceRegistryHash
}

func sumProfileSizes(sizes map[string]int) int {
	total := 0
	for _, size := range sizes {
		total += size
	}
	return total
}

func (d *RateDetector) blockPersistenceLocked(err error) {
	if err == nil {
		return
	}
	d.persistenceErrors++
	d.persistenceBlocked = err
}

// Close releases the exclusive writer lock. It is safe to call repeatedly.
func (d *RateDetector) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.persistencePath == "" {
		return d.persistenceBlocked
	}
	if d.persistenceClosed {
		return d.persistenceBlocked
	}
	d.persistenceClosed = true
	if d.persistenceUnlock != nil {
		d.persistenceUnlock()
		d.persistenceUnlock = nil
	}
	return d.persistenceBlocked
}
