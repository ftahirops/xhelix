package baseline

import (
	"fmt"

	"github.com/xhelix/xhelix/pkg/budget"
)

const (
	rateProfilesResource = "baseline.rate.profiles"
	rateProfilesLimit    = uint64(8192)
	rateTrackBaseBytes   = int64(16 << 10) // fixed seasonal model + full 1,024 sample history capacity + map/struct overhead
)

func (d *RateDetector) initRateInventory() error {
	if d.inventory == nil {
		return nil
	}
	if err := ensureScorerInventoryCeiling(d.inventory, budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes); err != nil {
		return err
	}
	return ensureScorerInventoryCeiling(d.inventory, rateProfilesResource, "profiles", rateProfilesLimit)
}

func rateTrackInventoryBytes(profileKey string, track *rateTrack) int64 {
	var bytes = rateTrackBaseBytes + int64(len(profileKey))
	if track != nil {
		bytes += int64(len(track.binary))
	}
	return bytes
}

func (d *RateDetector) adjustRateInventoryLocked(byteDelta int64, profileDelta int64) error {
	if d.inventoryErr != nil {
		return fmt.Errorf("rate detector inventory fail-closed: %w", d.inventoryErr)
	}
	if d.inventory == nil {
		return nil
	}
	nextBytes := d.inventoryBytes + byteDelta
	nextProfiles := int64(d.inventoryProfiles) + profileDelta
	if nextBytes < 0 || nextProfiles < 0 {
		d.inventoryErr = fmt.Errorf("rate detector inventory accounting underflow")
		return d.inventoryErr
	}
	oldAmounts := rateInventoryAmounts(d.inventoryBytes, d.inventoryProfiles)
	newAmounts := rateInventoryAmounts(nextBytes, uint64(nextProfiles))
	if len(oldAmounts)+len(newAmounts) > 0 {
		if err := d.inventory.Adjust(oldAmounts, newAmounts); err != nil {
			d.inventoryErr = fmt.Errorf("rate detector shared inventory admission failed: %w", err)
			return d.inventoryErr
		}
	}
	d.inventoryBytes, d.inventoryProfiles = nextBytes, uint64(nextProfiles)
	return nil
}

func rateInventoryAmounts(bytes int64, profiles uint64) map[string]uint64 {
	a := make(map[string]uint64, 2)
	if bytes > 0 {
		a[budget.EngineEstimatedBytesResource] = uint64(bytes)
	}
	if profiles > 0 {
		a[rateProfilesResource] = profiles
	}
	return a
}

func (d *RateDetector) accountRestoredRateTracks() error {
	var bytes int64
	var profiles uint64
	for key, track := range d.tracks {
		bytes += rateTrackInventoryBytes(key, track)
		profiles++
	}
	if bytes == 0 && profiles == 0 {
		return nil
	}
	if err := d.adjustRateInventoryLocked(bytes, int64(profiles)); err != nil {
		return fmt.Errorf("account restored rate expectations: %w", err)
	}
	return nil
}
