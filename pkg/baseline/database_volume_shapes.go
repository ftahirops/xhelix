package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

const databaseShapeNovelty = "query_shape_novelty"

// databaseShapeReference is a statistical observation reference, not an
// approved database permission. The normalized fingerprint is a hash only;
// query text and values are never retained.
type databaseShapeReference struct {
	ProfileID string                    `json:"profile_id"`
	Binary    string                    `json:"binary"`
	Subject   *Subject                  `json:"subject"`
	Resource  model.DatabaseMeasurement `json:"resource"`
}

func databaseShapeReferenceKey(profile string, resource model.DatabaseMeasurement) string {
	identity := []string{profile, databaseShapeParentKey(resource), resource.StatementShape}
	raw, _ := json.Marshal(identity)
	h := sha256.Sum256(append([]byte("xhelix.database-shape.reference.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

func cloneDatabaseShapeReferences(in map[string]databaseShapeReference) map[string]databaseShapeReference {
	out := make(map[string]databaseShapeReference, len(in))
	for key, ref := range in {
		ref.Subject = cloneSubject(ref.Subject)
		out[key] = ref
	}
	return out
}

func databaseShapeParentKey(resource model.DatabaseMeasurement) string {
	resource.StatementShape = ""
	return resource.ResourceKey()
}

func validDatabaseShapeReference(key string, ref databaseShapeReference) bool {
	_, digestErr := hex.DecodeString(key)
	return len(key) == 64 && digestErr == nil && qualifiedDatabaseSubject(ref.Subject) && ref.Binary != "" && len(ref.Binary) <= 8192 && ref.ProfileID == ProfileKey(&Window{Binary: ref.Binary, Subject: ref.Subject}) && len(ref.ProfileID) <= 16384 && validDatabaseResource(ref.Resource) && ref.Resource.Scope == "" && ref.Resource.StatementShape != "" && key == databaseShapeReferenceKey(ref.ProfileID, ref.Resource)
}

func databaseShapeParentKnown(state databaseVolumeState, profile string, resource model.DatabaseMeasurement) bool {
	parent := databaseShapeParentKey(resource)
	for _, ref := range state.ShapeReferences {
		if ref.ProfileID == profile && databaseShapeParentKey(ref.Resource) == parent {
			return true
		}
	}
	// v1-v3 checkpoints did not have an explicit shape inventory. A retained
	// shape-specific statistical track is valid historical evidence for the
	// exact same reference.
	for _, track := range state.Tracks {
		if track.ProfileID == profile && track.Resource.StatementShape != "" && databaseShapeParentKey(track.Resource) == parent {
			return true
		}
	}
	return false
}

func newDatabaseShapeVerdict(profile, binary string, subject *Subject, resource model.DatabaseMeasurement, hour time.Time) DatabaseVolumeVerdict {
	return DatabaseVolumeVerdict{
		Detection: databaseShapeNovelty,
		ProfileID: profile, Binary: binary, Subject: cloneSubject(subject),
		Resource: resource, Hour: hour.UTC(),
	}
}
