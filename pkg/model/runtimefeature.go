package model

import (
	"encoding/base64"
	"encoding/json"
)

// RuntimeFeature projects only authenticated, metadata-only operation identity.
// Volume, outcome, SQL, parameters and secret values are not permission keys.
func RuntimeFeature(e Event) (kind, key string, ok bool) {
	if e.Execution == nil || !e.Execution.Authenticated || e.Workload == nil || !e.Workload.Authenticated || e.Tags["kind"] != "runtime_operation" {
		return "", "", false
	}
	var values []string
	switch e.Tags["runtime_operation_kind"] {
	case "database":
		kind = "database"
		values = []string{e.Tags["db_system"], e.Tags["db_name"], e.Tags["db_principal"], e.Tags["db_object"], e.Tags["db_verb"]}
	case "secret":
		kind = "secret"
		values = []string{e.Tags["secret_id"], e.Tags["secret_purpose"], e.Tags["secret_provider"]}
	default:
		return "", "", false
	}
	for _, v := range values {
		if v == "" || len(v) > 512 {
			return "", "", false
		}
	}
	raw, _ := json.Marshal(values)
	return kind, "runtime-" + kind + "-v1:" + base64.RawURLEncoding.EncodeToString(raw), true
}
