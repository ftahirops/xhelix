package model

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

// DatabaseMeasurement is an authenticated adapter assertion, not native audit.
// Known counts can be lower bounds when result consumption was partial.
type DatabaseMeasurement struct {
	System    string `json:"system"`
	Database  string `json:"database"`
	Principal string `json:"principal"`
	Object    string `json:"object"`
	Verb      string `json:"verb"`
	// StatementShape is a redacted normalized-query fingerprint for statistical
	// grouping only. It is intentionally excluded from RuntimeFeature, the
	// approved-permission identity.
	StatementShape string `json:"statement_shape,omitempty"`
	RowsKind       string `json:"rows_kind"`
	// Scope is empty for an adapter-reported object and set only on the
	// detector's derived aggregate. It is never accepted from runtime events.
	Scope                 string `json:"scope,omitempty"`
	Outcome               string `json:"-"`
	ResultState           string `json:"-"`
	Rows, Bytes           uint64 `json:"-"`
	RowsKnown, BytesKnown bool   `json:"-"`
}

func RuntimeDatabaseMeasurement(e Event) (DatabaseMeasurement, string, bool) {
	kind, feature, ok := RuntimeFeature(e)
	if !ok || kind != "database" {
		return DatabaseMeasurement{}, "", false
	}
	outcome := e.Tags["runtime_outcome"]
	if outcome != "success" && outcome != "error" && outcome != "denied" {
		return DatabaseMeasurement{}, "", false
	}
	d := DatabaseMeasurement{System: e.Tags["db_system"], Database: e.Tags["db_name"], Principal: e.Tags["db_principal"], Object: e.Tags["db_object"], Verb: e.Tags["db_verb"], StatementShape: strings.ToLower(e.Tags["db_statement_shape"]), RowsKind: e.Tags["db_rows_kind"], Outcome: outcome, ResultState: e.Tags["db_result_state"]}
	if d.StatementShape != "" {
		if len(d.StatementShape) != 64 {
			return DatabaseMeasurement{}, "", false
		}
		if _, err := hex.DecodeString(d.StatementShape); err != nil {
			return DatabaseMeasurement{}, "", false
		}
	}
	if d.RowsKind != "" && d.RowsKind != "consumed" && d.RowsKind != "affected" {
		return DatabaseMeasurement{}, "", false
	}
	d.RowsKnown = e.Tags["db_rows_known"] == "true"
	d.BytesKnown = e.Tags["db_bytes_known"] == "true"
	var err error
	if d.RowsKnown {
		d.Rows, err = strconv.ParseUint(e.Tags["db_rows"], 10, 64)
		if err != nil || d.RowsKind == "" {
			return DatabaseMeasurement{}, "", false
		}
	}
	if d.BytesKnown {
		d.Bytes, err = strconv.ParseUint(e.Tags["db_bytes"], 10, 64)
		if err != nil {
			return DatabaseMeasurement{}, "", false
		}
	}
	key := feature + "|" + d.RowsKind
	if d.StatementShape != "" {
		key += "|shape:" + d.StatementShape
	}
	return d, key, true
}

// ResourceKey contains only logical DB identity and optional redacted query
// shape; it never contains SQL text, query values, volume, or outcome.
func (d DatabaseMeasurement) ResourceKey() string {
	parts := []string{d.System, d.Database, d.Principal, d.Object, d.Verb}
	if d.StatementShape != "" {
		parts = append(parts, d.StatementShape)
	}
	if d.Scope != "" {
		parts = append(parts, d.Scope)
	}
	raw, _ := json.Marshal(parts)
	return "runtime-database-v1:" + base64.RawURLEncoding.EncodeToString(raw) + "|" + d.RowsKind
}
