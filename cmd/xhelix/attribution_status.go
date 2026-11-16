package main

import (
	"context"
	"encoding/json"

	"github.com/xhelix/xhelix/pkg/autobaseline"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

// Exposes exclusion counts without pretending they measure sensor coverage.
func registerLearningAttributionAPI(server *localapi.Server, agg *baseline.Aggregator, legacy *autobaseline.Manager, identityEnabled bool) {
	server.RegisterHandler("behavior.learning", func(context.Context, json.RawMessage) (any, error) {
		result := map[string]any{"authenticated_attribution_required": true, "identity_configured": identityEnabled, "aggregation_enabled": agg != nil, "legacy_familiarity_authorized": false}
		if agg != nil {
			result["aggregation"] = agg.Stats()
		}
		if legacy != nil {
			result["legacy_mode"] = legacy.Mode()
		}
		return result, nil
	})
}
