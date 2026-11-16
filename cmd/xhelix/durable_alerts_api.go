package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func registerDurableAlertsAPI(server *localapi.Server, inbox *alert.DurableJournal) {
	server.RegisterHandler("alerts.durable", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if inbox == nil {
			return map[string]any{"enabled": false}, nil
		}
		req := struct {
			Limit int `json:"limit"`
		}{Limit: 100}
		if len(raw) > 0 && string(raw) != "null" {
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
		}
		if req.Limit < 1 || req.Limit > 100 {
			return nil, fmt.Errorf("limit must be 1..100")
		}
		records, err := inbox.Recent(ctx, req.Limit)
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": true, "stats": inbox.Stats(), "records": records}, nil
	})
}
