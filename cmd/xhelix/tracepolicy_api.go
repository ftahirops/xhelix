package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/tracepolicy"
)

func registerTracePolicyAPI(api *localapi.Server, store *tracepolicy.Store, storeError string) {
	api.RegisterHandler("trace.policy.status", func(_ context.Context, _ json.RawMessage) (any, error) {
		if store == nil {
			return tracepolicy.RuntimeStatus{LastError: storeError}, nil
		}
		return store.Status(), nil
	})
	api.RegisterHandler("trace.policy.list", func(_ context.Context, _ json.RawMessage) (any, error) {
		if store == nil {
			return []tracepolicy.StoredPolicy{}, nil
		}
		return store.List(), nil
	})
	api.RegisterHandler("trace.policy.install", func(_ context.Context, raw json.RawMessage) (any, error) {
		if store == nil {
			return nil, fmt.Errorf("trace policy store unavailable: %s", storeError)
		}
		var pack tracepolicy.Pack
		if err := json.Unmarshal(raw, &pack); err != nil {
			return nil, fmt.Errorf("decode trace policy pack: %w", err)
		}
		if err := store.Install(pack); err != nil {
			return nil, err
		}
		return store.Status(), nil
	})
	api.RegisterHandler("trace.policy.install_builtin", func(_ context.Context, raw json.RawMessage) (any, error) {
		if store == nil {
			return nil, fmt.Errorf("trace policy store unavailable: %s", storeError)
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		packs, err := tracepolicy.BuiltinPacks()
		if err != nil {
			return nil, err
		}
		for _, pack := range packs {
			if pack.Name == req.Name {
				if err := store.Install(pack); err != nil {
					return nil, err
				}
				return store.Status(), nil
			}
		}
		return nil, fmt.Errorf("built-in trace policy pack %q not found", req.Name)
	})
	api.RegisterHandler("trace.policy.mode", func(_ context.Context, raw json.RawMessage) (any, error) {
		if store == nil {
			return nil, fmt.Errorf("trace policy store unavailable: %s", storeError)
		}
		var req struct {
			Name string           `json:"name"`
			Mode tracepolicy.Mode `json:"mode"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if err := store.SetMode(req.Name, req.Mode); err != nil {
			return nil, err
		}
		return store.Status(), nil
	})
	api.RegisterHandler("trace.policy.enable", func(_ context.Context, raw json.RawMessage) (any, error) {
		return setTracePolicyEnabled(store, storeError, raw, true)
	})
	api.RegisterHandler("trace.policy.disable", func(_ context.Context, raw json.RawMessage) (any, error) {
		return setTracePolicyEnabled(store, storeError, raw, false)
	})
	api.RegisterHandler("trace.policy.delete", func(_ context.Context, raw json.RawMessage) (any, error) {
		if store == nil {
			return nil, fmt.Errorf("trace policy store unavailable: %s", storeError)
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if err := store.Delete(req.Name); err != nil {
			return nil, err
		}
		return store.Status(), nil
	})
	api.RegisterHandler("trace.policy.reload", func(_ context.Context, _ json.RawMessage) (any, error) {
		if store == nil {
			return nil, fmt.Errorf("trace policy store unavailable: %s", storeError)
		}
		if err := store.Reload(); err != nil {
			return store.Status(), err
		}
		return store.Status(), nil
	})
}

func setTracePolicyEnabled(store *tracepolicy.Store, storeError string, raw json.RawMessage, enabled bool) (any, error) {
	if store == nil {
		return nil, fmt.Errorf("trace policy store unavailable: %s", storeError)
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	if err := store.SetEnabled(req.Name, enabled); err != nil {
		return nil, err
	}
	return store.Status(), nil
}
