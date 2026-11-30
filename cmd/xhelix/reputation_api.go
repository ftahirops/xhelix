package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/domainrep"
	"github.com/xhelix/xhelix/pkg/localapi"
)

// reputationService is the daemon's Phase L2 reputation engine, set by
// the wiring block in runDaemon. nil = disabled. The pipeline owner
// threads it into pipeline.Pipeline{DomainRep: reputationService.Load()}.
var reputationService atomic.Pointer[domainrep.Service]

// reputationAuditKeys are the config keys consumed by reputationConfigFrom.
var reputationAuditKeys = []string{
	"reputation.enabled", "reputation.cache_dir", "reputation.refresh_interval",
	"reputation.enabled_feeds", "reputation.disabled_feeds", "reputation.feed_urls",
	"reputation.abusech_auth_key", "reputation.rank_list_url", "reputation.rank_top_n",
	"reputation.oracles.enabled", "reputation.oracles.quad9", "reputation.oracles.cloudflare",
	"reputation.oracles.nextdns_profile", "reputation.oracles.nextdns_api_key", "reputation.oracles.nextdns_test_domain",
	"reputation.oracles.spamhaus_dqs_key", "reputation.oracles.cache_ttl", "reputation.oracles.timeout",
	"reputation.oracles.self_test_interval", "reputation.oracles.global_qps", "reputation.oracles.per_oracle_qps",
	"reputation.oracles.queue_size",
}

func reputationConfigFrom(cfg config.Config, log *slog.Logger) domainrep.Config {
	r := cfg.Reputation
	dir := r.CacheDir
	if dir == "" {
		dir = filepath.Join(cfg.Agent.StateDir, "reputation")
	}
	return domainrep.Config{
		CacheDir:        dir,
		RefreshInterval: r.RefreshInterval,
		EnabledFeeds:    r.EnabledFeeds,
		DisabledFeeds:   r.DisabledFeeds,
		FeedURLs:        r.FeedURLs,
		AbuseCHAuthKey:  r.AbuseCHAuthKey,
		RankListURL:     r.RankListURL,
		RankTopN:        r.RankTopN,
		Logger:          log.With("subsystem", "reputation"),
		Oracles: domainrep.OracleConfig{
			Enabled:           r.Oracles.Enabled,
			Quad9:             r.Oracles.Quad9,
			Cloudflare:        r.Oracles.Cloudflare,
			NextDNSProfile:    r.Oracles.NextDNSProfile,
			NextDNSAPIKey:     r.Oracles.NextDNSAPIKey,
			NextDNSTestDomain: r.Oracles.NextDNSTestDomain,
			SpamhausDQSKey:    r.Oracles.SpamhausDQSKey,
			CacheTTL:          r.Oracles.CacheTTL,
			Timeout:           r.Oracles.Timeout,
			SelfTestInterval:  r.Oracles.SelfTestInterval,
			GlobalQPS:         r.Oracles.GlobalQPS,
			PerOracleQPS:      r.Oracles.PerOracleQPS,
			QueueSize:         r.Oracles.QueueSize,
		},
	}
}

// reputationStatusReply is the reputation.status LocalAPI payload.
type reputationStatusReply struct {
	Enabled bool             `json:"enabled"`
	Error   string           `json:"error,omitempty"`
	Status  domainrep.Status `json:"status"`
}

func registerReputationAPI(api *localapi.Server, svc *domainrep.Service, startErr string) {
	if api == nil {
		return
	}
	api.RegisterHandler("reputation.status", func(_ context.Context, _ json.RawMessage) (any, error) {
		return reputationStatusReply{Enabled: svc != nil, Error: startErr, Status: svc.Status()}, nil
	})
	api.RegisterHandler("reputation.check", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if svc == nil {
			return nil, fmt.Errorf("reputation disabled: %s", startErr)
		}
		var req struct {
			Query   string `json:"query"`
			Oracles bool   `json:"oracles"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if req.Query == "" {
			return nil, fmt.Errorf("query is required")
		}
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return svc.Check(c, req.Query, req.Oracles), nil
	})
}
