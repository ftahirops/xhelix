package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/chain"
	"github.com/xhelix/xhelix/pkg/chainmirror"
	"github.com/xhelix/xhelix/pkg/model"
)

func anchorBehaviorApproval(ctx context.Context, chainLog *chain.Chain, pusher *chainmirror.Pusher, mirrorReady bool, hostID, candidateHash, actor, reason, authorizationSignature string) (baseline.RemoteApprovalAnchor, error) {
	return anchorBehaviorApprovalForTarget(ctx, chainLog, pusher, mirrorReady, hostID, behaviorApprovalTarget(), candidateHash, actor, reason, authorizationSignature)
}

func anchorBehaviorApprovalForTarget(ctx context.Context, chainLog *chain.Chain, pusher *chainmirror.Pusher, mirrorReady bool, hostID, target, candidateHash, actor, reason, authorizationSignature string) (baseline.RemoteApprovalAnchor, error) {
	if ctx == nil || chainLog == nil || pusher == nil || pusher.Disabled() || !mirrorReady || hostID == "" || candidateHash == "" || actor == "" || reason == "" {
		return baseline.RemoteApprovalAnchor{}, errors.New("durable local chain and ready off-host mirror are required")
	}
	if stats := pusher.Stats(); stats.WarningGaps != 0 || stats.Dropped != 0 {
		return baseline.RemoteApprovalAnchor{}, fmt.Errorf("off-host mirror continuity is not clean: warning_gaps=%d dropped=%d", stats.WarningGaps, stats.Dropped)
	}
	if len(candidateHash) != 64 || len(actor) > 256 || len(reason) > 4096 || len(authorizationSignature) > 1024 || strings.TrimSpace(reason) != reason || strings.ContainsAny(reason, "\x00\r\n") {
		return baseline.RemoteApprovalAnchor{}, errors.New("invalid behavior approval anchor fields")
	}
	if _, err := hex.DecodeString(candidateHash); err != nil {
		return baseline.RemoteApprovalAnchor{}, errors.New("candidate hash must be canonical SHA-256 hex")
	}
	if target == "" {
		return baseline.RemoteApprovalAnchor{}, errors.New("approval target identity unavailable")
	}
	if err := ctx.Err(); err != nil {
		return baseline.RemoteApprovalAnchor{}, err
	}
	signatureDigest := ""
	if authorizationSignature != "" {
		sum := sha256.Sum256([]byte(authorizationSignature))
		signatureDigest = hex.EncodeToString(sum[:])
	}
	event := model.NewEvent("behavior.approval.prepare", model.SeverityNotice)
	event.Tags["candidate_hash"] = candidateHash
	event.Tags["actor"] = actor
	event.Tags["reason"] = reason
	event.Tags["target"] = target
	event.Tags["authorization_signature_sha256"] = signatureDigest
	finalized, err := chainLog.AddAndFinalize(event)
	if err != nil {
		return baseline.RemoteApprovalAnchor{}, fmt.Errorf("persist approval prepare event: %w", err)
	}
	manifest, err := mirrorManifest(finalized, hostID)
	if err != nil {
		return baseline.RemoteApprovalAnchor{}, fmt.Errorf("build approval chain manifest: %w", err)
	}
	// The configured OnFinalized callback has already admitted this exact
	// manifest to the durable outbox and sender.
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	receipt, err := pusher.WaitForReceipt(waitCtx, manifest.Sequence, manifest.HashHex)
	if err != nil {
		return baseline.RemoteApprovalAnchor{}, fmt.Errorf("wait for exact mirror receipt: %w", err)
	}
	if receipt.WarningGap != 0 {
		return baseline.RemoteApprovalAnchor{}, fmt.Errorf("mirror receipt reports sequence gap %d", receipt.WarningGap)
	}
	if stats := pusher.Stats(); stats.WarningGaps != 0 || stats.Dropped != 0 {
		return baseline.RemoteApprovalAnchor{}, fmt.Errorf("off-host mirror continuity degraded during approval: warning_gaps=%d dropped=%d", stats.WarningGaps, stats.Dropped)
	}
	return baseline.RemoteApprovalAnchor{Version: 1, HostID: hostID, Sequence: receipt.Sequence, TailHashHex: receipt.TailHashHex, StoredAt: receipt.StoredAt, WarningGap: receipt.WarningGap}, nil
}
