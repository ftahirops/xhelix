package main

import (
	"encoding/hex"
	"errors"
	"math"

	"github.com/xhelix/xhelix/pkg/chain"
	"github.com/xhelix/xhelix/pkg/chainmirror"
	"github.com/xhelix/xhelix/pkg/configaudit"
)

func witnessChainConfig(a *configaudit.Audit) {
	for key, consumer := range map[string]string{
		"chain.enabled":                   "forensics-chain",
		"chain.dir":                       "forensics-chain",
		"chain.key_path":                  "forensics-chain",
		"chain.max_batches":               "forensics-chain-rotation",
		"chain.mirror.url":                "chain-mirror-client",
		"chain.mirror.host_id":            "chain-mirror-client",
		"chain.mirror.client_cert":        "chain-mirror-client",
		"chain.mirror.client_key":         "chain-mirror-client",
		"chain.mirror.ca_bundle":          "chain-mirror-client",
		"chain.mirror.timeout":            "chain-mirror-client",
		"chain.mirror.max_queue":          "chain-mirror-client",
		"chain.mirror.max_in_flight":      "chain-mirror-client",
		"chain.mirror.max_outbox_entries": "chain-mirror-durable-outbox",
		"chain.mirror.max_outbox_bytes":   "chain-mirror-durable-outbox",
	} {
		a.Witness(key, consumer)
	}
}

// mirrorManifest binds the operator's stable HostID to metadata from a batch
// that chain finalization has already persisted. The receiver still needs an
// independently pinned key and durable sequence/predecessor policy.
func mirrorManifest(batch chain.FinalizedBatch, hostID string) (chainmirror.Manifest, error) {
	if hostID == "" || batch.Header.BatchID == math.MaxUint64 || len(batch.PublicKey) != 32 || batch.Header.EventCount == 0 || batch.FinalizedAt.IsZero() {
		return chainmirror.Manifest{}, errors.New("incomplete finalized chain batch or mirror host identity")
	}
	return chainmirror.Manifest{
		Version:      2,
		HostID:       hostID,
		Sequence:     batch.Header.BatchID + 1,
		BatchID:      batch.Header.BatchID,
		EventCount:   batch.Header.EventCount,
		StartTime:    batch.Header.StartTime,
		EndTime:      batch.Header.EndTime,
		PrevHashHex:  hex.EncodeToString(batch.Header.PrevHash[:]),
		BodyHashHex:  hex.EncodeToString(batch.Header.BodyHash[:]),
		HashHex:      hex.EncodeToString(batch.Hash[:]),
		HostKeyIDHex: hex.EncodeToString(batch.Header.HostKeyID[:]),
		SignatureHex: hex.EncodeToString(batch.Header.Signature[:]),
		PubKeyHex:    hex.EncodeToString(batch.PublicKey),
		FlushedAt:    batch.FinalizedAt,
	}, nil
}
