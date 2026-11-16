package secretrelease

import "context"

// Internal fixed stage names identify a refusal boundary without serializing
// error strings, paths, request bodies, credentials or decrypted data.
func stageConfinementAudit(ctx context.Context, stage string) {
	if a := nativeAuditFrom(ctx); a != nil {
		a.stage(stage)
	}
}
