package baseline

import "strings"

// LearningAdmission is the pipeline's final, typed decision about whether an
// event may contribute to a baseline. Workflow learnability tags describe
// workflow provenance and are deliberately not consulted here.
type LearningAdmission struct {
	Allowed bool
	Reason  string
}

const maxAdmissionReasonBytes = 256

func admissionReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if len(reason) > maxAdmissionReasonBytes {
		reason = reason[:maxAdmissionReasonBytes]
	}
	return reason
}
