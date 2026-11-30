package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/bpflsm"
)

func TestBPFLSMUnavailableStatusExplainsDisabledAndActivationFailure(t *testing.T) {
	probe := func() (bool, error) { return false, nil }
	status := currentBPFLSMStatus(nil, bpflsm.ModeOff, "", probe)
	if status.Mode != "off" || status.DesiredMode != "off" || !strings.Contains(status.Exec.Reason, "disabled by configuration") {
		t.Fatalf("off status unclear: %+v", status)
	}
	status = currentBPFLSMStatus(nil, bpflsm.ModeEnforce, "", probe)
	if status.Mode != "unavailable" || status.DesiredMode != "enforce" || !strings.Contains(status.SocketConnect.Reason, "not active") {
		t.Fatalf("disabled kernel reported active: %+v", status)
	}
	status = currentBPFLSMStatus(nil, bpflsm.ModeEnforce, "attach denied", func() (bool, error) { return false, errors.New("securityfs unavailable") })
	if status.Mode != "unavailable" || !strings.Contains(status.Reason, "attach denied") {
		t.Fatalf("activation failure hidden: %+v", status)
	}
}
