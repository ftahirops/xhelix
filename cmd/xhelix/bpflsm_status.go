package main

import (
	"fmt"

	"github.com/xhelix/xhelix/pkg/bpflsm"
)

func currentBPFLSMStatus(loader *bpflsm.Loader, desired bpflsm.Mode, loadError string, probe func() (bool, error)) bpflsm.Status {
	if loader != nil {
		status := loader.Status()
		status.DesiredMode = desired.String()
		return status
	}
	reason := "disabled by configuration"
	actualMode := bpflsm.ModeOff.String()
	if desired != bpflsm.ModeOff {
		actualMode = "unavailable"
		switch {
		case loadError != "":
			reason = "activation failed: " + loadError
		default:
			active, err := probe()
			if err != nil {
				reason = fmt.Sprintf("BPF-LSM availability could not be probed: %v", err)
			} else if !active {
				reason = "BPF-LSM is not active in the kernel LSM chain"
			} else {
				reason = "BPF-LSM activation did not produce a loader"
			}
		}
	}
	return bpflsm.Status{Mode: actualMode, DesiredMode: desired.String(), Reason: reason, Exec: bpflsm.HookStatus{Reason: reason}, SocketConnect: bpflsm.HookStatus{Reason: reason}}
}
