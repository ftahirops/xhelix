package secretrelease

import (
	"fmt"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func validateConfinementSupervisors(e *ConfinementLaunchEvidenceV2, app workloadidentity.ProcessRef) error {
	if e == nil {
		return fmt.Errorf("measured supervisors required")
	}
	for _, p := range []workloadidentity.ProcessRef{e.ParentProcess, e.WatchdogProcess} {
		if p.PID <= 1 || p.PID > 1<<31-1 || p.StartBootNS == 0 || p.CgroupID == 0 || p.PID == app.PID || p.CgroupID == app.CgroupID {
			return fmt.Errorf("distinct protected supervisors outside application group required")
		}
	}
	if e.ParentProcess.PID == e.WatchdogProcess.PID || e.ParentStartTicks == 0 || e.WatchdogStartTicks == 0 || e.WatchdogExeInode == 0 {
		return fmt.Errorf("exact supervisor lifetime and watchdog executable required")
	}
	return nil
}
