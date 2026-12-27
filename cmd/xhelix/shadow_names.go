package main

import (
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/shadowgate"
)

// Hostname (egress:name:...) judging for the shadow gate: the cage DNS
// refresher records every answer it APPLIED to the kernel into one
// shadowgate.NameHistory, and the shadow service judges named entries against
// it at event time. Both exist only when cage.dns_refresh is on; otherwise the
// shadow gets no source and named entries keep HOLDING the gate (CannotShadow),
// exactly as before.

const shadowNamesFile = "shadow-names.json"

var shadowNames atomic.Pointer[shadowgate.NameHistory]

// configureShadowNames turns the wiring on or off. It must run before the
// shadow service and the cage refresher are built.
func configureShadowNames(enabled bool, stateDir string, log *slog.Logger) {
	configureShadowNamesAt(enabled, stateDir, log, vclockNow()) // virtual clock in test builds, real time in releases
}

func configureShadowNamesAt(enabled bool, stateDir string, log *slog.Logger, now time.Time) {
	if !enabled {
		shadowNames.Store(nil)
		return
	}
	if log == nil {
		log = slog.Default()
	}
	h := &shadowgate.NameHistory{Log: log}
	if stateDir != "" {
		h.Path = filepath.Join(stateDir, shadowNamesFile)
		// A damaged file leaves the history empty: named traffic is judged
		// would-block until fresh answers are recorded (fail closed, loud).
		if err := h.Load(now); err != nil {
			log.Error("shadow name history unreadable: starting empty, named traffic is judged would-block until answers are recorded", "path", h.Path, "err", err)
		}
	}
	shadowNames.Store(h)
}

// shadowNameSource is shadowgate.Config.Names: nil (an untyped nil interface)
// when the wiring is off.
func shadowNameSource() shadowgate.NameAddrSource {
	if h := shadowNames.Load(); h != nil {
		return h
	}
	return nil
}

// cageRefresherOptions is the daemon's fixed part of the refresher options.
func cageRefresherOptions() cagedns.RefresherOptions {
	o := cagedns.RefresherOptions{Policy: cageAllowed, Armed: cageArmedWorkloads, Now: vclockNow}
	if h := shadowNames.Load(); h != nil {
		o.Recorder = h
	}
	return o
}
