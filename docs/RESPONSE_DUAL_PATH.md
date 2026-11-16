# Response dual-path contract

Status: both paths exist; legacy policy remains authoritative by default and the planner defaults to shadow. Updated 2026-11-14.

`Engine.OnAlert(alert)` selects a rule policy bitmask. `Executor.Execute(plan, alert)` consumes an explicit action plan. Available actions use the same `Engine.do*` backends. The daemon gates planner execution with `takeover.active`; these changes do not enable it or deploy anything.

## Supported mappings and outcomes

| Plan field | Legacy bit | Backend/outcome |
| --- | --- | --- |
| Snapshot | ActionSnapshot | doSnapshot |
| Memscan | ActionMemScan | doMemScan |
| SuspendProcess | ActionQuarantine | doQuarantine, one PID suspension |
| IsolateCgroup | None | Deferred: workload isolation backend unavailable |
| BanRemoteIP | ActionNetBan | doNetBan; reads attributed source IP |
| IsolateHost | ActionHostQuarantine | doHostQuarantine |
| RemediateFile | ActionRemediate | doRemediate |
| LockLocalUser | ActionLockUser | doLockUser |
| KillProcess | ActionKill | doKill, only after successful snapshot in this dispatch |
| Delay, RequireStepUp, Tarpit | None | Deferred: unsupported |
| Webhook, when configured | ActionWebhook | doWebhook |

Backend errors reach the planner result. `Ran` means the backend reported success, `Failed` retains action/error, and `Deferred` names unavailable or gated actions. This does not independently verify kernel or application effects. `Result.Tier` remains requested intent. Planner wiring no longer records requested containment as achieved; the action state log remains unchanged until scoped effect receipts are implemented. This also means the current action log cannot yet serve as a durable incident restriction.

The canonical executor order is snapshot, memscan, soft controls, process suspension, cgroup isolation, IP ban, tarpit, host isolation, file remediation, user lock, process kill, webhook. The legacy walk orders some later effects differently. Snapshot failure prevents kill in both paths; suspension can still occur after a failed snapshot as a reversible containment attempt.

## Safety gates

Both paths honor the panic switch, monitor mode (with explicit per-rule promotion), and baseline observation mode. Familiar behavior can gate response only for explicitly eligible rules. Built-in hard rules and every alert declared class 1 bypass familiarity suppression. Observation mode continues to suppress effects while recording activity.

The executor validates plan structure, rejects conflicting rule provenance and expired plans, and checks cancellation before dispatch. It rechecks cancellation, expiry and panic before each backend call. These checks cannot interrupt an already running backend; backend-specific timeouts and cancellation remain relevant. Evidence capture is not yet bound to a verified process generation.

Tests in `pkg/response/equivalence_test.go`, `outcome_test.go`, and `executor_test.go` exercise backend mappings, evidence ordering, panic behavior, unavailable/failed backends, canceled/expired plans, provenance mismatch and safe baseline gates. `pkg/daemon/wire/wire_test.go` proves an attempted plan does not fabricate achieved containment. These use mocked effects and do not qualify live kernel enforcement.

## Remaining cutover work

Keep planner shadow as the default until a single response owner is selected, attribution and generation binding are validated, scoped enforcement effects have independently checked receipts, persistent incident restrictions survive restart, and representative shadow/soak workloads meet measured false-block and recovery criteria. Prevent duplicate effect dispatch when selecting the planner as the authoritative path. Soft controls and workload isolation require real backends and effect tests before advertising readiness.
