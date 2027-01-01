# M8 design: attach-mode observation of an externally supervised harness

Status: agreed design for implementation (merged from two independent proposals).
Scope: Go service (endpoint and sidecar binary) and the Python plugin shim. No harness source, launcher, or service definition is touched.

Provenance: the base text comes from the first proposal; the observer generation
model, the owner-only observer control socket, the endpoint conflict fencing
rule and the per-install shim token were adopted from the second proposal.
Before implementing, verify assumption Q1 against the real endpoint decoder.

---

## 0. Summary

Today the sidecar is the harness's parent. That stops working once the harness's own service installer puts its service definition back into canonical form. The fix is to turn the relationship around:

- The sidecar runs in a new **attach mode** as its own per-agent service, next to the harness service. It has its own launchd plist, its own systemd unit, or its own scheduled task. It never wraps, edits, or orders the harness service. It observes it.
- The Python shim does not get an address from the parent environment any more. It finds the observer through a **discovery record** at a well-known per-user path, keyed by agent id.
- Process identity (pid + start token) comes from the **OS**. That means peer credentials on the shim connection, or the loopback TCP owner table on Windows. It is checked against the **native supervisor** (systemd cgroup, launchd job pid, Windows image path). It is re-verified with the existing start-token function. The shim's own claim is never trusted alone.
- If the shim is missing (for example, a harness upgrade dropped the plugin), the observer still reports liveness from the supervisor in a degraded `liveness_only` mode. It does not report "gone".
- Every adapter-protocol change is an additive optional member of v1. The pre-M8 endpoint decoder is strict and rejects the new members, so **attach mode requires an upgraded endpoint** (Q1); parent mode is byte-identical and keeps working with an old endpoint. Endpoint decoder tolerance ships in the next slice.

Estimated effort for one engineer is 4-5 days (section 8.4). Standard library only: Go `syscall`/`os/exec` and Python `socket`/`json`/`threading`.

---

## 1. Candidate approaches

### A. Attach-mode observer as a sibling service (recommended)
The sidecar binary gets `sidecar attach ...`. It runs under its own service definition per platform, opens an event listener, publishes a discovery record, and keeps the adapter session to the endpoint. Identity sources:
1. The shim connection's OS peer pid, re-verified by start token.
2. The supervisor's view of the harness (systemd MainPID/cgroup, `launchctl list <label>` PID, Windows process scan by image path).
These are cross-checked. The observer gets exit notification from pidfd, kqueue NOTE_EXIT, or WaitForSingleObject, with polling as a fallback.

### B. Shim talks directly to the endpoint adapter socket (no sidecar)
The plugin shim implements the v1 adapter protocol in Python (hello, heartbeat, progress, runtime) and connects to the endpoint's adapter socket. The endpoint gets the harness pid directly from peer credentials, which is the strongest identity of all the options. Weaknesses:
- The frozen protocol has to be implemented a second time in Python.
- The shim would need a start token, which means ctypes sysctl on macOS and GetProcessTimes on Windows. Alternatively the endpoint fills it in, which is a new endpoint mode.
- If the plugin fails to load after an upgrade, nothing is observed and the agent looks "gone" even though the harness is running.
- Events produced while the endpoint is not running are lost unless the shim buffers them.

### C. Watcher that detects service-definition rewrites and repairs them
A small daemon watches the plist, unit, or task and puts the wrapper back. Problems:
- It fights the installer by design. Each repair needs another harness restart, so every upgrade causes two restarts and a gap.
- It may trigger the installer's validation loop again.
- It goes against "supervised by its native mechanism exactly as shipped".
- It goes against the constraint that we must not rely on editing the service definition.

Rejected.

### D. Shim-spawned detached observer
The shim, inside the harness, starts a detached observer process (double fork or DETACHED_PROCESS) if none is running. No new service definitions are needed. But nothing supervises the observer. It starts only when the plugin loads, so the "harness up, plugin broken" case gets no observation. Detached children of a systemd unit stay in the harness's cgroup and are killed on unit stop (KillMode). On Windows, a scheduled task's job object may kill them. The result is fragile in a different way on each platform.

### E. Interpreter injection (sitecustomize / .pth / PYTHONSTARTUP) or systemd drop-ins
This means writing into the harness's virtualenv or adding a `harness.service.d/` drop-in. It amounts to modifying the installed launcher environment or the service definition, so it is ruled out by the hard constraint. Upgrades also erase venv injections. Rejected.

### Scoring (1 = poor, 5 = best)

| Criterion                        | A attach observer | B shim direct | C repair watcher | D shim-spawned | E injection |
|----------------------------------|:-:|:-:|:-:|:-:|:-:|
| Durability vs restarts/upgrades  | 5 | 3 | 1 | 2 | 1 |
| Identity strength                | 4 | 5 | 4 | 3 | 4 |
| Complexity (5 = simple)          | 3 | 3 | 2 | 3 | 3 |
| Portability (mac/Linux/Win)      | 4 | 4 | 2 | 2 | 2 |
| Testability                      | 4 | 3 | 2 | 2 | 2 |
| Maintenance                      | 4 | 3 | 1 | 2 | 1 |
| Meets hard constraints           | yes | yes | no | yes (weak) | no |

Why A over B: B's identity is slightly stronger, because the endpoint sees the harness directly. A is better in the failure modes that actually happen:
- After a plugin or venv loss on upgrade, A still reports liveness.
- A buffers state across endpoint restarts.
- The frozen protocol and all OS-specific identity code stay in Go, where they already exist and are tested.

A also leaves B open for later. The shim transport is "line-delimited JSON over a local socket with a hello", so moving to B later is a configuration change.

---

## 2. Recommended design: attach-mode observer

### 2.1 Components

```
 native supervisor (launchd / systemd / Task Scheduler), definitions untouched
   |
   +-- harness service (canonical, shipped)  --> harness process
   |                                               +-- plugin shim (thread)
   |                                                     | shim v1 (local socket)
   +-- observer service (ours, sibling) -------> sidecar attach  <--+
                                                     | adapter v1 (existing socket)
                                                     v
                                               endpoint (MCP)
```

- **Observer**: the `sidecar` binary run as `sidecar attach`. One per agent id. Holds an exclusive lock, keeps a small owner-only state file (stable observer id, generation counter, last verified identity including the persisted `started_at` already reported in hello, and any accepted descendant pid and start token for a supervisor-bound wrapper) and increments its in-memory `generation` on every identity change.
- **Shim**: the existing Python plugin, with discovery, a per-install shim token and a `shim_hello` line added.
- **Endpoint**: unchanged in its existing modes. It gains one optional attach-aware behaviour (section 2.6.3) and an optional owner-only observer control socket (section 2.6.4) whose state never changes agent liveness.

### 2.2 How the observer starts and is supervised

All definitions below are **ours**, under our own names. The harness installer validates only its own definition, so it never sees or rewrites them. The observer never declares a dependency on the harness definition. On systemd that means no `BindsTo=`, `PartOf=`, `Requires=`, or drop-in. A plain `After=` ordering inside our own unit is allowed.

Common CLI:
```
sidecar attach --agent-id ID --adapter-socket PATH
               --supervisor {systemd-user|systemd-system|launchd|wintask}
               --harness-ref NAME     (unit name / launchd label / task name)
               --harness-image GLOB   (expected interpreter or exe path, optional on Unix)
               --corroborate {required|preferred|off}
```
These flags are also written to `observer.conf.json` next to the discovery record, so `sidecar doctor` and the migration tool can read them back.

**macOS (launchd user agent)**
- `~/Library/LaunchAgents/<svc>.observer.<agent-id>.plist` with `RunAtLoad=true`, `KeepAlive` dict `{SuccessfulExit=false}`, `ProcessType=Background`, `ThrottleInterval=5`, and stdout/stderr under `~/Library/Logs/<svc>/`.
- Loaded with `launchctl bootstrap gui/$UID <plist>`.
- launchd restarts it only after a non-zero exit; a clean exit 0 (for example when another observer holds the lock) does not loop. A harness restart never affects it, because it is a separate job.

**Linux (systemd user or system)**
- User: `~/.config/systemd/user/<svc>-observer@.service`, enabled as `<svc>-observer@<agent-id>.service`, `WantedBy=default.target`.
- System: `/etc/systemd/system/<svc>-observer@.service` with `User=` set to the harness's service user, `WantedBy=multi-user.target`.
- Both: `Restart=always`, `RestartSec=2`, `After=<harness-unit>` (ordering only), `StartLimitIntervalSec=0`. Avoid giving up: the observer is cheap, and its own backoff limits load.
- The observer runs in its own cgroup, so `systemctl restart <harness>` never kills it.
- User units need `loginctl enable-linger` when the harness service also runs without a login. The installer checks whether the harness unit is a user unit and lingering is off, and warns.

**Windows (scheduled task)**
- Task `\<svc>\observer-<agent-id>`. Triggers: at logon of the same user, plus a one-minute repetition trigger.
- Settings: `MultipleInstancesPolicy=IgnoreNew`, `RestartOnFailure` (interval 1 min, count 999), `ExecutionTimeLimit=PT0S`, `DisallowStartIfOnBatteries=false`, `StopIfGoingOnBatteries=false`.
- Action: `sidecar.exe attach ...`, with `sidecar.exe` built with `-ldflags -H=windowsgui` so no console window appears. There is no wrapper script.
- The repeating trigger, combined with IgnoreNew and the in-process lock, is the safety net for "the task died and the restart count ran out".
- The definition is registered from an XML file with `schtasks /Create /XML`. That is an OS tool, not a dependency.

**Singleton and restart of the observer itself**
- At start, the observer takes an exclusive lock on `<state>/agents/<id>/observer.lock`: `syscall.Flock(LOCK_EX|LOCK_NB)` on Unix, `LockFileEx` through `syscall.NewLazyDLL("kernel32.dll")` on Windows.
- If the lock is held, it exits 0 after logging. The generated launchd plist uses `KeepAlive` `{SuccessfulExit=false}`, so launchd does not restart a clean exit 0 and there is no lock-held loop. On systemd the unit keeps `Restart=always`; a `SuccessExitStatus=0` plus a restart delay, or sleeping before exit, remains the documented way to avoid a lock-held restart loop there.
- The observer keeps nothing it cannot rebuild. On restart it rediscovers the harness through the supervisor and waits for the shim to reconnect (section 2.5).

### 2.3 Discovery without parent environment

**Paths** (`<id8>` is the first 16 hex characters of SHA-256 of agent-id, to keep socket paths short):

| Platform | Discovery record | Event address |
|---|---|---|
| Linux | `$XDG_STATE_HOME/<svc>/agents/<agent-id>/observer.json` (default `~/.local/state/...`) | `$XDG_RUNTIME_DIR/<svc>/<id8>.sock`, else `/tmp/<svc>-<uid>/<id8>.sock` |
| macOS | `~/Library/Application Support/<svc>/agents/<agent-id>/observer.json` | `/tmp/<svc>-<uid>/<id8>.sock` (stays under the 104-byte `sun_path` limit) |
| Windows | `%LOCALAPPDATA%\<svc>\agents\<agent-id>\observer.json` | `tcp 127.0.0.1:<ephemeral>`, plus `event.token` in the same dir |

Why Windows uses loopback TCP: CPython's stdlib does not reliably expose AF_UNIX on Windows. Named pipes are possible, but they need a hand-written CreateNamedPipe/ACL server in Go. That is open question Q4.

**Record contents** (written atomically: temp file in the same directory, fsync, rename; mode 0600; directory 0700):
```json
{"v":1,"agent_id":"ID","transport":"unix","address":"/tmp/svc-501/3fa1c2...sock",
 "token_file":null,"observer_instance":"<128-bit hex>",
 "observer_pid":1234,"observer_start_token":"...","written_at":"RFC3339"}
```
On Windows: `"transport":"tcp","address":"127.0.0.1:53122","token_file":"...\\event.token"`.

**How the shim learns its agent id**, in precedence order:
1. `<SVC>_EVENT_SOCKET` and `<SVC>_AGENT_ID` from the environment, if present. This is the old parent mode, kept as is.
2. The plugin's own settings file, `observer-shim.json` in the plugin's data/config directory provided by the plugin SDK: `{"agent_id":"ID"}`. Our installer writes it. It is plugin user data, not harness source.
3. Fallback: scan `.../agents/*/observer.json`. Use it only if exactly one record exists. The single-record fallback also requires `AGENTSTATUS_HERMES_SHIM_TOKEN` to be set to the 64-hex shim token; otherwise the shim stays idle and logs once. If multiple records exist, log once and stay idle.

**Shim checks before connecting** (fail closed, no connect):
- The record and its directory are owned by the current uid and are not group/world writable. Skipped on Windows, where `%LOCALAPPDATA%` ACLs apply.
- Unix: the socket's parent directory is owned by the uid with mode 0700, and the socket itself is owned by the uid.
- `v == 1`.

The shim **re-reads the record on every reconnect attempt**, so an observer restart with a new address or token is picked up without restarting the harness.

**Observer-side creation**:
- Create `/tmp/<svc>-<uid>` with mode 0700. If it already exists, `lstat` it: it must not be a symlink, must be owned by the uid, and must have mode 0700. Otherwise refuse to start (fail closed, with a logged reason).
- Remove a stale socket only while holding the lock, and only after a connect to it fails.

### 2.4 Learning and verifying harness identity

Identity tuple: `H = (pid, start_token, boot_id)`. The start token comes from the **existing** sidecar function:
- Linux: `/proc/<pid>/stat` field 22 plus `/proc/sys/kernel/random/boot_id`.
- macOS: kinfo_proc `p_starttime`.
- Windows: `GetProcessTimes` creation FILETIME.

Nothing new is invented here.

**Source 1: shim connection (preferred, `identity_source: "peer_cred"`)**
1. `accept()`. Read the peer pid from the OS:
   - Linux: `syscall.GetsockoptUcred(fd, SOL_SOCKET, SO_PEERCRED)`. Also check `ucred.Uid == os.Getuid()`.
   - macOS: `syscall.GetsockoptInt(fd, SOL_LOCAL=0, LOCAL_PEERPID=2)`. Check the uid from kinfo_proc for that pid.
   - Windows: `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` through LazyDLL `iphlpapi.dll`. Find the row whose local endpoint is the client's address (remote addr of the accepted conn) and whose remote endpoint is our listener. Its `dwOwningPid` is the peer.
   - If the peer pid cannot be found, close the connection.
2. `T0 = start_token(peer_pid)`.
3. Within 5 s, read one line `shim_hello` (section 2.6.1). Requirements:
   - `agent_id` matches.
   - `pid == peer_pid`. The shim sends `os.getpid()`. This catches a forwarding proxy.
   - On Windows, `token` equals the current `event.token`, compared in constant time.
4. **Supervisor corroboration** (`--corroborate`; default `required` on Linux/macOS, `preferred` on Windows):
   - systemd: `/proc/<pid>/cgroup` path ends in `/<harness-unit>` (for a user unit, under `user@<uid>.service/app.slice/`).
   - launchd: `pid == launchctl list <label>` "PID", or pid is a descendant of that pid (walk the ppid chain through kinfo_proc, at most 16 hops).
   - Windows: `QueryFullProcessImageNameW(pid)` matches `--harness-image` (case-insensitive glob). With `preferred`, a mismatch is logged and the connection is accepted, but the hello carries `identity_corroborated:false`.
5. `T1 = start_token(peer_pid)`. Require `T0 == T1`, the process alive, and the connection still open (non-blocking peek, not EOF).

   Rationale for the double read: Python sockets are non-inheritable, so the shim's socket closes when the harness process exits, unless it fork()s without exec. A pid reused between steps 1 and 5 would therefore show up as EOF or a token mismatch.
6. Bind H, or compare it with the current binding (below).

**Source 2: supervisor (`identity_source: "supervisor"`)** is used when no shim is connected:
- systemd: `systemctl [--user] show -p MainPID --value <unit>`. The MainPID is the candidate harness identity. Verification reads the start token T0, re-resolves the supervisor PID between the token reads and rejects the candidate if the supervised PID changed or became unreadable, then reads T1 and requires `T0 == T1` and a live process. The double token read alone cannot detect a pid reused before T0; the bracketing supervisor re-resolution rejects a changed candidate, and any verification or association failure binds nothing. Corroborating a shim connection additionally checks `/proc/<pid>/cgroup` as described under source 1.
- launchd: `launchctl list <label>`, parse `"PID" = N;`.
- Windows: `CreateToolhelp32Snapshot` and `Process32First/Next` (all in `syscall`). Collect processes whose image matches `--harness-image` and whose owner is confirmed to be the current user. Confirmed exclusions are different-user owners, non-matching images, and processes that cannot be a harness in a user session: PID 0/4, session 0 processes, and processes owned by SYSTEM, LOCAL SERVICE or NETWORK SERVICE. For remaining same-session candidates, an unreadable owner or image that could still match is unresolved and fails the scan closed. Accept only if there is **exactly one** confirmed match and no unresolved candidate. Otherwise there is no supervisor identity on Windows.

Scanned immediately on observer start, before shim connections are served, and every 2 s while unbound (only when `--harness-ref` is set and `--corroborate` is `required` or `preferred`). Starting the scan first means an observer restart rebinds the surviving supervisor wrapper before a reconnecting descendant shim can be admitted as the reported identity; if the scan finds nothing, unbound shim admission proceeds normally. The scan stops while an identity is bound; the bound identity is re-verified on every poll tick instead. Before binding, the start token is read twice (`T0 == T1`) and the process must verify live. Unreadable or ambiguous supervisor state fails closed and no identity is bound.

**Binding rules**
- Unbound + verified H -> bind and open an adapter session (hello with H).
- Rebinding a persisted last identity with the same pid and start token after
  an observer restart reuses its persisted `agent_started_at` bind time without
  bumping `generation`, so a same-H hello during endpoint observer-down grace
  is not rejected with `agent_started_at does not match monitored process`,
  provided the persisted timestamp matches the value the endpoint already
  fixed for that identity. For legacy state with no persisted `started_at`,
  the observer omits `agent_started_at` (and `runtime.started_at`) and keeps
  the persisted value unknown instead of writing the new bind time; the
  endpoint keeps its already-fixed `runtime.started_at` (or uses its own
  acceptance time when none was fixed). A malformed persisted `started_at`
  fails closed and refuses the bind. A different identity persists and reports
  its own bind time.
- Bound to H, new shim connection with the same H -> attach the shim to the existing session. No new hello and no flap. This is the **shim reconnect** case.
- Bound to H, a different verified H' arrives, and H still verifies live -> **conflict**: two harness instances. Keep H, reject H' (the shim gets `{"type":"shim_reject","reason":"conflict"}`), log it, and set `conflict:true` in the next heartbeat. The supervisor decides which instance is real. If the supervisor pid equals H', switch to H'. Every identity change (new bind, exit, replacement) increments the observer `generation`; a same-H reconnect or source upgrade keeps it unchanged.
- Bound to H discovered from the supervisor (`identity_source:"supervisor"`), and a verified same-user shim connects as a bounded parent-pid descendant Q of the bound pid P (P != Q) -> keep the bound identity P unchanged (pid, start token, started_at), attach the shim to that binding, persist Q's pid and start token with the bound identity, and upgrade the reported source to `peer_cred` with `observation:"full"` and `shim_missing:false`. There is no new hello and no generation bump because the bound identity did not change. After a restart that rebinds P, only the persisted Q pid and start token is accepted as the descendant; a sibling descendant is a conflict. The persisted descendant is cleared when P exits or the binding is replaced. A live unrelated pid is still a conflict, and a shim failing required corroboration is still rejected.
- Bound to H, and H fails verification (exit event, or the token changed, meaning **PID reuse**) -> H is dead. Send a final `runtime` with `exit_observed`, close the adapter session, and go back to unbound. A process that later sits on the same pid with a different token is a new identity. It is bound only after passing the full procedure.
- An upgrade from source 2 to source 1 (or to the Windows `token` source) for the same H, including a verified descendant shim attached to a supervisor-discovered wrapper pid, is an in-session `runtime` update (`identity_source` changes). There is no re-hello and no generation bump because the bound identity did not change.

**Exit detection** (immediate, with polling every 1 s as fallback):
- Linux: `pidfd_open` through `syscall.Syscall(SYS_PIDFD_OPEN=434)`, then poll. If ENOSYS, fall back to polling.
- macOS: `syscall.Kqueue` plus EVFILT_PROC/NOTE_EXIT.
- Windows: `OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION)` plus `WaitForSingleObject`.

A start-token re-check runs on every heartbeat tick, whatever the mechanism.

### 2.5 Lifecycle and failure semantics

Observer state machine:
```
START -> (lock, listener, discovery record) -> SEEKING
SEEKING --verified H (shim or supervisor)--> BOUND(H, source)
BOUND --H exit / token mismatch--> EXITED --(final runtime sent, session closed)--> SEEKING
BOUND --shim disconnect, H alive--> BOUND(H, supervisor or liveness_only)
any --SIGTERM/stop--> DRAINING (flush, close adapter session cleanly) -> exit
```
The adapter session to the endpoint runs as a sub-machine: DISCONNECTED -> CONNECTING (backoff 0.5 s up to 10 s, with jitter) -> HELLO_SENT -> ACTIVE. On reconnect it re-sends hello(H) and then the **latest** runtime and progress snapshot. It keeps only the last state, not a log. Up to 256 shim events that arrived while disconnected are held in a ring buffer, oldest dropped first.

| Situation | Behaviour | What the endpoint shows |
|---|---|---|
| Observer up, harness not started yet | SEEKING, no hello. Supervisor polled every 2 s. | Agent unknown or never-attached (existing behaviour) |
| Harness up, before the first shim event (plugin still loading) | Supervisor identity -> hello with `identity_source:"supervisor"`, `observation:"liveness_only"`, `shim_missing:true` | Live. Additive `observation` member says liveness only; missing shim is visible immediately |
| Shim connects | Same H -> runtime `observation:"full"`, `identity_source:"peer_cred"`. Events flow | Live, full |
| Shim never connects (plugin dropped by upgrade) | Stays liveness_only with `shim_missing:true` from the first bound `runtime`; there is no 120 s delay. `sidecar doctor` reports it | Live, degraded, visible |
| Harness crashes or restarts | Exit detected -> final runtime `exit_observed` -> session closed -> SEEKING -> new H -> new hello (elastic) | Briefly gone, then re-attached with new identity |
| Harness upgrade (installer rewrites its own definition) | Our definition is untouched. Same as a restart. If the plugin survives, the shim reconnects through discovery | Same as restart |
| Observer down, harness up | Shim reconnect loop, events dropped in the shim queue (bounded). The endpoint gets adapter EOF | With attach support (2.6.3): last state kept while pinned H verifies live, `observer_connected:false`. Old endpoint: gone until the observer is back |
| Observer restarts while harness up | Lock, then new record (new instance, new token), then immediate supervisor identity scan before serving shim connections (repeated every 2 s while unbound), then shim re-reads the record and reconnects | Re-attached with the **same** H, so the endpoint can tell it is the same process; a restarted supervisor-bound wrapper restores its accepted descendant |
| Both down, start in any order | Observer first -> SEEKING. Harness first -> the shim retries until the record appears; the observer binds through shim or supervisor on start | Converges within 2 s plus the shim backoff (at most 10 s) |
| Endpoint down or restarting | Observer backoff. Latest state replayed on reconnect | Rebuilt within one backoff interval |
| Old parent-mode sidecar still present | Lock not held by it, so both could run. The endpoint sees two adapters for one agent. See migration (section 4) | Migration orders steps to avoid this |
| PID reuse | Token mismatch counts as an exit. A process on the reused pid is bound only after full verification | Never mis-attributed |
| Suspend/resume, clock jump | The token does not depend on wall clock. Heartbeats use a monotonic clock | Unaffected |

**Shim behaviour** (it must never hurt the harness):
- Runs on one daemon thread. Hook callbacks only `put_nowait` into a `queue.Queue(maxsize=1024)`. When full, it drops the oldest and counts the drop. Progress events are coalesced per task id.
- Every exception is caught and rate-limited in the log. The shim never raises into the plugin SDK.
- Reconnects with backoff 0.5 s up to 10 s with jitter, re-reading the discovery record each time.
- Sends `shim_ping` every 5 s, which lets the observer flag `events_stale` if the harness's event loop hangs.

### 2.6 Protocol changes (all additive)

#### 2.6.1 Shim <-> observer ("shim v1", new private protocol, line-delimited JSON)
This channel is new, so it is not covered by the adapter v1 freeze. It is still versioned.
```
shim -> obs  {"type":"shim_hello","v":1,"agent_id":"ID","pid":4242,
              "harness_version":"x.y","plugin_version":"a.b",
              "shim_token":"<64 hex from the plugin configuration>",
              "transport_token":"<hex, Windows transport token only, optional>"}
obs  -> shim {"type":"shim_welcome","v":1,"observer_instance":"...","bound":true}
          or {"type":"shim_reject","v":1,"reason":"identity|conflict|token|version"}
shim -> obs  {"type":"event", ...}      existing observer hook payloads, unchanged
shim -> obs  {"type":"shim_ping","seq":N}
```
In parent mode the observer accepts a connection with no `shim_hello`, which keeps old shims working. In attach mode `shim_hello` is mandatory.
`shim_token` is a per-install 256-bit value stored in the owner-only plugin
configuration file (`observer-shim.json`, mode 0600, written at install time and
read by the shim through the plugin's own path). The observer keeps the same
value in its configuration and compares it in constant time on every platform.
It authenticates the shim to the observer only; it is never sent to the endpoint
and never authorizes adapter requests.

#### 2.6.2 Adapter v1 additions (sidecar -> endpoint)
All are optional. An absent member means today's behaviour.

`hello`:
- `supervision`: `"parent"` | `"external"` (absent = `"parent"`)
- `identity_source`: `"spawn"` | `"peer_cred"` | `"supervisor"` | `"token"` (`"token"` is the Windows token-source fallback, always corroborated)
- `identity_corroborated`: bool
- `observer_pid`, `observer_start_token`: the adapter's own identity
- `observer_instance`: 128-bit hex, random per observer start
- `session_seq`: integer, +1 per hello within one observer instance
- `generation`: integer, +1 per verified identity change within one observer id
  (stable observer id persists across observer restarts; a same-H reconnect
  does not bump it)

`heartbeat`:
- `shim_connected`: bool
- `last_shim_event_at`: RFC3339
- `events_stale`: bool
- `conflict`: bool
- `shim_session`: shim session nonce, optional
- `shim_seq`, `dropped_events`: integers, optional

`runtime`:
- `observation`: `"full"` | `"liveness_only"`
- `identity_source` (as in hello, for in-session upgrades)
- `shim_missing`: bool
- `exit_observed`: `{"at":"RFC3339","via":"pidfd|kqueue|wait|poll"}`

Status snapshot (v1 additive): `supervision`, `observation`, `identity_source`,
`observer_connected`, `observer_last_seen_at`, `generation`, `observer_state`
(`waiting` | `attached` | `shim_silent` | `conflict`), `shim_connected`,
`dropped_events`, `harness_restarts` (count since the endpoint started), and an
optional nested `observer` object (`id`, `instance`, `generation`, `pid`,
`shim_connected`, `last_control_at`) fed by the control socket (section 2.6.4).

**Why this stays compatible**
- In parent mode the sidecar already sends a hello pinning a pid that is *not* its own (the child's). The endpoint already accepts "adapter pins another process and verifies its start token". An attach-mode hello is the same message with the same verification, but it carries the new optional members. Q1 is resolved: the pre-M8 endpoint decoder uses strict unknown-member allowlists for hello, heartbeat and runtime and rejects them. Attach mode therefore requires an upgraded endpoint; endpoint decoder tolerance ships in the next slice, and parent mode remains byte-identical for old endpoints.
- A **new endpoint** treats a hello without `supervision` as parent mode, with exactly today's semantics.
- No existing member changes meaning, and no existing enum value is added to or reused. New information lives in new members only, so v1 snapshot consumers that switch on `state` behave as before.

#### 2.6.3 Endpoint behaviour for `supervision:"external"` (new, opt-in by hello)
- **Stricter check (Unix):** if `observer_pid` is present, it must equal the adapter connection's peer pid, and `observer_start_token` must verify. Otherwise reject. This is an extra check. No existing check is removed or relaxed.
- **Conflict fencing:** if a hello presents a different harness identity H'
  while the endpoint's current identity H still verifies live, reject the hello
  with `identity_conflict` and keep H. If H no longer verifies live, fence the
  old adapter connection (close it) and accept H' in the same step. A duplicate
  hello for the already-active healthy connection is rejected while that
  connection stays open. This stops an upgrade overlap from silently replacing
  a live harness. The endpoint must not accept an observer's assertion alone:
  it repeats the live-process and start-token check with the shared identity
  code before any of these transitions.
- **Observer-down grace:** on adapter EOF without a final `exit_observed`, the endpoint re-verifies the pinned harness H itself, using the same start-token code as at hello.
  - If H is live, it keeps the last v1 `state`, sets `observer_connected:false`, and re-verifies every 5 s.
  - If H fails verification, or after `observer_grace` (default 300 s) runs out, it falls back to the existing gone semantics.
  - A new hello with the same H and a new `observer_instance` continues the agent without a gone transition.
- With `exit_observed`, the endpoint goes to gone immediately. Elastic re-attach follows when the next hello arrives.
- Attach mode requires elastic. If an endpoint is configured non-elastic and rejects the second hello, the observer logs `elastic_required` once per minute and keeps retrying (Q2).

#### 2.6.4 Observer control socket (new, optional, owner-only)
- Separate local socket `observer.sock` in the observer's runtime directory
  (mode 0700 dir, 0600 socket); on Windows a sibling `observer.sock.token` file
  with the same owner-only DACL as the adapter socket. Authorization equals the
  adapter socket: same-user peer credentials on Unix, the endpoint token file on
  Windows.
- Line-delimited JSON, versioned separately:
  - `observer_hello`: protocol, agent id, observer id, instance.
  - `observer_status`: state (`waiting|attached|shim_silent|conflict`),
    generation, pid when attached, shim connection state, last shim sequence,
    dropped count, timestamp.
  - `observer_bye` on clean shutdown.
- It has **no authority to set or preserve agent liveness**: liveness is derived
  only from the adapter connection and the identity check. Absence of the
  control socket (old observer) is not an error.

### 2.7 Security analysis

**Transport authentication**
- Unix:
  - The socket lives in a 0700 directory owned by the uid and is itself 0600.
  - The observer checks the peer uid on every accept. The endpoint socket keeps its existing owner-only mode and peer-credential check.
- Windows:
  - The listener binds to 127.0.0.1 only.
  - The 256-bit `event.token` comes from `crypto/rand` and is written to `%LOCALAPPDATA%\<svc>\agents\<id>\`, which inherits the user-only profile ACL. The installer verifies that ACL with `icacls`. It refuses if Users or Everyone have read access.
  - The token is **rotated at every observer start**, so a token from a previous instance is worthless.
  - In addition, the owning pid of the TCP peer must exist and belong to the same user SID (`OpenProcessToken` plus `GetTokenInformation(TokenUser)` through advapi32 LazyDLL).
- The token only authorizes the transport. It never establishes identity. Identity always comes from the OS peer pid plus start-token verification.

**Replay**
- Both channels are local stream sockets with no persistent credentials, so there is nothing to capture and replay off-host.
- A replayed `shim_hello` from a different process fails because `pid` must equal the OS peer pid.
- A replayed adapter hello for a dead H fails the endpoint's live start-token check (existing fail-closed behaviour).
- `observer_instance` plus `session_seq` let the endpoint ignore a stale adapter connection when a newer hello from the same instance arrives.

**Per-install shim token.**
The plugin configuration file carries a 256-bit `shim_token` generated at
install time; the observer holds the same value. It is compared in constant time
in `shim_hello` on every platform. A stale token from another installation is
rejected. It only authenticates the shim to the observer; it is never sent to
the endpoint and never authorizes adapter requests. Compromise of the plugin
configuration does not reveal endpoint credentials.

**Control socket.**
The observer control socket never sets or preserves liveness; adapter closure
still marks the agent gone, and control messages from another uid or with a bad
token are rejected. Its snapshot feed (`observation` / `observer` object) is
informational only and cannot promote an agent to a live state.

**What a malicious same-user process can do** (documented residual risk, as today):
- It can read the discovery record and connect to the event socket, but it can only present its **own** pid. With corroboration `required` it is rejected unless it sits in the harness's cgroup or launchd tree. On a user-delegated cgroup v2 subtree, a same-user process *can* move itself into the harness unit's cgroup. On Windows, with `preferred`, an image-path match is spoofable by copying the interpreter. Residual risk, documented.
- It can kill or stop the observer, delete or replace the discovery record (pointing the shim at its own socket and receiving the harness's events), or ptrace the harness. Every one of these is already possible for a same-user process against parent mode. None of them gives *another user* anything.
- Once H is bound, it cannot inject events into an existing binding. Events are accepted only on the connection whose peer passed verification for H. A second connection with a different pid is rejected as a conflict while H lives.

**What stays fail-closed**
- No adapter hello is sent without a verified live H (`T0 == T1`, process alive, uid matches).
- Endpoint identity mismatch is still rejected. The new `observer_pid` check only adds a rejection path.
- On token or pid mismatch, a missing peer pid, a wrong uid, wrong permissions on the discovery directory or socket, an unknown shim `v`, or a missing `shim_hello` in attach mode: the connection is closed with no binding.
- The observer refuses to start if its runtime directory is a symlink, foreign-owned, or not 0700.
- The observer-down grace never makes a dead process look alive: H is re-verified every 5 s, and the grace has a hard bound.

---

## 3. Platform implementation notes (stdlib only)

| Need | Linux | macOS | Windows |
|---|---|---|---|
| Peer pid | `syscall.GetsockoptUcred` | `syscall.GetsockoptInt(fd,0,2)` (LOCAL_PEERPID) | `iphlpapi!GetExtendedTcpTable` via `syscall.NewLazyDLL` |
| Start token | existing | existing | existing |
| Exit notify | `SYS_PIDFD_OPEN` + poll, else poll | `syscall.Kqueue` EVFILT_PROC | `OpenProcess` + `WaitForSingleObject` |
| Supervisor pid | `systemctl show -p MainPID --value` + `/proc/pid/cgroup` | `launchctl list <label>` | `CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW` |
| Lock | `syscall.Flock` | `syscall.Flock` | `kernel32!LockFileEx` |
| Shim transport | `socket.AF_UNIX` | `socket.AF_UNIX` | `socket.AF_INET` 127.0.0.1 + token |

---

## 4. Migration from parent mode

The new sidecar binary supports both `sidecar --agent-id ... -- <cmd>` (parent mode, unchanged) and `sidecar attach`. The new shim supports both, with the environment taking precedence.

Steps, run by `sidecar migrate --agent-id ID` (each step is idempotent, with a dry run behind `--plan`):
1. **Upgrade the shim** in place. It keeps working in parent mode because the env vars are still set. Write `observer-shim.json` with the agent id.
2. **Install the observer service definition** (plist, unit, or task) but do **not** start it yet.
3. **Restore the harness's canonical definition** using the harness's own installer command or its normal restart, which rewrites the definition anyway. This is the native mechanism doing what it already does. We do not edit its file.
4. **Start the observer.** It binds through the supervisor as soon as the harness is up. The shim, now without parent env, finds the discovery record and connects.
5. **Verify:** `sidecar doctor --agent-id ID` checks:
   - the observer is running and holds the lock;
   - the discovery record has correct permissions;
   - H is bound with `identity_source=peer_cred`, corroborated;
   - the endpoint snapshot shows `supervision=external`, `observation=full`.

Exit non-zero with a reason otherwise.

Rollback: stop and remove the observer definition. Parent mode can be re-applied by hand as before. Nothing in step 1 needs reverting.

Ordering point: in step 3, the old wrapping sidecar exits together with its child, so there is never a moment where two adapters report the same agent. If the harness was already unwrapped (the bug this design fixes), step 3 does nothing.

---

## 5. Test plan

**Unit (Go, `go test`, no root)**
- Start-token and verification logic with an injectable `ProcFS` interface: token change means exit, T0 != T1 means reject, dead pid means reject.
- Observer state machine on a fake clock and fake supervisor/shim/endpoint:
  - every row of the section 2.5 table;
  - conflict handling;
  - supervisor-to-peer_cred upgrade without re-hello;
  - shim reconnect with the same H without re-hello.
- Discovery: atomic write; the reader rejects bad permissions, a symlinked directory, a foreign owner, and `v != 1`.
- Protocol golden files:
  - a new hello decoded by the **old** endpoint decoder (vendored copy from the last release tag) gives the same accept result;
  - an old hello on the new endpoint gives parent semantics;
  - the snapshot JSON keeps all v1 members byte-compatible.
- Endpoint grace: H live keeps state; H dead goes to gone; grace expiry goes to gone; a new instance with the same H continues without gone.
- Generation and conflict: generation increments on identity change and not on a
  same-H reconnect; a hello with a different live identity is rejected with
  `identity_conflict`; a control-socket status never changes liveness.
- Windows token: constant-time compare, rotation, rejection of an old token.

**Unit (Python, `python -I -m unittest`)**
- Shim discovery precedence (env > config > single record), permission checks, re-read on reconnect.
- The queue never blocks the hook path, drops oldest first, and coalesces progress.
- An exception inside the transport never escapes into a hook.

**Cross-platform integration (CI matrix: ubuntu, macos, windows runners)**
- Fake harness: a Python script that loads the shim through a stub plugin SDK and emits events. It runs under the real supervisor:
  - Linux: `systemd-run --user --unit fake-harness` inside a systemd-enabled container or VM job;
  - macOS: `launchctl bootstrap gui/$UID` of a test plist;
  - Windows: `schtasks /Create /XML` of a test task.
- Assert: bind via peer_cred, events reach the endpoint, the snapshot has `observation=full`.

**Failure injection**
- `kill -9` the harness: exit observed in under 1 s (pidfd/kqueue/wait), re-attach after the supervisor restart.
- `kill -9` the observer: the shim reconnects, the endpoint (new) keeps state with `observer_connected:false`, then re-attaches with the same H.
- Endpoint restart: the latest state is replayed.
- Start order permutations (observer, harness, endpoint): all 6 orders converge.
- **Installer rewrite:** in a VM with the real harness, run its service installer and its auto-update path. Assert our definition is byte-identical afterwards and observation resumes.
- **Plugin removed:** delete the plugin, restart the harness. Expect `liveness_only` plus `shim_missing:true` immediately (the same predicate as any bound harness with no connected shim), never gone.
- **PID reuse:**
  - Linux: in an `unshare -pf --mount-proc` namespace, write `ns_last_pid` to force reuse (root in CI only);
  - everywhere else: an injected token function.
  - Assert no mis-binding.
- Spoof attempts:
  - a second process connects with the correct token but its own pid: rejected (corroboration);
  - a `shim_hello` with someone else's pid: rejected;
  - a stale socket file: removed only under the lock;
  - a symlinked or 0755 runtime dir: the observer refuses to start.
- Slow or hung harness event loop: `events_stale` set while liveness stays true.
- Suspend/resume (macOS and Windows runners where available): no false exit.

---

## 6. Open questions (each with a recommended default)

| # | Question | Recommended default |
|---|---|---|
| Q1 | Does the current endpoint decoder tolerate unknown members (no `DisallowUnknownFields`)? | **Resolved: no.** The pre-M8 decoder rejects unknown hello/heartbeat/runtime members (verified against an unmodified copy of the previous decoder). Attach mode requires an upgraded endpoint; endpoint decoder tolerance ships in the next slice. Parent mode output is byte-identical and does not use the new members |
| Q2 | Should attach mode require elastic mode on the endpoint, or should the endpoint enable elastic automatically for `supervision:"external"`? | Enable automatically for external supervision only. Parent mode is unchanged |
| Q3 | Where is the plugin installed so that harness upgrades do not wipe it (user plugin dir vs harness venv)? | User-level plugin dir if the SDK supports one. Otherwise accept `shim_missing` plus a `sidecar doctor` reinstall hint |
| Q4 | On Windows, loopback TCP + token, or a named pipe with an owner-only DACL and `GetNamedPipeClientProcessId`? | **Resolved in slice 4a: loopback TCP + token now** (Python stdlib friendly, small Go code; see 6.2). Named pipe as a later hardening item |
| Q5 | Corroboration default on Windows (`preferred` vs `required` by image path)? | `preferred` with `identity_corroborated:false` surfaced in the snapshot. `required` available as an opt-in |
| Q6 | Length of the observer-down grace on the endpoint | 300 s, with re-verification of H every 5 s |
| Q7 | What happens if a second observer for the same agent id runs on another user account? | Out of scope: different uid means a different endpoint socket. Document it |
| Q8 | Should `liveness_only` count as "running" for MCP consumers? | Yes for v1 `state`. Consumers that care read `observation` |
| Q9 | What if a harness writes a supervisor definition whose MainPID is a launcher script (Windows hidden script, possibly a shell wrapper on Unix)? | Accept the descendant through the ppid walk (macOS/Linux) and through image match (Windows). The peer_cred source is authoritative once the shim connects |
| Q10 | Should parent mode be removed eventually? | Keep it for one minor release with a deprecation note in `sidecar doctor`, then remove it in the next major release |
| Q11 | Is the observer control socket required or optional for the endpoint? | Optional; without it the `observer` snapshot object stays empty and liveness is unaffected |
| Q12 | Windows shim transport: loopback TCP + token (as above) or named pipe? | Keep loopback TCP + token for the first slices; named pipe is later hardening (same as Q4) |

### 6.1 Defaults resolved in slice 3 (Unix operator tooling)

- **Corroboration default:** `--corroborate required` for `attach`,
  `install-observer`, and `migrate` on Unix (Windows remains `preferred`, a
  later slice). `preferred` binds an uncorroborated shim with
  `identity_corroborated:false`; `off` skips supervisor lookup. Unreadable
  supervisor state counts as not corroborated. The effective mode, the
  harness reference, and the observer connection flags are stored in
  `<state>/agents/<agent-id>/observer.conf.json` (mode 0600) next to the
  discovery record. Direct library callers that omit both the mode and the
  harness reference keep the slice 1-2 behaviour (`off`) so existing tests
  and embedding code are unchanged.
- **Service naming:** Linux systemd units are instantiated per agent:
  `~/.config/systemd/user/<service-name>-observer@<agent-id>.service` for
  user scope and `/etc/systemd/system/<service-name>-observer@<agent-id>.service`
  for system scope (system scope prints exact `sudo` commands instead of
  writing or running them). macOS LaunchAgents are
  `~/Library/LaunchAgents/<service-name>.observer.<agent-id>.plist` with
  label `<service-name>.observer.<agent-id>` and logs under
  `~/Library/Logs/<service-name>/`. `install-observer` requires
  `--service-name`, `--runtime-dir`, `--adapter-socket`,
  `--shim-token-file`, and `--harness-ref`; it never renders or edits the
  harness definition.
- **Plugin config path:** `observer-shim.json` lives beside the installed shim
  (`$HERMES_HOME/plugins/agentstatus/observer-shim.json`, default
  `~/.hermes/plugins/agentstatus/observer-shim.json`), mode 0600, with
  `agent_id`, `observer_rendezvous` (the observer state root), and
  `shim_token`. `migrate` also ensures the owner-only shim token file (default
  `<state>/agents/<agent-id>/shim-token`) and never starts the observer unless
  `--start-observer` is passed.

### 6.2 Defaults resolved in slice 4a (Windows attach support)

- **Q4 transport choice:** Windows attach uses loopback TCP on `127.0.0.1:0`
  (not named pipes). The discovery record carries
  `"transport":"tcp"`, `"address":"127.0.0.1:<port>"`, and a non-null
  `"token_file"` pointing at `%LOCALAPPDATA%\<svc>\agents\<agent-id>\event.token`.
  The per-run 256-bit token is rotated at every observer start and written with
  the existing protected owner-only DACL helper; the record, state file, and
  configuration are written atomically with owner-only protection. The
  single-instance observer lock uses `LockFileEx`.
- **Shim wire format:** The Windows shim re-reads the record on every reconnect,
  connects with `socket.create_connection`, sends the transport token from
  `token_file` as the first newline-terminated line (matching the Windows
  adapter socket convention), then sends a `shim_pid` preliminary line, and
  then sends `shim_hello` with `shim_token` plus the optional
  `transport_token` member. The observer captures T0 immediately after the
  preliminary PID line and before any `shim_hello` bytes, and reads T1 after
  validating `shim_hello`, so both identity reads bracket the hello in both
  identity modes. The discovery record address must be a numeric IPv4 loopback
  address (`127.0.0.1:<port>`); other forms fail closed, matching the
  IPv4-only listener. `shim_hello` and `shim_token` validation is unchanged
  from Unix. Parent-mode `AGENTSTATUS_HERMES_EVENTS`
  behavior, including its `tcp://` token path, is unchanged, and the attach
  shim never uses `AF_UNIX`.
- **Windows peer identity and fallback:** The observer resolves the accepted
  loopback connection's owning PID with
  `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`, matching the client and
  server endpoints, requires same-user SID ownership, and requires the owning
  PID to equal the `shim_hello` PID. Missing, unavailable, malformed, or
  ambiguous lookup results fail closed. `--identity-source token` explicitly
  skips the owner-table lookup; that binding is reported as
  `identity_source:"token"` (added additively to the endpoint enum) and always
  requires supervisor corroboration regardless of `--corroborate` mode.
- **Windows identity verification and exit:** `GetProcessTimes` creation tokens
  are read twice, `T0 == T1`, bracketing the shim handshake; dead or exited
  processes are rejected. Exit detection uses `OpenProcess` plus a
  `WaitForSingleObject` handle watcher where available, with the 1 s poll loop
  as fallback. Windows corroboration uses `QueryFullProcessImageNameW` matched
  against the case-insensitive `--harness-image` glob; `--corroborate`
  defaults to `preferred` on Windows (Q5).
- **Windows service definition:** `install-observer` renders Task Scheduler XML
  for `\<service-name>\observer-<agent-id>` and registers it with
  `schtasks /Create /TN ... /XML ...` (`/F` on `--force`), then runs
  `schtasks /Run /TN ...` when starting. The XML targets the current user's
  GUI-subsystem `agentstatus.exe` directly with no wrapper, uses a logon
  trigger with a one-minute repetition, `MultipleInstancesPolicy=IgnoreNew`,
  `RestartOnFailure` (interval 1 minute, count 999), `ExecutionTimeLimit=PT0S`,
  and allows battery start/stop. `--plan` writes nothing; Windows `--scope
  system` writes nothing and only prints the XML and `schtasks` commands.
  `schtasks` failures are surfaced with the task name and command error.
- **Windows paths, doctor, and migrate:** The plugin config lives beside the
  installed shim; Windows discovery checks `$HERMES_HOME\plugins\agentstatus`,
  `%LOCALAPPDATA%\hermes\plugins\agentstatus`,
  `%LOCALAPPDATA%\Programs\hermes\plugins\agentstatus`, and the profile Hermes
  plugin directories. The default observer binary path is
  `%LOCALAPPDATA%\Programs\agentstatus\agentstatus.exe`, default state root
  `%LOCALAPPDATA%\agentstatus`, and default runtime directory
  `%LOCALAPPDATA%\agentstatus\runtime`. `doctor` checks the TCP record and
  owner-only event token file, lock, bound identity, corroboration (token
  source treated as required), endpoint snapshot (`identity_source` may be
  `peer_cred` or `token` on Windows), and scheduled task existence via
  `schtasks /Query /TN <task>`. Doctor requires `identity_corroborated:true`
  for a token snapshot and rejects disagreement with the configured source.
  Migration verifies owner-only Windows DACLs on existing token-bearing
  targets (plugin configuration, shim token file, and token directory) before
  any write and rejects insecure existing targets without touching others.

---

## 7. Non-goals
- Defending against a malicious same-user process. That stays a documented residual risk, as in v1.
- Observing across users, containers, or remote hosts.
- Any change to the harness, its launcher, its service definitions, or its virtualenv.

---

## 8. Implementation plan

### 8.1 Go (sidecar)
- `attach` command, lock, runtime dir and discovery record.
- Owner-only observer state file (stable observer id, generation counter, last
  verified identity with its persisted hello `started_at`, accepted descendant
  pid and start token for a supervisor-bound wrapper, atomic write);
  `generation` increments on every identity change and never on a same-H
  reconnect.
- Observer control socket (`observer_hello` / `observer_status` /
  `observer_bye`) whose status feeds the snapshot `observer` object.
- Listener (unix/tcp) with peer-pid per platform.
- Verification and corroboration.
- Exit notifiers.
- State machine and adapter session with replay.
- `install-observer`, `migrate`, `doctor` subcommands, which render the plist, unit, and task XML from Go `text/template`.

### 8.2 Go (endpoint)
- Additive hello, heartbeat, and runtime members.
- External-supervision grace.
- `observer_pid` check.
- Snapshot additions.

### 8.3 Python (shim)
- Discovery and permission checks.
- `shim_hello`/`shim_ping`.
- Reconnect loop.
- Non-blocking queue.

### 8.4 Effort estimate
- Day 1: attach skeleton, lock, discovery, Unix listener + peer pid, state machine with fakes.
- Day 2: corroboration and exit notifiers (Linux, macOS), adapter session replay, endpoint additions and grace.
- Day 3: Windows (TCP + token, GetExtendedTcpTable, Toolhelp, WaitForSingleObject, task XML).
- Day 4: shim changes, installers, migrate and doctor.
- Day 5: CI matrix, failure-injection suite, docs.

---

## 9. Slice status

Slices 1 through 4a (Unix observer, endpoint attach additions and grace,
owner-only control socket, operator tooling, and Windows attach transport)
are merged. Slice 4b closes M8 with:

- liveness-only reporting on shim disconnect: the observer's runtime update
  reports `observation:"liveness_only"` with `shim_missing:true` while the
  bound harness verifies live, and returns to `observation:"full"` with
  `shim_missing:false` on a same-H shim reconnect; the endpoint passes both
  optional members through the snapshot unchanged and never derives liveness
  from them;
- deterministic Unix real-process integration and fault-injection tests
  (re-executed fake harness/shim plus a real observer process) covering
  harness SIGKILL/`exit_observed` via poll, observer SIGKILL with endpoint
  grace expiry and same-H restart within grace, all six observer/harness/
  endpoint start-order permutations, same-H shim reconnect without a new
  hello, harness service-definition rewrite, forged shim hellos, injected
  PID-reuse token change, SIGSTOP/SIGCONT, and shim disconnect/reconnect on
  an already-bound harness (simulated plugin removal). A fresh harness
  started without the plugin is not exercised end-to-end by this suite;
  supervisor-only binding and the immediate `shim_missing:true` runtime are
  covered by the attach core/sender unit tests;
- sender unit tests for both `shim_missing` cases: a bound harness without
  its shim on initial supervisor discovery reports `liveness_only` with
  `shim_missing:true` immediately, and a shim disconnect reports the same
  before a same-H reconnect restores `full` with `shim_missing:false`;
- CI jobs running the Unix attach fault-injection suite on `ubuntu-latest`
  and the adapter attach suite (darwin peer-credential path) on
  `macos-latest`, leaving the existing jobs and the Windows job scope
  unchanged;
- documentation wrap-up in `docs/adapters.md` (parent-to-attach upgrade,
  operator commands, liveness-only semantics, threat-model pointers), a short
  attach-mode section in `README.md`, and this status note.

Out of scope for this slice, and for closing M8 as scoped: Windows runtime
fault-injection tests, release tagging, protocol members beyond
`observation`/`shim_missing`, and any edit to harness files. Parent mode
remains supported (Q10) for one minor release.
