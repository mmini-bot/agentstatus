# agentstatus

A small open-source service that exposes the live status of AI agent processes
over the Model Context Protocol (MCP), so that a trusted peer can answer one
question quickly: *is this agent alive, working, stuck, or gone, and what is it
doing?*

Status: **M1 to M5 implemented; M6 part 1 schema and adapter protocol freeze**
(local wrapper; supervisor and adapter
protocol; redaction and the holder level; roster-backed policy backend and
transport security; subscriptions; public roster packages; the fleetview
example; adapter-check and the adapter guide; the Hermes Agent reference
adapter; frozen version-1 schema and adapter protocol; native fuzz targets for
the parsing and authentication surfaces). The milestones are recorded in
[`CHANGELOG.md`](CHANGELOG.md).
The design is in [`docs/design/DESIGN-v2.md`](docs/design/DESIGN-v2.md), the M5
design in [`docs/design/M5-design.md`](docs/design/M5-design.md), its SDK
findings in [`docs/design/M5-sdk-notes.md`](docs/design/M5-sdk-notes.md), the
adapter guide in [`docs/adapters.md`](docs/adapters.md), the frozen version-1
schema in [`docs/schema-v1.md`](docs/schema-v1.md), and the roster wire format
and request authentication specification in
[`docs/roster-spec.md`](docs/roster-spec.md).

## Shape of the design

- Every agent gets its own endpoint process, which is an MCP server.
  There is no central registry and no default aggregation.
- Access is decided by permission level, not by network segment. Five levels
  run from `none` (server info only) to `holder` (sensitive block). M3 grants
  levels 0 through 4; level 4 requires an explicitly named holder, never a
  default.
- Adapters report status over a local Unix socket using a line-delimited JSON
  protocol. A generic wrapper (`agentstatus run -- <command>`) works with any
  harness that has no adapter.
- One supervisor per host starts, restarts and retires endpoint processes. It
  never reads or aggregates status, and endpoints keep running if the
  supervisor stops.

The subcommands are:

```sh
agentstatus run [flags] -- <command> [args...]   # generic wrapper / adapter client
agentstatus serve [flags]                        # standalone per-agent endpoint
agentstatus supervise [flags]                    # per-host supervisor
agentstatus register --agent-id <id> --pid <pid> # dynamic registration client
agentstatus token new [flags]                    # static token generator
agentstatus roster <command> [flags]             # roster helper commands
agentstatus adapter-check [flags] -- <cmd>       # adapter contract checker
agentstatus adapter hermes [flags] -- <cmd>      # Hermes Agent reference sidecar
agentstatus adapter hermes print-shim            # print the Python plugin shim
agentstatus adapter hermes install-shim --dir D  # install the shim and manifest
```

## Build

The pinned MCP SDK is vendored under `vendor/`, so the build works offline with
no module cache:

```sh
GOTOOLCHAIN=go1.26.12 GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o bin/agentstatus ./cmd/agentstatus
```

## Quickstart: single command, embedded endpoint (M1)

Create a static token for one agent. The token is printed once to stderr; the
JSON entry (which stores only its SHA-256 hash) goes to stdout:

```sh
./bin/agentstatus token new --name local-dev --level 3 --agent agent-demo > token.json
```

For a named holder token (used with `agentstatus serve` or the adapter
protocol), add `--level 4` and list the agent IDs in `--holder-for`:

```sh
./bin/agentstatus token new --name local-holder --level 4 \
  --agent agent-demo --holder-for agent-demo > holder.json
```

Run a command with an embedded endpoint and point an MCP client at the printed
Streamable HTTP URL:

```sh
./bin/agentstatus run --agent-id agent-demo --token-file token.json --http 127.0.0.1:0 -- sleep 300
# stderr: agentstatus: MCP endpoint listening on http://127.0.0.1:PORT/mcp
```

Configure any MCP Streamable HTTP client with that URL and the header
`Authorization: Bearer <token>`. The server exposes the resource
`status://self` and the tools `get_status` and `whoami`. HTTP uses stateful
MCP sessions bound to the principal that initialized them, while every request
still authenticates and re-authorizes from scratch, so policy changes apply
immediately within an open session. A request carrying an existing session id
as a different principal gets HTTP 404. The permission level decides what is returned:
level 2 exposes progress, level 3 adds the `runtime` block, and level 4
(`holder`) adds the `sensitive` block when the token explicitly names the
agent in `holder_for`. Without a token file every HTTP caller gets level 0
(server information only); the embedded M1 wrapper keeps its level-0..2
ceiling. For a stdio
client that starts the wrapper itself:

```sh
./bin/agentstatus run --stdio --agent-id agent-stdio -- sleep 300
```

## Quickstart: supervisor, serve and the adapter protocol

Create a config directory with one JSON file per static agent. A registration
names the agent, harness, optional explicit loopback listen address (empty or
`:0` allocates from the supervisor port range), policy file reference, and
retention settings:

```json
{
  "agent_id": "agent-demo",
  "harness": "generic-wrapper",
  "listen": "",
  "token_file": "/home/me/token.json",
  "retention": "24h",
  "stale_after": "15s",
  "lost_after": "60s",
  "hang_after": "10m"
}
```

Start the supervisor. It binds the owner-only control socket, allocates listen
addresses, writes the local index file, and spawns one `agentstatus serve`
process per registration in its own process group:

```sh
./bin/agentstatus supervise --config-dir ./agents --runtime-dir ./run --port-range 20000-20010
```

The index file `./run/index.json` maps agent IDs to endpoint addresses:

```json
{
  "agent-demo": {
    "agent_id": "agent-demo",
    "address": "127.0.0.1:20000",
    "listen": "127.0.0.1:20000",
    "url": "http://127.0.0.1:20000/mcp",
    "adapter_socket": "/abs/run/agents/agent-demo/adapter.sock",
    "pid": 12345,
    "status": "running"
  }
}
```

Dynamic registration uses the control socket, either through the CLI or a direct
JSON line with `agent_id`, `agent_pid` and `agent_start` (the PID start-time
token; `agentstatus register` resolves it from the OS if omitted):

```sh
./bin/agentstatus register --agent-id agent-dynamic --pid 23456 \
  --control-socket ./run/control.sock --retention 24h
```

The response is one JSON line containing `ok`, `address`, `url` and
`adapter_socket`. The control socket is mode 0600 and checks peer user id with
`SO_PEERCRED` on Linux (LOCAL_PEERCRED on macOS with a documented fallback to
connection liveness if LOCAL_PEERPID is unavailable). On Windows the client
presents the sibling `control.sock.token` credential on the connection; see
Windows runtime notes.

Run a generic wrapper as an adapter client for a supervised endpoint instead of
embedding an endpoint:

```sh
# Talk directly to an existing endpoint adapter socket:
./bin/agentstatus run --agent-id agent-demo \
  --adapter-socket ./run/agents/agent-demo/adapter.sock -- sleep 300

# Or register with a supervisor first and use the socket it returns:
./bin/agentstatus run --agent-id agent-dynamic \
  --register --supervisor-socket ./run/control.sock -- sleep 300
```

In both external modes `run` exits with the child's status as soon as the child
exits; the endpoint owns the gone retention period. Without those flags `run`
keeps its M1 behaviour and embeds its own endpoint. When `AGENTSTATUS_ADAPTER_SOCKET`
is set (for example inside `agentstatus adapter-check`) and neither
`--adapter-socket` nor `--register` is given, `run` uses that socket as its
adapter socket.

### `agentstatus serve`

`serve` is the standalone endpoint process for one agent. It can be configured
by a JSON config file generated by the supervisor (`--config path`) or by the
same flags M1 already has (`--agent-id`, `--token-file`, `--http`,
`--tls-cert`, `--tls-key`, `--stdio`,
`--stdio-level`, `--stale-after`, `--lost-after`, `--hang-after`, `--retention`,
and so on), plus `--runtime-dir`, `--adapter-socket`, `--state-file`,
`--pid-file`, `--status-socket`, `--reattach-on-gone` and `--attach` (JSON
`reattach_on_gone`; standalone `serve` defaults false). It serves the same snapshot,
field-level filtering, stateful Streamable HTTP sessions on loopback, strict
RFC 6750 bearer parsing, fail-closed level 0 policy, MCP tools and resource
subscriptions as M1/M4, now with level 3 runtime visibility and the M2 states:

| Effective state | Condition |
|---|---|
| `available` | process alive, heartbeat fresh, adapter reports idle |
| `busy` | process alive, heartbeat fresh, adapter reports busy, no hang |
| `stalled` | process alive, heartbeat fresh, hang suspected |
| `unresponsive` | process alive, adapter alive, heartbeat older than `lost` |
| `unobserved` | process alive, adapter dead or disconnected |
| `gone` | process does not exist or PID start time mismatch |
| `unknown` | no adapter `hello` yet, no PID, or heartbeat stale but not lost |

Rules are applied pessimistically. A stale heartbeat never yields `available`
or `busy`; between `stale` and `lost` the state fails closed to `unknown` and
`heartbeat_age_ms` is reported at level 2. When the adapter declared `progress`,
busy with no progress change longer than `hang_after` (default 10 minutes) sets
`hang_suspected` and reports `stalled`; the generic wrapper keeps its M1
output/CPU inactivity signal. The runtime block reports `harness`,
`harness_version`, `model`, `host`, `pid`, `started_at`, `rss_bytes`, and
`exit_code`/`signal` when known. Level 4 is granted by `serve` only to a
policy decision with `Holder == true`; a backend that returns level 4 without
that flag is capped at level 3 and the endpoint logs a warning.

A stdio client attaches read-only to a running endpoint's state:

```sh
./bin/agentstatus serve --stdio --attach agent-demo --stdio-level 3 --runtime-dir ./run
```

The attachment also supports resource subscriptions; it receives snapshot
version and change-key updates from the endpoint over its private local status
socket, so notifications are event-driven rather than polled.

The endpoint persists its last non-sensitive snapshot to the runtime directory
(owner-only, at most every 5 seconds, with forced writes on the first identity
bind, an elastic re-attach and the gone transition) and reloads it on start, so
a restarted endpoint does not lose progress or runtime information. Sensitive
data is kept in memory only and is never written to disk or logged. Once the
agent is gone and the registration's retention period (default 24 hours) has
passed, the endpoint exits; while it runs it keeps answering with the frozen
`gone` snapshot.

### Elastic static re-attach (M7)

A static registration that omits both `agent_pid` and `agent_start` is
**elastic**: the supervisor derives `reattach_on_gone: true` for its serve
config (standalone `serve` defaults false and can opt in with
`--reattach-on-gone`). A pinned static registration (with either identity field)
and every dynamic registration keep lifetime identity pinning.

For an elastic endpoint, the `(pid, start_token)` identity is pinned while the
bound process is verified alive. After the process is positively confirmed
gone, a new adapter `hello` naming a different live PID (or the same PID with a
new start token) is accepted in place during gone retention: the endpoint
clears gone state, process/progress/heartbeat evidence, process-derived runtime
(`pid`, `started_at`, `exit_code`, `signal`, `rss_bytes`, model/version),
sensitive data and withheld state, keeps the configured `harness`/`host`, sets
availability `unknown` until a fresh heartbeat, and persists the new identity
immediately. The retention timer restarts in full for the new incarnation;
a dead new PID does not extend retention. Open `status://self` subscriptions
stay connected and receive the new snapshot; old sensitive data is never
resurrected. A pinned endpoint rejects a new identity after gone with the
additive reason `re-attach not allowed for pinned agent identity`, and the other
additive reasons are `cannot confirm monitored process is gone for re-attach`,
`new agent process is not alive for re-attach` and `re-attach not allowed after
retention expired` (see [`docs/schema-v1.md`](docs/schema-v1.md) and the
generated table in [`docs/adapters.md`](docs/adapters.md)).

On retention expiry a dynamic registration retires as before (index entry,
runtime directory and `registration.json` removed). A still-registered static
agent is desired state: the supervisor stops the old endpoint, removes its full
runtime state including `state.json` and the retention marker, keeps the
effective listen address and index entry, resets `agentState`, clears backoff
and failures, and spawns a fresh `serve` on the same address (elastic starts
unbound; pinned starts from its configured identity). A supervisor restart with
the retention marker takes the same fresh path. A `serve` restart before
retention restores the gone state and original `gone_at` from `state.json`,
preserving remaining retention and elastic eligibility.

### Resource subscriptions (M5 S0-S4)

The endpoint advertises `resources.subscribe` with
`resources.listChanged: false` when subscriptions are enabled (the default).
Clients call `resources/subscribe` and `resources/unsubscribe` for
`status://self`; any other URI gets the MCP resource-not-found error (-32002).
Subscribe is idempotent per session, unsubscribe is idempotent, a subscribe at
level 0 gets the same refusal as a level-0 read, and both require at least
level 1. A policy backend that does not implement re-authorization logs a
configuration warning and refuses subscribe requests.

Notifications use the standard content-free payload:

```json
{"jsonrpc":"2.0","method":"notifications/resources/updated",
 "params":{"uri":"status://self"}}
```

The client calls `resources/read` to obtain the snapshot; that read is
authenticated and filtered at the caller's level as usual. Change detection is
computed per level from the read path's own projection with volatile fields
excluded (`availability.heartbeat_age_ms`, `progress.last_progress_age_ms`,
`runtime.rss_bytes`) and a hidden heartbeat band (`fresh`, `stale`, `lost`)
included for level 2 and above. A change visible only to a higher level never
notifies a lower-level subscriber.

Coalescing is a leading edge plus a single trailing edge with a minimum of one
second between sends measured from the start of a send (`>=` at the boundary).
Bursts are merged and a burst returning to the last-notified state sends
nothing. There is no notification at subscribe time. The send interval is
configurable from 1 s to 60 s and cannot go below 1 s.

Re-authorization runs before every send, at the authorization deadline, on a
policy change (roster install, fork state, token reload) and on a 15 s sweep
that catches wall-clock jumps. A credential failure never falls back to the
role baseline. When the level drops to 0 (for example the credential reaches
`not_after + skew`, is revoked, the roster expires or enters fork state, or a
static token entry is deleted), the subscription is removed at once, a
best-effort closing notification is sent with
`params._meta["agentstatus/subscription"] = "closed"` (no reason is sent on the
wire; the reason is logged with the principal and subscription id), and the
MCP session is closed after a 2 s grace period. Later requests with that
session id get HTTP 404.

Sessions are bound to their initializing principal; the same principal may
present a different credential on later requests, and no other principal can
reuse the session id (GET and POST both get 404). Notifications go on the
standalone Streamable HTTP GET stream, or over stdio for local attach. The
endpoint uses no event store; a dropped stream does not end the session, and
notifications while no stream is open are skipped rather than buffered (the
client re-reads on reconnect). A client whose stream write blocks longer than
the send-block maximum is closed as a slow consumer.

Idle sessions (no request and no open stream) are closed after the idle
timeout. Session disconnects (DELETE, idle timeout, slow consumer, level-0
closure or stdio EOF) remove the subscription. An endpoint restart invalidates
all session ids: clients get 404 and must initialize and subscribe again.

The defaults and configurable limits are:

| Setting | JSON key under `subscriptions` | Flag | Default | Range |
|---|---|---|---|---|
| Enable subscriptions | `enabled` | `--subscriptions-enabled` | `true` | bool |
| Minimum send interval | `min_interval` | `--subscription-min-interval` | `1s` | 1s-60s |
| Subscribed sessions per principal | `max_subscriptions_per_principal` | `--max-subscriptions-per-principal` | `4` | 1-64 |
| Subscriptions per endpoint | `max_subscriptions_per_endpoint` | `--max-subscriptions-per-endpoint` | `256` | 1-4096 |
| MCP sessions per endpoint | `max_sessions` | `--max-sessions` | `512` | 1-8192 |
| Idle session timeout | `idle_timeout` | `--session-idle-timeout` | `10m` | 1m-24h |
| Maximum blocked send | `max_send_block` | `--max-send-block` | `10s` | 1s-60s |
| Notification workers | `workers` | `--notify-workers` | `8` | positive |

`enabled: false` removes the subscribe capability and makes
`resources/subscribe` return method not found. Exceeding the per-principal or
per-endpoint subscription caps returns JSON-RPC error -32000 with message
`subscription limit reached` and creates no state. A new `initialize` beyond
the session cap is refused with HTTP 503 and `Retry-After: 5`.

In a serve JSON config the settings live under `subscriptions`:

```json
{
  "agent_id": "agent-demo",
  "subscriptions": {
    "enabled": true,
    "min_interval": "1s",
    "max_subscriptions_per_principal": 4,
    "max_subscriptions_per_endpoint": 256,
    "max_sessions": 512,
    "idle_timeout": "10m",
    "max_send_block": "10s",
    "workers": 8
  }
}
```

They can also be set on a static supervisor registration under the same
`subscriptions` key; `serve` flags override config file values.

### Supervisor behaviour

For each static or dynamic registration the supervisor allocates a listen
address (configured port range or explicit address), creates the agent runtime
directory and adapter socket, and spawns `agentstatus serve --config ...` in its
own process group. If an endpoint exits unexpectedly it is restarted with
exponential backoff: 1s doubling to 60s. After 10 failures within 10 minutes the
registration is marked `failed` in the index with a reason and the supervisor
logs why it gave up. An endpoint that exits normally (retention reached) is
retired and its index entry and runtime directory are removed. If the
supervisor itself stops or crashes, endpoints keep running; on restart the
supervisor re-adopts them through the PID files in the runtime directory.

All thresholds and backoff values have flags (see `agentstatus supervise --help`);
the defaults match the design (`--restart-base 1s`, `--restart-max 60s`,
`--failure-window 10m`, `--failure-threshold 10`).

### Adapter socket protocol

Adapters send one JSON object per line over the endpoint's adapter Unix socket
(mode 0600, peer user id verified on Unix, socket token verified on Windows).
The adapter socket protocol is frozen at version 1 (M6 part 1); its messages,
reply shapes and rejection reasons are in
[`docs/schema-v1.md`](docs/schema-v1.md). The first message must be `hello`:

```json
{"type":"hello","adapter":"generic-wrapper","version":"0.3.0","signals":["heartbeat","process","runtime"],"agent_pid":41822,"agent_start":"..."}
{"type":"heartbeat","seq":1,"state":"busy"}
{"type":"progress","phase":"testing","step":14,"steps_total":20}
{"type":"runtime","harness":"generic-wrapper","harness_version":"0.3.0","model":"example-model","host":"build-node-2","pid":41822,"started_at":"2026-12-27T09:02:11Z","rss_bytes":512000000}
{"type":"summary","text":"short summary"}
{"type":"work_items","items":["issue#123"]}
{"type":"operator","operator":"on-call name"}
```

Rules:

- `hello` must come first and declares the signals the adapter will send.
  Allowed signals are `heartbeat` (required), `process`, `progress`, `runtime`,
  `summary`, `work_items`, `operator`, and `activity`.
- Messages for undeclared signals are rejected. Unknown fields and invalid
  types or values are rejected. Every string field has a length limit; the
  summary text is capped at 2 KiB (`2048` bytes).
- Each message gets a reply line: `{"ok":true}` or
  `{"ok":false,"rejected":["field.path"],"reason":"..."}`. For example an
  oversized summary is rejected with `rejected:["sensitive.conversation_summary"]`
  and a reason; a secret-bearing field is rejected with
  `rejected:["sensitive.conversation_summary"]`, `reason:"redaction"`.
- `summary`, `work_items` and `operator` are validated, redacted at ingestion,
  and stored in the in-memory level-4 `sensitive` block
  (`conversation_summary`, `work_items`, `operator`).
- On Unix the endpoint records the adapter's own PID from the kernel peer
  credentials separately from the `agent_pid` announced in `hello`, so adapter
  death (`unobserved` while the agent lives) and agent death (`gone`) stay
  distinct. On Windows the connection is authenticated with the adapter socket
  token instead, and the adapter PID is not derived from peer credentials.
- The client library in `internal/adapter` reconnects and sends `hello` again if
  the endpoint restarts.

### Checking an adapter: `agentstatus adapter-check` (M5 S7)

`agentstatus adapter-check` acts as a fake endpoint for any adapter. It creates
a temporary 0600 Unix socket, passes the path to the adapter command in
`AGENTSTATUS_ADAPTER_SOCKET`, runs the command for `--duration` (default 30 s),
and validates its messages with the same ingestion validator the real endpoint
uses. It prints `PASS`/`FAIL` per check, or a JSON report with `--json`, and
exits 0 only if every check passes:

```sh
agentstatus adapter-check [--strict] [--duration 30s] [--reject PATH]... \
    [--drop-after N] [--json] -- <adapter command> [args...]
```

Checks cover `hello` first, schema validation, declared signals, the heartbeat
interval against the default thresholds (at most 5 s), ingestion validation,
and, with `--strict`, that no field is sent faster than the endpoint's 1 s
notification coalescing interval. `--reject PATH` answers `ok:false` for a
path to verify the adapter does not hot-loop on rejection; `--drop-after N`
closes the socket after N messages to verify reconnect with a fresh `hello`.
The generic wrapper passes strict mode directly:

```sh
agentstatus adapter-check --strict --duration 5s -- \
  agentstatus run --agent-id agent-check -- sleep 30
```

The full guide, generated message reference tables, rejection rules, privacy
checklist and testing instructions are in
[`docs/adapters.md`](docs/adapters.md). The reference tables in that guide are
generated from the endpoint field definitions and the adapter schema by
`go generate ./internal/adapter`; a test fails if the committed tables drift.

### Hermes Agent reference adapter (M5 S8)

The reference adapter for Hermes Agent is a Go sidecar plus a thin
standard-library Python plugin shim:

```sh
agentstatus adapter hermes --agent-id agent-build \
  --adapter-socket ./run/agents/agent-build/adapter.sock \
  [--operator NAME] [--tool-hang-after 30m] [--shim-wait 10s] \
  -- hermes [args...]
```

The sidecar is the parent of the harness, creates a private event socket
exported as `AGENTSTATUS_HERMES_EVENTS`, validates the version-1 shim events,
and reports hello/heartbeat/progress/runtime/operator to the endpoint socket
(or registers with `--register` using harness kind `hermes-agent`). The shim
is installed with `agentstatus adapter hermes install-shim --dir DIR` (or
printed with `print-shim`); it binds only Hermes observer hooks, hashes session
ids, never forwards prompts, messages, arguments, results or paths, and fails
loudly if the verified hook surface is missing. The shim never sends
`summary` or `work_items`. See
[`adapters/hermes/README.md`](adapters/hermes/README.md), the worked example
in part 10 of [`docs/adapters.md`](docs/adapters.md), and the verified surface
in [`adapters/hermes/SURFACE.md`](adapters/hermes/SURFACE.md).

### Hermes attach mode (M8)

Attach mode runs the Hermes sidecar as its own observer service next to the
harness instead of as its parent, so the harness installer can rewrite its own
service definition without breaking observation. Install/upgrade the endpoint
first (attach-mode members are additive and rejected by older endpoints), then
use `agentstatus adapter hermes migrate --agent-id ID` (idempotent, `--plan`
writes nothing) to write `observer-shim.json` and render our own observer
service definition; the harness definition is never edited. The observer
publishes an owner-only discovery record and a per-install shim token, verifies
the harness through OS peer credentials plus start-token checks, and is checked
with `agentstatus adapter hermes doctor --agent-id ID`. If the shim disconnects
while the harness stays bound, the snapshot reports `observation:"liveness_only"`
with `shim_missing:true` and remains live; a same-H shim reconnect returns to
`observation:"full"` with `shim_missing:false`. The same missing-shim flags
are reported immediately when a bound harness is seen before its first shim
connection. See
[`docs/adapters.md`](docs/adapters.md#107-attach-mode-observer-operations) for
the operator commands and upgrade/rollback steps, and
[`docs/design/M8-attach-design.md`](docs/design/M8-attach-design.md) for the
design and threat model.

### Runtime directory layout

The default runtime directory is `$XDG_RUNTIME_DIR/agentstatus` on Linux,
falling back to `os.TempDir()/agentstatus-<uid>` (typically
`$TMPDIR/agentstatus-<uid>`) when `XDG_RUNTIME_DIR` is unset. On macOS it is
`/tmp/agentstatus-<uid>`: `/tmp` is a short alias for `/private/tmp`, and
`sockaddr_un.sun_path` is limited to 104 bytes on macOS. On Windows it falls
back to `os.TempDir()/agentstatus-<uid>` where `os.Getuid()` is -1; pass an
explicit short `--runtime-dir` under a protected directory on Windows. It and
every agent directory are mode 0700; sockets, state, PID and index files are
mode 0600: owner only on Unix. On Windows file modes do not set NTFS ACLs, so
restrict the runtime directory ACL to the agent user as described under
Windows runtime notes below; token credential files additionally receive their
own verified owner-only DACL when they are created.

If `<runtime-dir>/agents/<agent-id>/adapter.sock` would exceed the platform
Unix socket path limit (103 usable bytes on macOS and Windows, 107 on Linux),
the agent directory component is shortened deterministically to the first 8
characters of the id, `~`, and the first 16 hex digits of `SHA-256(agent-id)`,
trimmed further only if the runtime directory itself leaves less room. Short
ids keep `<agent-id>` as the directory name. Since `~` is not allowed in a
validated agent id, shortened directories cannot collide with regular agent-id
directories; the full agent id remains in config, registration and identity
files.

```
<runtime-dir>/
  control.sock                 supervisor control socket (0600)
  index.json                   local agent-id -> endpoint address index (0600)
  agents/
    <agent-id or shortened-agent-dir>/
      config.json              generated serve config (0600)
      registration.json        supervisor registration record (0600)
      adapter.sock             adapter protocol socket (0600)
      status.sock              local read-only snapshot socket for --attach (0600)
      state.json               persisted non-sensitive snapshot/state (0600)
      endpoint.pid             endpoint PID (0600)
      endpoint.pid.start       endpoint PID start-time token (0600)
      endpoint.log             endpoint stdout/stderr log (0600)
```

The index file is for local tooling only and is never served on the network.
The control socket and adapter/status sockets check the peer user identity and
reject other users: uid on Linux and macOS, and a constant-time token handshake
on Windows. On Windows each socket server also creates a sibling
`<socket>.token` file while it runs (for example `control.sock.token`,
`adapter.sock.token`, `status.sock.token`, and `events.sock.token`) and removes
it when the server stops; on Windows the token file gets a protected DACL
granting full access only to the current user SID, applied at file creation and
verified before any token bytes are written, and creation fails closed if that
cannot be done. Unix creates no token files.

## Redaction and the holder level (M3)

Every free-text adapter field (summary, work items, operator, progress phase,
and runtime text fields) runs through the redaction detector set at ingestion:

- private key headers;
- common API key and token formats, JWT-shaped strings, and
  credential-bearing URLs (`scheme://user:pass@`);
- high-entropy runs above a configurable threshold;
- long base64 and hex blobs;
- email addresses outside a configurable domain allowlist (the default list is
  empty, so all email addresses are rejected);
- configurable operator-supplied RE2 regular expressions.

Detectors scan normalized text: Unicode NFKC, removal of zero-width and
formatting characters, collapsed whitespace, percent decoding, and one level
of base64 decoding of candidate runs. All regular expressions use Go's linear
time `regexp` engine. The rules are reject-don't-mask: if any detector matches,
the whole field is rejected, is not stored, and is never partially masked. The
adapter receives `{"ok":false,"rejected":["field.path"],"reason":"redaction"}`
and the snapshot's `withheld` array lists the field path only, never content.

The `sensitive` block is assigned to level 4 (`holder`) by the field-level
table. Levels 0 through 3 never return it. Level 4 requires a policy decision
with `Holder == true`; static-token entries become holders only when the
requesting agent ID exactly matches an entry in `holder_for`. A token is never
a holder by default, wildcards do not act as holders, and expired or revoked
entries remain refused. A backend that returns level 4 without the holder flag
is capped at level 3 and logs a warning.

When the agent is observed gone, the sensitive block is dropped from memory
immediately. A holder then receives `"withheld":["sensitive"]` with
`"withheld_reason":"agent_gone"`, and the sensitive block is never served
afterwards. Sensitive fields are never persisted to `state.json` and never
written to logs.

Redaction settings can be supplied in the `serve` JSON config under
`redaction` (`high_entropy_threshold`, `high_entropy_min_length`,
`long_base64_min_length`, `long_hex_min_length`, `email_allowlist`,
`operator_patterns`) or through the `serve` flags `--redact-pattern`,
`--email-allowlist`, `--entropy-threshold`, `--entropy-min-length`,
`--base64-min-length` and `--hex-min-length`.

### Redaction corpus and CI

`testdata/redaction/bad/` contains synthetic secrets in every supported format
and variants split across lines, URL-encoded, base64-wrapped, zero-width
padded, and mixed case. Every entry must be rejected. `testdata/redaction/good/`
contains realistic summaries that must be accepted, with
`testdata/redaction/good/baseline.txt` recording the accepted baseline; a drop
fails the test. The corpus contains no real secrets.

CI (`.github/workflows/ci.yml`) runs on `ubuntu-latest` with Go 1.26.x:
`gofmt -l .` must be empty, then `go vet ./...`,
`CGO_ENABLED=0 go build ./...` and `go test ./...` with `-mod=vendor` and the
offline toolchain/vendor environment. A separate fuzz job runs each native
fuzz target over its seed corpus only (`go test -run='^Fuzz'` across the five
packages) so parser and authentication regressions surface without long CI
time. Active mutation fuzzing is reserved for the separate manual
`workflow_dispatch` job `fuzz-mutation`.

## Roster-backed policy backend (M4 part A)

The roster backend is specified in [`docs/roster-spec.md`](docs/roster-spec.md).
Point a standalone endpoint at a signed roster, its canonical anchor, and the
local node id:

```sh
./bin/agentstatus serve --agent-id agent-build --http 127.0.0.1:8443 \
  --tls-cert /etc/agentstatus/server.crt \
  --tls-key /etc/agentstatus/server.key \
  --roster /etc/agentstatus/roster.json \
  --roster-anchor /etc/agentstatus/anchor.json \
  --node-id node-a
```

The same settings can be placed in the `serve` JSON config, either at the top
level (`roster_file`, `anchor_file`, `node_id`, `tls_cert_file`, `tls_key_file`,
`scope_table`,
`role_baseline`, `roster_skew`, `nonce_capacity`, `nonce_per_node_capacity`,
`request_body_limit`, `suppress_error_codes`) or in the `policy` object with
`"backend": "roster"`.
`scope_table` maps credential scope names to levels 0-4 (the defaults are
`observe`=1, `read`=2, `operate`=3, `hold`=4); `role_baseline` maps role names
to levels 0-3 (the default is empty and a mapping to level 4 is refused at
startup). The roster file is reloaded when its modification time changes or on
`SIGHUP`. Every HTTP request must carry one `AgentStatus-Auth` header; the
audience is `<agent-id>@<host from the owning node listen address>`, and the
body digest covers the raw request body.

The roster backend requires TLS on every listener, including loopback. See
[Transport security](#transport-security-m4-part-b) for the certificate and
pin configuration.

### Roster-backed dynamic registrations (M7)

`supervise` accepts roster defaults matching `serve`: `--roster` (alias
`--roster-file`), `--roster-anchor` (aliases `--anchor-file`, `--anchor`),
`--node-id`, repeatable `--scope name=level` and `--role-baseline role=level`,
`--roster-skew`, `--nonce-capacity`, `--nonce-per-node-capacity`,
`--request-body-limit` and `--suppress-error-codes`. When roster defaults are
configured they must be complete: a roster file, an anchor file, a valid
`node_id` and both `--tls-cert` and `--tls-key`; incomplete defaults fail
`supervise` startup. Unset scalar defaults are 60s skew, 65536 total and 4096
per-node nonce capacity, and a 1 MiB request body limit, matching
`policy.NewRosterProvider`. The same fields can be set per static registration
under the `registration.json`/static-file names (`roster_file`, `anchor_file`,
`node_id`, `scope_table`, `role_baseline`, `roster_skew`, `nonce_capacity`,
`nonce_per_node_capacity`, `request_body_limit`, `suppress_error_codes`).

The merge order is supervisor defaults, then non-zero per-registration scalar
or string values; a non-nil per-registration `scope_table` or `role_baseline`
map replaces the default map instead of merging. An explicit static-token
`policy` or `token_file` suppresses inherited roster defaults for that
registration, while a registration selecting both roster and static-token
settings is rejected before any endpoint is spawned. Merged values are copied
into the generated `serve` config (`config.json`) and persisted in a dynamic
registration's `registration.json`.

`register` accepts the same roster and level-map flags plus its existing
`--tls-cert`/`--tls-key` overrides. A dynamic `agent_id` is accepted only when
it already exists in the currently verified roster, its `agent.node` equals the
configured `node_id`, and that node has a valid `listen`. Add the agent with
`roster agent add` and sign/distribute the roster before calling `register`;
online roster auto-provisioning is out of scope. Invalid or unavailable
rosters are rejected on the control socket with `roster_unavailable`, and
missing or unowned agents with `roster_agent_not_owned`, before any runtime
directory or endpoint is created. The dynamic TLS certificate's SPKI pin must
appear in the owned node's roster entry (the endpoint's transport check is the
final guard), and dynamic `--listen` must be reachable at the node's roster
`listen` or through an operator proxy (a mismatch is logged as a warning; roster
clients dial the node address from the roster). Later roster changes that
remove or reassign the agent make endpoint requests fail closed with `401
bad_audience`, and a new `register` for the agent is rejected, until a corrected
roster is distributed.

Roster helper commands follow section 7.3 of the specification:

```sh
./bin/agentstatus roster keygen --out coord-1
./bin/agentstatus roster keygen --out coord-2
./bin/agentstatus roster keygen --out node-a
./bin/agentstatus roster keygen --out node-b
./bin/agentstatus roster keygen --out node-c
./bin/agentstatus roster init --signing-key coord-1.pub --signing-key coord-2.pub --threshold 1 --out draft.json
./bin/agentstatus roster node add --draft draft.json --id node-a \
  --key node-a.pub --role agent-host --listen node-a.example.net:8443
./bin/agentstatus roster node add --draft draft.json --id node-b --key node-b.pub --role operator
./bin/agentstatus roster node add --draft draft.json --id node-c --key node-c.pub
./bin/agentstatus roster agent add --draft draft.json --id agent-build --node node-a
./bin/agentstatus roster holder add --draft draft.json --agent agent-build --node node-b
./bin/agentstatus roster cred issue --draft draft.json --id cred-read-1 \
  --node node-c --scope read --agent agent-build --valid-for 14d
./bin/agentstatus roster cred issue --draft draft.json --id cred-old-1 \
  --node node-c --scope observe --agent agent-build --valid-for 1d
./bin/agentstatus roster cred revoke --draft draft.json --id cred-old-1
./bin/agentstatus roster sign --draft draft.json --key coord-1.key \
  --seq 1 --valid-for 30d --out roster.json
./bin/agentstatus roster sign --roster roster.json --key coord-2.key --out roster2.json
./bin/agentstatus roster export-anchor --roster roster.json --prev roster.json --out anchor.json
./bin/agentstatus roster verify roster.json --anchor anchor.json
./bin/agentstatus roster list roster.json --anchor anchor.json --kind agents
```

Private key files are written with mode 0600 and are never printed. JSON and
command output go to stdout; diagnostics go to stderr. The synthetic test
vectors for section 8 live in `testdata/roster/` and can be run with
`agentstatus roster vectors testdata/roster`.

## Transport security (M4 part B)

The endpoint transport rules come from section 6 of the roster specification:

- TLS 1.3 is the minimum version; TLS 1.2 and earlier are refused.
- With the roster backend, TLS is required on every listener, including
  loopback.
- With the static-token backend, plain HTTP is allowed only on a loopback
  listener (`127.0.0.0/8` or `::1`). A non-loopback listener requires TLS.
- A roster-backed endpoint accepts a self-signed certificate only when its SPKI
  pin appears in the owning node's `tls_spki_sha256` list in the usable roster.
- Loopback-only TLS listeners keep loopback Host and Origin restrictions.
  External TLS listeners accept only explicitly authorized authorities from
  `allowed_hosts` (or `allowed_authorities`) and authorized origins from
  `allowed_origins`; roster-backed endpoints also authorize the owning node's
  roster `listen` authority. Allowed hosts are read once at endpoint startup,
  including the owning node's roster `listen` authority from the current
  roster snapshot; changing `allowed_hosts` or the node's `listen` authority
  requires restarting the endpoint.
- Configuring TLS without a listen address, or binding a non-loopback listener
  without TLS, is a startup error and nothing is left listening.

Certificate and key settings are PEM files. In the `serve` JSON config they
are `tls_cert_file` and `tls_key_file`. The matching `serve` flags are
`--tls-cert` and `--tls-key` (aliases `--tls-cert-file` and `--tls-key-file`).
Supervisor registrations use the same `tls_cert_file` and `tls_key_file`
fields; `supervise` accepts `--tls-cert` and `--tls-key` as defaults for
registrations that do not set them, and `register` accepts the same flags for
dynamic registrations. TLS endpoints advertise and log an `https://` URL.

For example, a roster-backed endpoint on any interface:

```sh
./bin/agentstatus serve --agent-id agent-build --http 0.0.0.0:8443 \
  --tls-cert /etc/agentstatus/server.crt \
  --tls-key /etc/agentstatus/server.key \
  --roster /etc/agentstatus/roster.json \
  --roster-anchor /etc/agentstatus/anchor.json \
  --node-id node-a
```

or in a static supervisor registration:

```json
{
  "agent_id": "agent-build",
  "harness": "generic-wrapper",
  "listen": "0.0.0.0:8443",
  "tls_cert_file": "/etc/agentstatus/server.crt",
  "tls_key_file": "/etc/agentstatus/server.key",
  "policy": {
    "backend": "roster",
    "roster_file": "/etc/agentstatus/roster.json",
    "anchor_file": "/etc/agentstatus/anchor.json",
    "node_id": "node-a"
  }
}
```

### Publishing a certificate pin

The pin is the lowercase hex SHA-256 of the DER SubjectPublicKeyInfo of the
server's leaf certificate. Print it with the roster helper, then add or update
it on the owning node in the roster:

```sh
./bin/agentstatus roster pin --cert /etc/agentstatus/server.crt
# prints one line of 64 hex characters, for example:
# 4f0c...

./bin/agentstatus roster node add --draft draft.json --id node-a \
  --key node-a.pub --role agent-host --listen node-a.example.net:8443 \
  --pin 4f0c...
```

`node add` and `node update` accept up to two `--pin` values. The second pin
supports certificate rollover: publish the new pin next to the old one, deploy
the new certificate, then remove the old pin in the next signed roster. The
roster backend's server certificate may be self-signed because clients pin its
SPKI hash.

### How a client verifies

Clients verify rosters and look up nodes, agents, credentials and pins with
the public `roster` package, and sign requests or build pinned TLS transports
with the public `rosterauth` package. Both packages import only the Go
standard library and implement the frozen version-1 roster and request
authentication wire format in [`docs/roster-spec.md`](docs/roster-spec.md).
For example:

```go
target, err := rosterauth.Target{
    AgentID: agentID, NodeID: nodeID, Listen: node.Listen,
    Host: host, Port: port, Pins: node.TLSSPKISHA256,
}.TLSConfig(roots) // roots nil selects system roots
if err != nil {
    return err
}
```

When the owning node lists `tls_spki_sha256` pins, the client requires TLS 1.3,
computes SHA-256 over the DER SubjectPublicKeyInfo of the leaf certificate on
every connection, and refuses the connection unless one of the roster pins
matches. Pinning replaces chain, hostname and certificate-date validation for
that connection. There is no trust on first use, and session resumption is
disabled so a later connection re-verifies the certificate; rotating the
server certificate without publishing the new pin therefore refuses old-pin
clients. When the node has a `listen` address but lists no pins, the client
falls back to standard certificate validation against its configured roots and
the `listen` host name. Request signatures (`AgentStatus-Auth`) still
authenticate the caller over the TLS channel.

`rosterauth.NewRoundTripper` returns an `http.RoundTripper` that signs every
request with a fresh `AgentStatus-Auth` header and applies the same TLS 1.3
pinning or standard-validation rules. The internal compatibility helpers
mirror the same target, dialer and roster-client behavior for in-tree tests.

## Fleet-view example (M5 S5-S6, S9)

The example consumer lives in
[`examples/fleetview`](examples/fleetview/README.md). It verifies a roster
locally, signs every MCP request over pinned HTTPS and prints a text table or
`--json` array. With `--watch` it keeps one session per selected agent,
subscribes to `status://self` over the public MCP subscriptions interface,
redraws on each `notifications/resources/updated`, emits one JSON object per
change (NDJSON) with `--json`, re-sessions on a closing marker or session
404, shows unknown while reconnecting with 1 s to 60 s backoff, is capped at
64 agents, and deletes every session on Ctrl-C before exiting 0. Build it with
`go build ./examples/fleetview`; see its README for usage, input formats,
exit codes and what it must not do.

## Init system files

Example unit files are in `contrib/`:

- `contrib/agentstatus-supervisor.service` (systemd)
- `contrib/com.agentstatus.supervisor.plist` (launchd)
- `contrib/agentstatus-supervisor-task.ps1` (Windows Task Scheduler helper)

They use `KillMode=process` / non-cascading stop semantics so endpoints keep
running when the supervisor stops and are re-adopted when it starts again.
On macOS the launchd plist relies on the default `/tmp/agentstatus-<uid>`
runtime directory. Do not pass a long `--runtime-dir` (for example under
`$TMPDIR`/`/var/folders/...`), because Unix socket paths are capped at 104 bytes.

## Windows runtime notes

Windows 10 1803+ or Windows Server 2019+ is required because the local sockets
use AF_UNIX. The supervisor, endpoints, adapters and sockets otherwise use the
same commands and protocol as Unix.

### Process identity and termination

- `ProcessStartTime` opens the process with `PROCESS_QUERY_LIMITED_INFORMATION`
  and returns the `GetProcessTimes` creation time as a decimal FILETIME token.
  Comparing this token with the PID detects PID reuse for supervisor
  registrations, endpoint adoption, adapter ingestion and started_at checks.
- `ProcessAlive` and `ProcessMatches` require a recorded creation token, check
  `GetExitCodeProcess` and use `WaitForSingleObject` to distinguish a live
  process from one that exited with code 259 (`STILL_ACTIVE`). Access denied,
  missing handles and every other inspection error fail closed (unknown/not
  alive) rather than reporting the process gone.
- CPU ticks come from the same `GetProcessTimes` kernel plus user times in
  100-nanosecond units. Working-set RSS sampling is not implemented on Windows
  and stays zero (unknown).
- Stopping an endpoint or wrapper child uses `TerminateProcess` through
  `os.Process.Kill`. Windows has no deliverable SIGTERM/SIGKILL and no Unix
  process groups here, so termination covers only the direct process, not its
  descendants. Stopping the supervisor leaves endpoints running for adoption
  on the next start, as on Unix.

### Local socket credentials

On Windows `PeerCredentials` fails closed. AF_UNIX sockets expose only the
peer PID through `WSAIoctl(SIO_AF_UNIX_GETPEERPID)`, and Windows provides no
API that binds a process handle or token to the connecting socket. Reopening
that numeric PID to read a user SID can race with PID reuse and authenticate
an unrelated process, so no peer identity is derived from it. `Peer.SameUser`
still compares user SIDs when a `Peer` carries one, and fails closed otherwise.

Windows local socket servers instead use a connection-bound token credential:

- Each socket server (supervisor control socket, endpoint adapter socket,
  endpoint status socket, adapter-check temporary socket, and Hermes shim
  event socket) generates a random 256-bit token at startup and writes it to a
  sibling `<socket>.token` file next to the socket (for example
  `<dir>/control.sock.token`, `<dir>/adapter.sock.token`,
  `<dir>/status.sock.token`, `<dir>/events.sock.token`). The server writes the
  new token atomically and removes the file when it stops. Each start generates
  a new token, so tokens rotate on restart and any previous token stops
  working. Token replacement and cleanup are serialized per path, and cleanup
  removes the file only if it still contains that server's token, so an older
  server cannot delete a replacement credential.
- On Windows, the token file gets its own protected DACL granting full access
  only to the current process user SID in its creation call, and that DACL is
  verified before the token is written; any failure removes the token and
  fails closed. Temporary socket directories created by adapter-check and the
  Hermes shim event server are likewise created with the same protected
  owner-only DACL. `os.Chmod` still does not set NTFS ACLs (it only controls
  the read-only attribute), so AF_UNIX sockets and other runtime files rely on
  the parent runtime directory ACL:
  restrict the runtime directory to the agent user (optionally with
  system/admin) as shown below, and do not place it in a shared or
  world-writable directory. The protection boundary is other Windows users;
  processes running as the same user (and administrators/SYSTEM) are trusted.
- Clients on Windows (the `register` CLI, `run --register`,
  `run --adapter-socket`, `adapter-check` adapter clients, Hermes endpoint and
  shim clients, status snapshot/watch/attach readers, and the supervisor's
  status probe) read the sibling token file for the target socket and present
  the token as the first newline-terminated line of the connection before any
  request, adapter hello, or event line.
- The server reads that bounded first line and compares it with its token in
  constant time. A missing, malformed, or wrong token is rejected and closed
  before any request handler runs. Missing or unreadable token files fail
  closed on the client side, and tokens are never logged.
- Supervisor cleanup removes stale token files left next to dead endpoint
  sockets after a crash; the next server start overwrites any stale file with
  a fresh token either way.

Behavior on Windows:

- Supervisor control sockets, endpoint adapter and status sockets, the
  adapter-check socket and the Hermes shim event socket authenticate with the
  per-socket token instead of peer credentials.
- Unsupported or unavailable peer identity never falls back to trusting a
  numeric PID.

Not checked on Windows:

- UID/GID are not meaningful; there is no root/SYSTEM uid exception.
- Elevation level, integrity level, logon session and group membership beyond
  the user SID are not compared. Same-user processes are trusted, matching the
  Unix model.
- Unix file modes 0600/0700 are not enforced as NTFS ACLs by `os.Chmod` (it
  only controls the read-only attribute on Windows). Sibling `.token`
  credential files get their own protected owner-only DACL applied at creation
  and verified before token bytes are written, and the temporary adapter-check
  and Hermes event socket directories are created with the same owner-only
  DACL. The AF_UNIX sockets and other runtime files still rely on the ACL of
  their parent runtime directory, so put the runtime directory under a
  per-user protected directory or set its ACL explicitly, for example:

  ```powershell
  New-Item -ItemType Directory -Force C:\agentstatus\runtime | Out-Null
  icacls C:\agentstatus\runtime /inheritance:r `
    /grant:r "$env:USERDOMAIN\$env:USERNAME:(OI)(CI)F" `
    "SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F"
  ```

### Locks

The supervisor `supervisor.lock` and endpoint `endpoint.lock` use
`LockFileEx` (`LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATE`). The kernel
releases the lock when its handle closes, including after a crash, so a lock
file left on disk no longer prevents a restart.

### Run the supervisor persistently on Windows

Start the supervisor from a Task Scheduler task rather than directly in an SSH
session so it is not tied to the session. Run these steps once in an elevated
PowerShell prompt (replace paths as needed):

```powershell
# 1. Install the binary and configuration in protected directories.
New-Item -ItemType Directory -Force 'C:\Program Files\agentstatus' | Out-Null
Copy-Item .\agentstatus.exe 'C:\Program Files\agentstatus\agentstatus.exe'
New-Item -ItemType Directory -Force 'C:\ProgramData\agentstatus\agents' | Out-Null

# 2. Create and restrict the runtime directory (short path for AF_UNIX).
New-Item -ItemType Directory -Force 'C:\agentstatus\runtime' | Out-Null
icacls 'C:\agentstatus\runtime' /inheritance:r `
  /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)F" `
  "SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F"

# 3. Register an at-startup task that runs whether the user is logged on or
#    not (S4U, no stored password) and keeps no execution time limit.
$bin = 'C:\Program Files\agentstatus\agentstatus.exe'
$args = 'supervise --config-dir "C:\ProgramData\agentstatus\agents" --runtime-dir "C:\agentstatus\runtime"'
$action = New-ScheduledTaskAction -Execute $bin -Argument $args
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType S4U -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
  -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
  -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'agentstatus-supervisor' -Action $action `
  -Trigger $trigger -Principal $principal -Settings $settings -Force
Start-ScheduledTask -TaskName 'agentstatus-supervisor'
```

Alternatively, on a host where the user logs on interactively, run
`contrib/agentstatus-supervisor-task.ps1` with `-AtLogon` (or without it in an
elevated prompt for the at-startup S4U task) to register the same task.
`Get-ScheduledTaskInfo -TaskName agentstatus-supervisor` and
`Get-ScheduledTask -TaskName agentstatus-supervisor` show status; the endpoint
logs are under `<runtime-dir>\agents\<agent-id>\endpoint.log`. To upgrade, stop
the task (`Stop-ScheduledTask`), replace the binary, and start it again:
endpoints keep running and are re-adopted when the supervisor restarts.

## Licence

Apache License 2.0. See [`LICENSE`](LICENSE).
