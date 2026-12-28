# Writing an AgentStatus adapter

This guide is for anyone who wants an AI agent harness to report live status to
an AgentStatus endpoint. It covers the adapter protocol, the availability rules
the endpoint derives from it, privacy requirements, and how to test an adapter
with `agentstatus adapter-check`. The reference tables in part 4 are generated
from the endpoint field definitions and the adapter message schema, so they are
the authoritative wire reference.

The worked example for the Hermes Agent reference adapter (outline item 10)
will be added together with that adapter.

## 1. What an adapter is

An adapter is the endpoint's only source of agent state. The endpoint itself
owns policy, filtering, persistence, subscriptions and the MCP surface; it
learns nothing about the agent except through the adapter socket. If the
adapter is silent and the agent process is still alive, the endpoint reports
`unobserved` (or `unknown`/`unresponsive` while heartbeats are stale), never
`available` or `busy`.

There are three deployment shapes:

| Shape | Description | When to use it |
|---|---|---|
| Built into the harness | The harness writes the line-delimited JSON protocol directly to the endpoint's Unix socket. | The harness is written in Go, or you can maintain an in-process plugin with direct socket access. |
| Sidecar plus a thin shim | A small adapter process owns process tracking, protocol handling and rate limiting; a tiny hook in the harness reports names and boundaries to the sidecar over a private socket. | The harness is not written in Go. This is the preferred shape: the privacy boundary and protocol logic stay in testable Go code. |
| Generic wrapper | `agentstatus run -- <command>` launches the harness, forwards its stdio, samples output/CPU activity and reports process-level availability. | The harness has no usable hook surface. The wrapper provides availability only, not progress intent. |

Prefer the sidecar shape when the harness is not written in Go. Keep the shim
minimal: it should forward event names and boundaries (turn start/end, tool
start/end, model name, version), never prompts, messages, tool arguments,
results or paths.

## 2. Before you start

**Socket discovery.** The endpoint creates its adapter socket under its
private runtime directory, for example
`<runtime-dir>/agents/<agent-id>/adapter.sock`. How an adapter finds it:

- From the supervisor registration response (the `adapter_socket` member
  returned by `agentstatus register` or in the supervisor index file), or
- from an explicit flag such as `agentstatus run --adapter-socket PATH`, or
- when launched by `agentstatus adapter-check`, from the temporary socket path
  in the `AGENTSTATUS_ADAPTER_SOCKET` environment variable. The generic
  wrapper also reads that variable when neither `--adapter-socket` nor
  `--register` is given.

**Same-user requirement.** The socket is mode `0600` inside an owner-only
runtime directory, and the endpoint checks the peer's user id with kernel peer
credentials. The adapter must run as the same operating-system user as the
endpoint. There is no remote adapter transport.

**Choose signals you can sustain.** The first message, `hello`, declares the
signals the adapter will send. Declare only what your harness can actually
provide: a declared signal that goes quiet is interpreted as a problem. In
particular, declaring `progress` means the endpoint expects progress changes
during busy periods, and a long busy period without one produces `stalled`.
An adapter that cannot see tool or phase boundaries should not declare
`progress`; it can declare `heartbeat`, `process` and `runtime` instead.

Signal names are `heartbeat` (required), `process`, `progress`, `runtime`,
`summary`, `work_items`, `operator` and `activity`. `activity` and `process`
identify adapters such as the generic wrapper that supply process-level
activity evidence.

## 3. Step by step

1. **Connect to the Unix socket.** Use `AF_UNIX`, `SOCK_STREAM`. Do not use an
   abstract socket or TCP. Every message is one JSON object on one line,
   terminated by `\n`. A line is limited to 64 KiB (65536 bytes) including its
   terminator; a longer line is rejected with `rejected:["message"]` and reason
   `message exceeds line limit`, and the connection is closed. Each message
   receives exactly one reply line before you send the next one on that
   connection.

2. **Send `hello` first.** It must be the first message on every connection:

   ```json
   {"type":"hello","adapter":"my-harness","version":"0.1.0","signals":["heartbeat","progress"],"agent_pid":41822,"agent_start":"...","agent_started_at":"2026-12-27T09:00:11Z"}
   ```

   - `adapter` (required) and `version` (optional) identify the adapter. Keep
     them short and ASCII.
   - `signals` (required) is the declared signal list. It must include
     `heartbeat`; duplicates and unknown names are rejected.
   - `agent_pid` (optional) is the agent process id the adapter is reporting.
     When present the endpoint verifies that it is alive and records it as the
     monitored process identity. A sidecar reports its child's PID; a built-in
     adapter reports its own PID.
   - `agent_start` (optional) is an opaque process start-time token obtained
     from the operating system. On Linux this is field 22 (`starttime`) of
     `/proc/<pid>/stat`; on macOS it is the process start time from `ps -o
     lstart=`. The endpoint verifies it against the observed process so a
     reused PID is never mistaken for the original agent. Never put a secret
     or free text in this field.
   - `agent_started_at` (optional) is the wall-clock start time as an RFC 3339
     timestamp. It seeds the snapshot's `runtime.started_at` when the verified
     process identity is first recorded.
   - Other hello members are rejected as unknown fields. A second `hello` on
     the same connection is rejected.

3. **Read the reply.** Every message gets exactly one line back:
   `{"ok":true}` on acceptance, or
   `{"ok":false,"rejected":["field.path"],"reason":"..."}` on rejection.
   Schema, length, unknown-field and undeclared-signal rejections reject the
   whole message before ingestion, so none of its members are applied or
   stored. Ingestion-time redaction is field-level: a rejected free-text field
   is cleared and marked withheld, while other valid fields in the same
   message can still apply. Keep reading replies before sending the next
   message.

4. **Send heartbeats.** A heartbeat is required at least once per
   `stale/3`; with the default thresholds (`stale = 15s`, `lost = 60s`) the
   maximum heartbeat interval is 5 seconds. A heartbeat carries `state`, which
   is `busy` while the agent is working on a task and `idle` when it is not.
   Send the first heartbeat immediately after the accepted `hello`, then at a
   steady interval, and continue while the agent is alive. Include an
   incrementing `seq` if useful for your own debugging. If your adapter can
   supply output or CPU activity evidence for the generic-wrapper hang rule,
   declare `process` or `activity` and set `last_output_at` and
   `last_cpu_change_at` as RFC 3339 timestamps.

5. **Send the optional signals you declared.**
   - `progress`: `phase`, `step`, `steps_total`. Send on phase/counter changes,
     never faster than once per second. A phase is short free text such as
     `thinking`, `testing` or `tool:terminal`; it is redacted at ingestion.
   - `runtime`: `harness`, `harness_version`, `model`, `host`, `pid`,
     `started_at`, `rss_bytes`, and at exit `exit_code` or `signal`. `pid` and
     `started_at` must agree with the verified process identity. Send runtime
     metadata after `hello`, when the model or version changes, and the final
     exit status when the agent exits.
   - `summary`: holder-only `text`, at most 2 KiB (2048 bytes). It is optional
     and should be omitted if your harness has no non-conversational task
     summary.
   - `work_items`: holder-only `items`, an array of at most 100 strings of at
     most 256 bytes each (`null` is accepted as an empty list; the alias
     `work_items` is also accepted).
   - `operator`: holder-only static operator name (`operator` or alias
     `name`), at most 256 bytes. Send it once after `hello` if configured.
   - Messages for a signal not declared in `hello` are rejected with
     `rejected:["<signal>"]` and reason `undeclared signal`.

6. **Handle rejections.** Log the field path and reason, never the rejected
   content. Do not resend the same value. For a rejected phase, fall back to a
   coarser value such as `tool`. Schema or undeclared-signal rejections
   indicate an adapter bug: log them at error level and keep running. See part
   5 for the reply shapes and reasons.

7. **Reconnect with a fresh `hello`.** When the endpoint socket closes or the
   endpoint restarts, reconnect with backoff (for example 1 s doubling to
   30 s) and send a fresh `hello` before any other message. The endpoint
   forgets the previous connection's declared signals and heartbeat state; a
   heartbeat sent without a new `hello` is rejected with `hello must be the
   first message`. Do not queue old events in memory across an outage; fold
   them into the current state so memory stays bounded.

8. **Exit behaviour.** When your adapter disconnects or dies while the agent
   process is still alive, the endpoint reports `unobserved`; the process
   check continues, so a later agent exit still becomes `gone`. When the agent
   itself exits, the endpoint observes that through its own process check
   (PID and start-time token) and reports `gone` within one process-check
   interval. Report the final `runtime` with `exit_code` or `signal` if you
   know it. If the adapter is the parent of the agent (sidecar or generic
   wrapper), exit with the agent's status and close the adapter socket; the
   endpoint owns the post-exit retention period.

## 4. Message reference

Every string field has a length limit; the summary is capped at 2 KiB (2048
bytes). The generated table below derives its limits from the protocol
constants. Schema-invalid messages are rejected as a whole before ingestion;
ingestion-time redaction rejects only the matching field and clears its stored
value, while unrelated fields in the same message can still apply (see part
5). `-` in the snapshot field column means the member is protocol metadata that
is not stored as a snapshot field. Levels are the minimum permission level at
which the snapshot field is served: `presence (1)`, `progress (2)`,
`runtime (3)`, `holder (4)`.

<!-- BEGIN GENERATED ADAPTER TABLES -->
### `hello`

Mandatory first message on every connection. It declares the adapter identity and the signals the adapter will send.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `adapter` | string | yes | 128 bytes | - | - |  |
| `version` | string | no | 64 bytes | - | - |  |
| `signals` | array of strings | yes | 1-8 strings, at most 32 bytes each | - | - | heartbeat is required |
| `agent_pid` | integer | no | integer >= 0 | `runtime.pid` | runtime (3) | must match the monitored process |
| `agent_start` | string | no | 128 bytes | `availability.process` | progress (2) | process start-time token; no secrets or control characters |
| `agent_started_at` | string | no | 64 bytes | `runtime.started_at` | runtime (3) | RFC 3339 timestamp |

### `heartbeat`

Periodic state report. Required by every adapter; the heartbeat interval must not exceed stale/3 (5 s with default thresholds).

Declared signal: `heartbeat`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `seq` | integer | no | integer >= 0 | - | - |  |
| `state` | string | yes | 16 bytes | `availability.effective` | presence (1) | busy or idle |
| `last_output_at` | string | no | 64 bytes | `availability.hang_suspected` | progress (2) | RFC 3339 timestamp; generic-wrapper activity evidence |
| `last_cpu_change_at` | string | no | 64 bytes | `availability.hang_suspected` | progress (2) | RFC 3339 timestamp; generic-wrapper activity evidence |

### `progress`

Optional progress update. Only valid when the progress signal was declared in hello.

Declared signal: `progress`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `phase` | string | no | 256 bytes | `progress.phase` | progress (2) | redacted free text |
| `step` | integer | no | integer >= 0 | `progress.step` | progress (2) |  |
| `steps_total` | integer | no | integer >= 0 | `progress.steps_total` | progress (2) |  |

### `runtime`

Optional runtime metadata and, when known, the agent exit status. Only valid when the runtime signal was declared in hello.

Declared signal: `runtime`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `harness` | string | no | 128 bytes | `runtime.harness` | runtime (3) | redacted free text |
| `harness_version` | string | no | 64 bytes | `runtime.harness_version` | runtime (3) | redacted free text |
| `model` | string | no | 128 bytes | `runtime.model` | runtime (3) | redacted free text |
| `host` | string | no | 255 bytes | `runtime.host` | runtime (3) | redacted free text |
| `pid` | integer | no | integer >= 0 | `runtime.pid` | runtime (3) | must match the verified process identity |
| `started_at` | string | no | 64 bytes | `runtime.started_at` | runtime (3) | RFC 3339 timestamp; must match the verified process identity |
| `rss_bytes` | integer | no | unsigned integer | `runtime.rss_bytes` | runtime (3) | volatile; excluded from notification change keys |
| `exit_code` | integer | no | 32-bit integer | `runtime.exit_code` | runtime (3) |  |
| `signal` | integer | no | integer 0..2147483647 | `runtime.signal` | runtime (3) |  |

### `summary`

Optional conversation summary. Only valid when the summary signal was declared in hello; holder-only and capped at 2 KiB.

Declared signal: `summary`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `text` | string | yes | 2048 bytes (2 KiB) | `sensitive.conversation_summary` | holder (4) | redacted free text; holder-only |

### `work_items`

Optional list of work item references. Only valid when the work_items signal was declared in hello; holder-only.

Declared signal: `work_items`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `items` | array of strings | yes | array of at most 100 strings, 256 bytes each | `sensitive.work_items` | holder (4) | alias `work_items`; redacted free text; holder-only; null means empty |

### `operator`

Optional static operator name. Only valid when the operator signal was declared in hello; holder-only.

Declared signal: `operator`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `operator` | string | yes | 256 bytes | `sensitive.operator` | holder (4) | alias `name`; redacted free text; holder-only |
<!-- END GENERATED ADAPTER TABLES -->

The table also records the two accepted aliases from the M3 schema:
`work_items.items` may be spelled `work_items`, and `operator.operator` may be
spelled `operator.name`. Supplying both forms in one message is a schema
rejection.

## 5. Rejection behaviour

The endpoint answers every message with exactly one reply line:

- accepted: `{"ok":true}`;
- rejected: `{"ok":false,"rejected":["path"],"reason":"..."}`.

The reasons fall into these classes (the wire text is human-readable; the exact
`reason` string is meant for logs, not program logic):

| Class | Example `reason` on the wire | Meaning |
|---|---|---|
| `redaction` | `redaction` | A secret detector matched a free-text field; that field is rejected while other valid fields in the same message may still apply. |
| `schema` | `state must be busy or idle`, `must be an integer`, `must be an RFC3339 timestamp`, `field is required` | The message or a member does not match the schema. |
| `too_long` | `exceeds length limit`, `exceeds 2 KiB length limit` | A string or list exceeded its documented limit. |
| `unknown_field` | `unknown field` | A member is not part of the message schema. |
| `undeclared_signal` | `undeclared signal` | The message type belongs to a signal not declared in `hello`. |

Schema and protocol rejections (classes `schema`, `too_long`,
`unknown_field`, `undeclared_signal`) happen during decoding, before
ingestion. The whole message is rejected: none of its members are applied,
previous stored values are left unchanged, and `withheld` is not modified.

Ingestion-level redaction (`redaction`) is field-level. Only the free-text
field whose normalized text matched a detector is rejected; other valid fields
in the same message still apply. For example, a `progress` message with a
secret-bearing `phase` and valid numeric counters rejects only
`progress.phase` (clearing any previous phase) while still storing `step` and
`steps_total`; a `runtime` message with a secret-bearing `model` and a clean
`host` rejects `runtime.model` while storing `runtime.host`. For the
single-field messages (`summary`, `work_items`, `operator`) the whole field is
rejected. A rejected field is not stored and its previous value is cleared
rather than retained. Its path appears in the snapshot's `withheld` array at
every permission level that can see that field (so `progress.phase` appears at
level 2 and above, `runtime.model` at level 3 and above, and sensitive paths
only at level 4). As in M3, a later accepted value for the same field clears
its `withheld` entry. When the agent is observed `gone`, the `sensitive` block
is dropped from memory and holders see `"withheld":["sensitive"]` with
`"withheld_reason":"agent_gone"`. `withheld` entries name fields only and never
contain content.

What a good adapter does on rejection:

- log the field path and reason, never the rejected content;
- do not retry the same value;
- send a coarser value if one is still useful (for example phase `tool` after
  `tool:some-name` was rejected);
- never try to encode, split or obfuscate text to get past the detectors.

Rejection is the safety net, not an obstacle. The endpoint applies redaction at
ingestion and rejects the whole field rather than masking substrings; it does
not roll back other valid fields in the same message. The
detector categories are the ones in design section 8: private key headers,
common API key and token formats, JWT-shaped strings, credential-bearing URLs,
high-entropy runs, long base64 and hex blobs, email addresses outside the
configured allowlist, and operator-supplied regular expressions. Detectors scan
normalized text (Unicode NFKC, zero-width/format-character removal, collapsed
whitespace, percent decoding, and one level of base64 decoding of candidate
runs) with linear-time RE2 expressions. The synthetic test corpus lives in
`testdata/redaction/` (`bad/` entries must all be rejected, `good/` entries
must stay accepted at the recorded baseline; see `testdata/redaction/README.md`).

## 6. How declared signals affect availability

The endpoint computes availability from the verified agent process, the
adapter connection and heartbeat, and the signals declared in `hello`. The
default thresholds are `stale = 15s`, `lost = 60s`, `hang_after = 10m`. Rules
are applied pessimistically; stale or missing inputs never yield `available`
or `busy`.

| Effective state | Condition |
|---|---|
| `available` | Agent process verified alive, adapter alive with fresh heartbeat, adapter reports `idle`, no hang. |
| `busy` | Agent process verified alive, adapter alive with fresh heartbeat, adapter reports `busy`, no hang. |
| `stalled` | Process alive, heartbeat fresh, hang suspected during a busy interval. |
| `unresponsive` | Process alive, adapter alive, heartbeat older than `lost`. |
| `unobserved` | Process alive, but the adapter disconnected or its process died. |
| `gone` | Agent process does not exist, or its start-time token no longer matches. |
| `unknown` | No `hello` yet, no verified PID, or the heartbeat is stale but not yet `lost`. |

- **Heartbeat cadence.** With default thresholds, heartbeat gaps above 5 s
  (`stale/3`) are not acceptable; a heartbeat older than `stale` fails closed
  to `unknown`, and older than `lost` becomes `unresponsive`. The endpoint
  reports `heartbeat_age_ms` at level 2 so callers can see the age.
- **Progress and hang detection.** If the adapter declared `progress`, a
  `busy` interval with no progress field change for longer than `hang_after`
  sets `hang_suspected` and the state becomes `stalled`. The timer starts at
  the beginning of the current busy interval and resets only on an actual
  progress change, not on every heartbeat. An idle adapter is never considered
  hung. Per-phase thresholds are supported for phases such as `tool:<name>`:
  a tool phase can use a longer `tool_hang_after` (default 30 minutes), capped
  at 2 hours. The generic wrapper instead declares `process`/`activity` and
  supplies output and CPU timestamps; its hang rule requires both timestamps to
  be older than `hang_after` while busy. An adapter that declares only
  `heartbeat` (no progress and no activity evidence) is never marked `stalled`.
- **Adapter death versus agent death.** The endpoint records the adapter's own
  PID from kernel peer credentials separately from the `agent_pid` in `hello`.
  A dead or disconnected adapter makes the agent `unobserved` while the
  verified agent process lives; when the agent itself dies, the state becomes
  `gone` and sensitive data is dropped.

## 7. Privacy checklist

- Never forward prompts, messages, tool arguments, tool results, file paths or
  any other free text from the harness.
- Forward only names and boundaries: tool name, model name, harness/shim
  version, and hashed or opaque session ids.
- Hash session ids before they leave the harness, and cap every string field
  length as documented in part 4.
- Treat `summary` as holder-only and optional. If your harness has no
  non-conversational task summary, do not declare `summary` and do not send
  conversation content. The same applies to `work_items` and `operator`: send
  structured metadata only.
- Redaction is a safety net, not a licence to forward content. A schema-rejected
  message is not applied and a redaction-rejected field is cleared, but a
  careless adapter could still leak through other channels or logs; do not log
  prompts, messages, arguments, results or rejected values.
- Remember that `sensitive` fields are served only to holder-level callers and
  are kept in memory only (never persisted to disk).

## 8. Testing your adapter with `agentstatus adapter-check`

```text
agentstatus adapter-check [--strict] [--duration 30s] [--reject PATH]...
    [--drop-after N] [--json] -- <adapter command> [args...]
```

`adapter-check` creates a temporary owner-only directory with a 0600 Unix
socket, passes its path to the adapter command in
`AGENTSTATUS_ADAPTER_SOCKET`, runs the command, and acts as a fake endpoint for
the duration. It validates with the endpoint's own adapter ingestion validator,
so a passing adapter gets the same verdict as the real endpoint would give.

Checks in the report (the text output prints one `PASS`/`FAIL` line per check;
`--json` prints one object with `pass`, `strict`, `duration_ms` and a `checks`
array of `{name, pass, detail}`):

| Check | Validates |
|---|---|
| `hello_first` | A hello arrives first on every connection, before any other message, and is not repeated on one connection. |
| `schema` | Every line decodes as JSON and every message/member matches the schema, types, value ranges and length limits. |
| `ingestion` | The shared ingestion validator accepts the message (identity checks, redaction, exit-metadata conflicts). |
| `declared_signals` | `hello` declares only valid signals (with `heartbeat` required), and every message uses a signal declared on that connection. |
| `heartbeat_interval` | Heartbeats arrive soon enough for the default thresholds: at most `stale/3`, which is 5 seconds with defaults, and at least one heartbeat is sent. The gap since the last heartbeat is checked both at the end of the duration and when the adapter exits early. |
| `coalescing` | With `--strict`, no non-volatile field is sent again faster than the endpoint's 1 s notification coalescing interval (allowing 100 ms receive-side scheduling tolerance). Volatile fields such as `runtime.rss_bytes` are excluded just as they are from notification keys. |
| `rejection` | With one or more `--reject PATH`, answers `ok:false` with `rejected:[PATH]` and reason `injected rejection` for matching fields, checks that the adapter neither resends the rejected value nor hot-loops (three rejections for the same path within one second), and fails if any requested PATH was never exercised. |
| `reconnect` | With `--drop-after N`, closes the socket after N messages and checks that the adapter reconnects and starts the new connection with a fresh `hello` before any other message. |

Other behaviour:

- The adapter command's stdout and stderr are discarded so rejected content or
  credentials printed by the adapter never reach `adapter-check`'s output or CI
  logs. Stdout carries only the PASS/FAIL text or `--json` report; stderr
  carries only `adapter-check` diagnostics.
- The `--` separator before the adapter command is optional, but must be used
  when the command or any argument starts with `-`; without it, flag parsing
  stops at the first non-flag argument.
- The adapter is stopped gracefully (SIGTERM to its process group, then
  SIGKILL after a grace period) when the duration elapses or the command exits.
  Exiting early after sending valid messages is allowed; the trailing
  heartbeat gap and all other checks still apply.
- Exit status is `0` only when every check passes, `1` when a check fails or
  the adapter cannot be started, and `2` for usage errors.
- Example:

  ```sh
  agentstatus adapter-check --duration 5s --strict -- mysidecar --flag
  agentstatus adapter-check --duration 3s --reject progress.phase --json -- \
    mysidecar --flag
  agentstatus adapter-check --drop-after 2 -- mysidecar --flag
  ```

- The generic wrapper can be checked directly; it picks up
  `AGENTSTATUS_ADAPTER_SOCKET` automatically:

  ```sh
  agentstatus adapter-check --strict --duration 5s -- \
    agentstatus run --agent-id agent-check -- sleep 30
  ```

## 9. Minimal example

A complete session transcript for a harness that declares `heartbeat` and
`progress` (member names and values are illustrative; part 4 is authoritative):

```text
> {"type":"hello","adapter":"my-harness","version":"0.1.0","signals":["heartbeat","progress"],"agent_pid":41822,"agent_start":"2026-12-27T09:00:11Z"}
< {"ok":true}
> {"type":"heartbeat","seq":1,"state":"busy"}
< {"ok":true}
> {"type":"progress","phase":"testing","step":3,"steps_total":20}
< {"ok":true}
> {"type":"progress","phase":"deploy with token ghp_example0000000000000000000000000000"}
< {"ok":false,"rejected":["progress.phase"],"reason":"redaction"}
```

The last message's `phase` field is rejected with reason `redaction` while
any numeric fields in the same message would still apply; the previous
accepted phase is cleared and `progress.phase` appears in `withheld` at level
2 and above. A real adapter must not resend the rejected value.

To drive an endpoint socket by hand, use `socat` or a Unix-socket-capable
`nc` and keep the connection open while reading replies:

```sh
SOCK="${XDG_RUNTIME_DIR:-/tmp}/agentstatus/agents/agent-demo/adapter.sock"
{
  printf '%s\n' '{"type":"hello","adapter":"my-harness","version":"0.1.0","signals":["heartbeat","progress"]}'
  sleep 0.2
  printf '%s\n' '{"type":"heartbeat","seq":1,"state":"busy"}'
  sleep 0.2
  printf '%s\n' '{"type":"progress","phase":"testing","step":3,"steps_total":20}'
  sleep 0.2
} | socat - UNIX-CONNECT:"$SOCK"
```

With OpenBSD/macOS `nc` the equivalent consumer is `nc -U "$SOCK"`. On Linux
`nc -U` may be spelled `nc --unixsock`. The same recipe works against an
`adapter-check` socket if you launch `adapter-check` with an adapter command
that waits on the socket (for example a small script that reads
`AGENTSTATUS_ADAPTER_SOCKET`).

## 11. Compatibility

The adapter protocol is pre-1.0 until M6 freezes the schema and protocol. No
wire change is promised to be backward compatible before that freeze. Changes
will be announced in the release notes and reflected in this guide's generated
message reference and in `agentstatus adapter-check`; run `adapter-check
--strict` after upgrading the binary or the adapter. The endpoint rejects
unknown members and unknown or undeclared signals, so an adapter written for
an older protocol cannot silently send a member that a newer endpoint does not
recognise. At the M6 freeze this section will state the versioning policy for
post-1.0 additive and breaking changes. The public Go packages `roster` and
`rosterauth` are likewise unstable until 1.0 (M6).
