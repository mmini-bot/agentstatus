# fleetview example consumer

`examples/fleetview` is a one-shot and subscription example MCP client in the
same Go module. It shows how a third party can verify an AgentStatus roster
locally, sign every HTTP request with `AgentStatus-Auth`, apply roster TLS
pinning and read selected agents over the public MCP interface. With
`--watch` it keeps a subscription per selected agent for live updates.

Build it from the repository root:

```sh
GOTOOLCHAIN=go1.26.12 GOPROXY=off CGO_ENABLED=0 go build ./examples/fleetview
```

## Usage

```text
fleetview --roster FILE (--anchor FILE | --prev FILE...) --key FILE --node ID
          [--agent ID]... [--owner NODE]... [--state LIST] [--min-level N]
          [--addr AGENT=HOST:PORT]... [--addr-file FILE] [--path /mcp]
          [--cred auto|none|ID] [--scope-table FILE] [--skew 60s]
          [--timeout 5s] [--parallel 8] [--json] [--include-sensitive]
          [--watch]
```

- `--roster` is verified locally against `--anchor`, or chained from `--prev`
  rosters oldest first, using the same acceptance rules as
  `agentstatus roster verify`. It is never fetched over the network.
- `--key` is the node private key file in `ed25519-seed:<64 hex>` form. The
  file must not be readable by group or others. `--node` must name a roster
  node whose public key matches the key file.
- `--agent` and `--owner` filter agents by id or owning node. Both are
  repeatable and comma-separated lists are accepted. The default is every
  agent in the roster.
- `--state` and `--min-level` are output filters applied after querying. They
  never change what is sent to an endpoint. `--state` takes a comma-separated
  list of effective states. `--min-level` takes 0 through 4.
- `--addr` overrides an agent's address as `AGENT=HOST:PORT`. `--addr-file`
  accepts either text lines `AGENT=HOST:PORT` (blank lines and `#` comments
  are ignored) or a JSON object mapping agent ids to addresses. Explicit
  `--addr` values take precedence over the file. The audience always uses the
  host from the owning node's roster `listen` member, never the override.
- `--path` is the MCP path on the endpoint (default `/mcp`).
- `--cred auto` selects a credential per agent: same node, agent in scope,
  inside its validity window with skew, not revoked. Credentials are ranked by
  the scope table level; a level-4 credential is eligible only when
  `holder_for` names the agent and the node is in the agent's `holders` list.
  Without `--include-sensitive`, level-4-capable credentials are ranked as
  level 3. Ties break by later `not_after`, then lexically smaller id. With no
  qualifying credential, no `cred` member is sent. `none` sends no credential;
  an explicit id is used only when it is active, not revoked, inside its
  validity window with skew, and covers the agent (owned by `--node`, listed
  in its `agents`, and satisfying the holder rule for level 4). Otherwise no
  `cred` member is sent and the agent uses the role baseline. Eligibility is
  rechecked before every signed request, including a `Retry-After` retry, so a
  credential that expires or is revoked during the run is no longer sent.
- `--scope-table` is a local JSON object mapping scope names to levels 0..4,
  for example `{"observe":1,"read":2,"operate":3,"hold":4}`. A wrapper object
  `{"scope_table": {...}}` is also accepted. The default is the specification
  table.
- `--skew` is the clock skew applied to roster and credential windows.
- `--timeout` bounds one agent procedure; `--parallel` bounds concurrent
  agents.
- `--json` emits a JSON array sorted by agent id in one-shot mode, or one JSON
  object per line (NDJSON) in watch mode; otherwise a text table is printed.
  `--include-sensitive` keeps the `sensitive` status block and stops capping
  level-4 credential rank. Without it, `sensitive` is always removed and
  `withheld` is kept in both modes.
- `--watch` keeps one MCP session per selected agent and subscribes to
  `status://self`. Every `notifications/resources/updated` makes fleetview
  refresh `whoami`, re-read that agent's snapshot and redraw the table, or
  emit one NDJSON result object with `--json`. With `--json`, NDJSON events
  are emitted as they arrive rather than waiting for every selected agent;
  the initial table keeps updates received while a slow endpoint is still
  starting. The same `sensitive` filtering and `--state` and `--min-level`
  output filters apply as in one-shot mode. Watch mode is capped at 64
  selected agents; a larger selection stops with exit 2 before any request
  is sent.

Watch mode handles subscriptions as follows:

- A subscription closing marker (`_meta."agentstatus/subscription"` equal to
  `closed`) or a session 404 triggers one re-session attempt with fresh
  credential selection. The local roster is re-verified from disk before that
  attempt so a revoked or expired credential is not sent, and the agent's
  owner, address (preserving explicit address overrides), audience, TLS pins
  and roster validity are recomputed from that verified snapshot. If the
  agent binding disappears from the roster the attempt fails closed without
  connecting. If the attempt fails, the agent is shown as `unknown` with the
  error and retried every 60 seconds.
- A session 404 during setup after `initialize` succeeds starts the same
  closure flow with one immediate fresh re-session attempt; a 404 from the
  initialization endpoint itself uses ordinary backoff.
- A lost connection shows the agent as `unknown` until it reconnects.
  Reconnect attempts reuse the existing session when possible and back off
  from 1 second, doubling to 60 seconds; a 404 on reconnect starts the
  re-session path above.
- Sessions are deleted with a bounded best-effort `DELETE` whenever a
  potentially live session is abandoned, including partially completed
  initialization, protocol errors and authentication failures. A failed
  table write cancels watch workers and runs the same cleanup and exit-1
  path as an NDJSON write failure.
- Ctrl-C deletes every session and exits 0.

## What it does

For each selected agent fleetview:

1. resolves the owning node, address, audience `<agent_id>@<listen host>` and
   TLS pins from the verified roster;
2. opens an MCP Streamable HTTP session over HTTPS with TLS 1.3, session
   tickets disabled and roster pins checked on every connection (or standard
   certificate validation against system roots when the node lists no pins);
3. signs every HTTP request, including `initialize`,
   `notifications/initialized`, tool calls, resource reads and session
   `DELETE`, with a fresh timestamp and 16-byte nonce;
4. calls `whoami` for the effective level and credential expiry, and in
   watch mode refreshes it on every update and reconnect;
5. reads `status://self`, falling back to the `get_status` tool when the
   server does not advertise resources;
6. in watch mode, subscribes to `status://self` and opens the standalone
   event stream for `notifications/resources/updated`, re-reading on each
   update;
7. deletes the session (in watch mode on Ctrl-C or when a re-session attempt
   discards an incomplete session).

Only these MCP methods are used: `initialize`, `notifications/initialized`,
`resources/subscribe`, `resources/read`, `tools/call` for `whoami` and
`get_status`, and session `DELETE`. A refusal with `AgentStatus-Error` is recorded per agent as
`auth:<code>`. A `503 nonce_cache_full` refusal with `Retry-After` is retried
once after the stated delay; nothing else is retried.

Any agent that cannot be read is reported as state `unknown` with an error:
`tls_pin_mismatch`, `tls_error`, `unreachable`, `timeout`, `auth:<code>` or
`protocol_error`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every selected agent was read at level >= 1. An empty selection also exits 0 with a note on stderr. Watch mode exits 0 on Ctrl-C after deleting every session. |
| 1 | At least one selected agent is unknown: unreachable, refused or timed out. Output is still complete. |
| 2 | Usage error, including a watch selection above 64 agents. |
| 3 | Local input error: unreadable roster, anchor, previous roster, key, scope table or address file; refused roster (its code is printed on stderr); unsafe key-file permissions; or a node and key mismatch. |

## What it must not do

- It never imports an `internal/` package of the module. A test runs
  `go list -deps` on the example and rejects any internal dependency. The
  example uses only the standard library plus the public `roster` and
  `rosterauth` packages.
- It does not scan the network, fetch rosters, read the supervisor index or
  use any endpoint-side shortcut. Discovery is limited to the roster and
  explicit address overrides.
- It does not call any method or tool other than those listed above. It never
  sends `fields` to widen a response.
- It is not a service: it opens no listening socket, runs no HTTP server,
  writes no cache or database, and prints results only to stdout.
- It stores no credentials: it reads the key file into memory only, writes no
  keys, signatures, tokens or session ids to disk, disables TLS session
  tickets, and reads no tokens from the environment.
- It does not merge or re-serve results for other callers.
