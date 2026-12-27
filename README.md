# agentstatus

A small open-source service that exposes the live status of AI agent processes
over the Model Context Protocol (MCP), so that a trusted peer can answer one
question quickly: *is this agent alive, working, stuck, or gone, and what is it
doing?*

Status: **M1 local wrapper slice implemented.** The design is in
[`docs/design/DESIGN-v2.md`](docs/design/DESIGN-v2.md); supervisor, adapter
protocol, redaction and roster backends are later milestones.

## Shape of the design

- Every agent gets its own endpoint process, which is an MCP server.
  There is no central registry and no default aggregation.
- Access is decided by permission level, not by network segment. Five levels
  run from `none` (server info only) to `holder` (sensitive block). The policy
  layer is a small provider interface with a static-token backend for a single
  host and a roster-backed backend for a fleet.
- Adapters report status over a local Unix socket. A generic wrapper
  (`agentstatus run -- <command>`) works with any harness that has no adapter.
- Redaction rejects a whole field rather than masking it.

Milestones, open questions and their recorded answers are in the design
document. This repository currently implements M1: the local wrapper slice.
Subscriptions are M5 and are not advertised or accepted in M1.

## M1 quickstart

The pinned MCP SDK is vendored under `vendor/`, so the build works offline with
no module cache:

```sh
GOTOOLCHAIN=go1.26.12 GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o bin/agentstatus ./cmd/agentstatus
```

Create a static token for one agent. The token is printed once to stderr; the
JSON entry (which stores only its SHA-256 hash) goes to stdout:

```sh
./bin/agentstatus token new --name local-dev --level 2 --agent agent-demo > token.json
```

Run a command with an embedded endpoint and point an MCP client at the printed
Streamable HTTP URL:

```sh
./bin/agentstatus run --agent-id agent-demo --token-file token.json --http 127.0.0.1:0 -- sleep 300
# stderr: agentstatus: MCP endpoint listening on http://127.0.0.1:PORT/mcp
```

Configure any MCP Streamable HTTP client with that URL and the header
`Authorization: Bearer <token>`. The server exposes the resource
`status://self` and the tools `get_status` and `whoami`. HTTP is stateless: every
request re-authenticates and re-authorizes, so token changes apply immediately
within an open client session. The permission level decides what is returned.
Without `--token-file`, every HTTP caller gets level 0: only MCP server
information is available, and status resources and tools are refused. For a
stdio client that starts the wrapper itself:

```sh
./bin/agentstatus run --stdio --agent-id agent-stdio -- sleep 300
```

The generic wrapper reports `busy` while output or CPU activity is recent and
otherwise `idle`; sustained silence while the process lives turns `available`
into `stalled` after `hang_after`. Because the generic wrapper has no progress
signal, it cannot tell a quiet daemon from a hung one: both report `stalled`
after `hang_after`.

After the child exits, the endpoint freezes the snapshot as `gone` and keeps
answering for the retention period (24 hours by default; use
`--retention 1s` for a short run). The wrapper exits with the child's exit
status when the retention period ends or when interrupted.

## Licence

Apache License 2.0. See [`LICENSE`](LICENSE).
