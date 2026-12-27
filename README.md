# agentstatus

A small open-source service that exposes the live status of AI agent processes
over the Model Context Protocol (MCP), so that a trusted peer can answer one
question quickly: *is this agent alive, working, stuck, or gone, and what is it
doing?*

Status: **design approved, implementation not started yet.** The design is in
[`docs/design/DESIGN-v2.md`](docs/design/DESIGN-v2.md).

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
document. Implementation starts with M1: the local wrapper slice.

## Licence

Apache License 2.0. See [`LICENSE`](LICENSE).
