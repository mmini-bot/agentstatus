# Previous endpoint decoder (vendored)

`protocol.go` is an unmodified copy of `internal/adapter/protocol.go` from the
pre-M8 baseline commit (`323cc88`), with only the package clause renamed to
`prevdecoder` so the compatibility golden test can import it alongside the
current decoder.

It exists to prove the Q1 fact: the previous decoder uses strict unknown-member
allowlists and therefore rejects attach-mode hello/heartbeat/runtime members.
Attach mode requires an upgraded endpoint; decoder tolerance ships in the next
slice. Do not adjust this decoder to accept the new members.
