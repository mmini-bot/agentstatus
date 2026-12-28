VERDICT: APPROVE
Head: 5709feece1e89fc8a187ea5dd315fa4982590695

BLOCKERS:
- none

NON-BLOCKING:
- none

Notes:
- main is 5709feece1e89fc8a187ea5dd315fa4982590695. Its parent is c94cf18176505d2ddbb8aa57dc0e780ed0bfc46b, whose parent is the approved code head 5b6de8966d3c2d40013029104bc14cbfa61d9c3b.
- c94cf18 adds only docs/reviews/ARCH-542-v1.0.1-5b6de89/request.md, report.md, and tests.txt. It changes no code.
- The release commit c94cf18..5709fee changes exactly three files: internal/version/version.go (const Version 1.0.0 -> 1.0.1), CHANGELOG.md (new 1.0.1 entry), and docs/reviews/ARCH-542-v1.0.1-5b6de89/verdict.md (archived verdict). 31 insertions, 1 deletion.
- The archived verdict is byte-identical to the APPROVE verdict written for 5b6de8966d3c2d40013029104bc14cbfa61d9c3b.
- The CHANGELOG 1.0.1 entry matches the approved change: subscription re-authorization records the authenticating node key and fails closed to level 0 when that key is missing, revoked, or no longer current; the public roster verifier nil-map guard; the HTTP request-body read timeout; and the concurrent-core race job.
- version.Version is the string reported in MCP server info. The adapter default harness version also falls back to it when unset. Both now report 1.0.1, which is the intended bump.
- GitHub checks on 5709feece1e89fc8a187ea5dd315fa4982590695: test, race, shim-python, and fuzz succeeded; fuzz-mutation was skipped.
- Tag v1.0.1 is not present. Existing tag v1.0.0 points at 6a7871483165e0a60f4679b16b5f17eb45430cca.
- The branch was not modified. Applying tag v1.0.1 remains Mark's decision.
