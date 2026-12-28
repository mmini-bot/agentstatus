I couldn't read `/tmp/as-design.md` because permission to read it was denied. I wrote this specification from the requirements in your request alone. Before publishing, check two things against design sections 5.4, 5.5 and 10 M4: the default scope labels in section 5.2, and the role-baseline rule in section 5.3.

---

# AgentStatus roster and request authentication, version 1

Status: specification, version 1
Suggested location: docs/roster-spec.md

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT and MAY are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

---

## 1. Scope and vocabulary

This document defines three things:

- the wire format of the roster used by the roster-backed policy backend of AgentStatus;
- the per-request authentication header that every request to a roster-backed endpoint must carry;
- the transport and operator rules needed for independent implementations to work together.

It does not define which status operations require which access level. That belongs to the policy backend.

### 1.1 Vocabulary

| Term | Meaning |
|---|---|
| coordinator | The party that holds one or more coordinator signing keys and publishes rosters. A coordinator is a role played by an operator with a key. It is not a running service. |
| roster | A JSON document signed by the coordinator. It lists signing keys, nodes, agents, named holders, scoped credentials and revocations. Each roster has a sequence number and a validity window. |
| node | A host identity with exactly one Ed25519 key pair. A node signs the requests it sends. A node may also serve agents, and then it has a listen address and usually a TLS pin. |
| agent | A status endpoint identity served by exactly one node, its owning node. An agent is addressed by its agent id. |
| holder | A node named in an agent's `holders` list. Only a holder can be granted level 4 on that agent, and only through a scoped credential that also names the agent in `holder_for`. |
| scoped credential | A roster entry that grants one node one scope over an explicit list of agents for a bounded time. |
| scope | A short name that the verifier's local scope table maps to an access level from 0 to 4. |
| level | An integer from 0 to 4. Level 0 means no access. A higher level includes every permission of a lower level. Level 4 is the highest and is reserved for named holders. |
| audience | The string `<agent_id>@<host>` that identifies the one agent endpoint a request is meant for. |
| verifier | The code in a node that checks rosters and incoming requests for the agents that node serves. |
| client | Any party that sends authenticated requests. Clients are nodes listed in the roster. |
| anchor | Local, unsigned configuration on a node: the coordinator public keys and threshold it trusts before it has accepted any roster. |

### 1.2 Trust model

- **Rosters.** The coordinator signing keys are the only trust anchors. A roster is valid if enough distinct coordinator keys sign it to meet the threshold.
  - A node's first roster is checked against the anchor configured on that node.
  - Every later roster is checked against the signing key set of the roster the node already holds.
  - The roster binds node ids to node public keys and TLS pins, agents to their owning nodes, and credentials to nodes and agents.
- **Requests.** Each node signs its own requests with its own private key. A verifier believes a request comes from node N only if the signature verifies under the key the current roster lists for N.
- **Credentials.** Credentials are not signed separately. The roster signature covers them.
- **TLS.** TLS authenticates the server to the client. Request signatures authenticate the client to the server. Responses are not signed.
- **Clocks.** All parties are assumed to have wall clocks that are roughly synchronised: within the configured skew, 60 seconds by default. No trusted time source is assumed. A party whose clock is off by more than the skew will see its requests or rosters refused, and nothing is granted wrongly as a result.

---

## 2. Canonical encoding

### 2.1 Base rules

Every signed JSON object in this specification uses the JSON Canonicalization Scheme of RFC 8785 (JCS), with these extra restrictions.

1. **Encoding.**
   - The document MUST be UTF-8.
   - A byte order mark is refused.
   - In version 1, every string value and every member name MUST consist only of printable ASCII characters (0x20 to 0x7E), excluding `"` (0x22) and `\` (0x5C).
   - The grammars in sections 3 and 5 restrict values further.
   - As a result, no escape sequence ever appears, and the JCS string serialisation is the identity.
2. **Member names.**
   - Member names are matched exactly and are case-sensitive.
   - An object with two members of the same name, at any depth, is refused with error `duplicate_member`.
   - Implementations MUST use a parser that reports duplicates instead of silently keeping the first or the last.
3. **Numbers.**
   - Only non-negative integers in the range 0 to 9007199254740991 (2^53 - 1) are allowed. Every such integer survives a round trip through an IEEE 754 double exactly.
   - A number MUST be written as plain decimal digits with no sign, no leading zero (except the number 0 itself), no fraction and no exponent. That is exactly the JCS output for these values.
   - `1.0`, `1e0`, `01` and `-0` are refused with error `noncanonical`.
   - Only these members may hold numbers: roster `version`, roster `seq`, roster `threshold`, and the `seq` member of revocation entries. A number anywhere else is a schema error.
4. **String normalisation.**
   - No Unicode normalisation is performed.
   - Version 1 permits only ASCII, so normalisation is a no-op.
   - Hexadecimal strings MUST be lowercase.
   - Timestamps MUST use the exact format in section 2.3.
5. **Whitespace.**
   - No whitespace may appear outside strings.
   - There is no trailing newline.
6. **Array order.**
   - JCS keeps array order. This specification fixes the order of every array (section 3.6), so each roster has exactly one canonical encoding.
7. **Byte-exact files.**
   - A roster file as distributed MUST be byte-identical to the JCS encoding of its parsed value.
   - A verifier parses the file, re-encodes it, and compares the bytes. Any difference is refused with error `noncanonical`.
   - Requiring this makes non-canonical numbers and out-of-order members detectable without guessing what the signer meant.

### 2.2 Exact signed byte strings

| Object | Bytes passed to Ed25519 |
|---|---|
| Roster | The ASCII string `AGENTSTATUS-ROSTER-V1`, then one LF (0x0A), then the JCS encoding of the roster object with the `signatures` member removed. Every signature in the roster covers these same bytes. Signatures do not cover each other. |
| Request | The ten-line signing input defined in section 4.3, including the final LF. |
| Scoped credential | Not signed on its own. It is covered by the roster signature. |
| Anchor file | Not signed. It is local configuration and is protected by file permissions. |

Signatures are pure Ed25519 as defined in RFC 8032. That means no pre-hash and no context. Verification follows RFC 8032 section 5.1.7, using the cofactorless equation. Signatures with S >= L are refused. The domain-separation prefixes stop a signature made for one purpose from being accepted for another.

### 2.3 Common value grammars

| Name | Grammar |
|---|---|
| timestamp | `YYYY-MM-DDTHH:MM:SSZ`: exactly 20 characters, UTC, seconds precision, no fraction, no offset other than `Z`. |
| public key | `ed25519:` followed by 64 lowercase hex characters (the 32-byte RFC 8032 public key). |
| key id (kid) | 16 lowercase hex characters: the first 8 bytes of SHA-256 over the 32 raw public key bytes. |
| node id, agent id | 1 to 63 characters from `a-z 0-9 . -`. The first character is `a-z` or `0-9`. |
| credential id | 1 to 64 characters from `a-z 0-9 . _ -`. The first character is `a-z` or `0-9`. |
| role, scope | 1 to 32 characters from `a-z 0-9 . _ : -`. The first character is `a-z`. |
| hex digest | 64 lowercase hex characters (SHA-256). |
| signature | 128 lowercase hex characters (64-byte Ed25519 signature). |
| listen address | `host:port`. The host is a lowercase DNS name, a dotted IPv4 address, or an IPv6 address in square brackets. The port is a decimal number from 1 to 65535 with no leading zero. |

---

## 3. Roster document

### 3.1 Top-level members

All members listed as required MUST be present. Any member not listed is refused with error `unknown_member` (see section 9).

| Member | Type | Req. | Meaning | Bounds |
|---|---|---|---|---|
| `version` | integer | yes | Format version. | Must be `1`. |
| `seq` | integer | yes | Sequence number. A greater number means a newer roster. | 1 to 2^53 - 1 |
| `issued_at` | timestamp | yes | When the coordinator produced this roster. | `issued_at <= not_after` |
| `not_before` | timestamp | yes | Start of the validity window. | `not_before < not_after` |
| `not_after` | timestamp | yes | End of the validity window (exclusive). | `not_after - not_before <= 90 days` |
| `threshold` | integer | yes | Number of distinct signing-key signatures required. | 1 to the length of `signing_keys` |
| `signing_keys` | array of signing-key | yes | The coordinator key set for this roster. | 1 to 16 entries |
| `nodes` | array of node | yes | All nodes. | 1 to 4096 entries |
| `agents` | array of agent | yes | All agents. | 0 to 16384 entries |
| `credentials` | array of credential | yes | Active scoped credentials (section 5). | 0 to 16384 entries |
| `revoked_keys` | array of revoked-key | yes | Revoked node keys and signing keys. | 0 to 65536 entries |
| `revoked_credentials` | array of revoked-credential | yes | Revoked credential ids. | 0 to 65536 entries |
| `signatures` | array of signature | yes | Coordinator signatures. | 1 to 16 entries |

A complete roster file MUST NOT be larger than 8 MiB.

### 3.2 signing-key

| Member | Type | Req. | Meaning | Bounds |
|---|---|---|---|---|
| `kid` | key id | yes | Identifier for the key. | MUST equal the id derived from `key`. A mismatch is refused (`bad_kid`). |
| `key` | public key | yes | Coordinator Ed25519 public key. | Unique in the set. |

### 3.3 node

| Member | Type | Req. | Meaning | Bounds |
|---|---|---|---|---|
| `id` | node id | yes | Node identifier. | Unique among nodes. |
| `key` | public key | yes | The node's Ed25519 request-signing key. | Unique across all nodes and signing keys. |
| `roles` | array of role | yes | Labels used by the local role-baseline table (section 5.3). | 0 to 16 entries, sorted, unique. |
| `listen` | listen address | no | Where this node serves its agents. | Required if the node owns any agent. |
| `tls_spki_sha256` | array of hex digest | yes | SHA-256 of the DER SubjectPublicKeyInfo of the node's TLS leaf certificate. | 0 to 2 entries, sorted, unique. MUST be empty when `listen` is absent. Two entries allow a certificate rollover. |

### 3.4 agent

| Member | Type | Req. | Meaning | Bounds |
|---|---|---|---|---|
| `id` | agent id | yes | Agent identifier. | Unique among agents. |
| `node` | node id | yes | Owning node. | MUST name a node that has `listen`. |
| `holders` | array of node id | yes | Named holders. The array may be empty. | 0 to 64 entries, sorted, unique. Each entry MUST name an existing node. |

### 3.5 credential, revoked-key, revoked-credential, signature

Section 5.1 defines the credential members.

revoked-key:

| Member | Type | Req. | Meaning | Bounds |
|---|---|---|---|---|
| `key` | public key | yes | The revoked key, either a node key or a signing key. | MUST NOT appear in `nodes` or `signing_keys`. |
| `seq` | integer | yes | The `seq` of the first roster that carried this revocation. | `<=` roster `seq` |

revoked-credential:

| Member | Type | Req. | Meaning | Bounds |
|---|---|---|---|---|
| `id` | credential id | yes | The revoked credential id. | MUST NOT appear in `credentials`. |
| `seq` | integer | yes | The `seq` of the first roster that carried this revocation. | `<=` roster `seq` |

signature:

| Member | Type | Req. | Meaning | Bounds |
|---|---|---|---|---|
| `kid` | key id | yes | The signing key that made this signature. | Unique within `signatures`. |
| `sig` | signature | yes | Ed25519 signature over the roster signing bytes (section 2.2). | 128 hex characters |

### 3.6 Canonical ordering of arrays

Arrays are sorted in ascending byte order of the field shown. Duplicates of that field are refused.

| Array | Sort field |
|---|---|
| `signing_keys` | `kid` |
| `signatures` | `kid` |
| `nodes` | `id` |
| `agents` | `id` |
| `credentials` | `id` |
| `revoked_keys` | `key` |
| `revoked_credentials` | `id` |
| `roles`, `holders`, `tls_spki_sha256`, credential `agents`, credential `holder_for` | the string value |

An array out of order is refused with error `noncanonical`.

### 3.7 Structural consistency rules

A roster that breaks any of these rules is refused with error `inconsistent`.

1. Every `agents[].node` names a node, and that node has `listen`.
2. Every `agents[].holders[]` entry names a node.
3. Every `credentials[].node` names a node.
4. Every entry of `credentials[].agents` names an agent.
5. Every credential's `holder_for` is a subset of its `agents`, and the credential's `node` is in the `holders` list of each agent named in `holder_for`.
6. No key appears both in `revoked_keys` and in `nodes` or `signing_keys`.
7. No credential id appears both in `credentials` and in `revoked_credentials`.
8. Every revocation `seq` is less than or equal to the roster `seq`.

### 3.8 Acceptance rules

A verifier holds at most one accepted roster, called the current roster. A candidate roster is accepted only if every check below passes, in this order. `now` is the verifier's clock and `skew` is the configured skew (60 seconds by default).

1. **Parse and canonical form (section 2.1).**
   - Errors: `parse_error`, `duplicate_member`, `noncanonical`, `unknown_member`, `schema`.
2. **Structure.**
   - Every member matches section 3.1 to 3.6 and the rules of section 3.7.
   - Errors: `schema`, `bad_kid`, `inconsistent`.
3. **Trusted key set.**
   - The trusted set is the current roster's `signing_keys` and `threshold`, or the anchor if no roster has been accepted yet.
   - Expiry does not matter here. An expired current roster is still the trust base for its successor: expiry stops access, not chaining.
4. **Signatures.**
   - Each signature's `kid` MUST appear in the candidate's own `signing_keys` (error `unknown_kid`), and each signature MUST verify (error `bad_signature`).
   - Signatures from keys listed in the candidate's `revoked_keys` do not count.
   - Two thresholds must be met by distinct valid signatures:
     - (a) the trusted set's threshold, counting only signatures by keys in the trusted set; and
     - (b) the candidate's own `threshold`, counting only signatures by keys in the candidate's `signing_keys`.
   - Error if either is not met: `threshold_not_met`.
   - Requiring both proves that the outgoing keys approved the new key set and that the new key set is actually held by someone.
5. **Validity window.**
   - Refuse if `now + skew < not_before` (error `not_yet_valid`).
   - Refuse if `now - skew >= not_after` (error `expired`).
   - Refuse if `issued_at > now + skew` (error `not_yet_valid`).
6. **Sequence.** Compare the candidate with the current roster, if there is one:
   - Candidate `seq` < current `seq`: refuse (`seq_regression`). Keep the current roster.
   - Candidate `seq` = current `seq`, signing bytes identical: no-op. Keep the current roster, including its signatures.
   - Candidate `seq` = current `seq`, signing bytes different: this is the **fork rule**.
     - Refuse the candidate (`fork`).
     - Keep the current roster for chaining, but enter fork state for that `seq`.
     - Log both rosters.
     - In fork state, every request is refused at level 0.
     - Fork state persists across restarts. It is cleared only by accepting a roster whose `seq` is strictly greater than the forked `seq`.
   - Candidate `seq` > current `seq`: continue. Gaps are allowed.
7. **Monotonic history** (only when a current roster exists):
   - The candidate's `issued_at` MUST NOT be earlier than the current roster's `issued_at` (`seq_regression`).
   - Every `revoked_keys` entry of the current roster MUST also be in the candidate with the same `seq` (`revocation_dropped`).
   - Every `revoked_credentials` entry of the current roster MUST also be in the candidate with the same `seq`, unless that credential was last seen with a `not_after` more than 2 x skew in the past (`revocation_dropped`).
8. **Install.**
   - Replace the current roster atomically.
   - Each request is evaluated against exactly one roster snapshot.

A node that misses a signing-key rotation cannot verify the next roster directly, because its trusted set no longer signs. It MUST be given the intermediate rosters in order, or be re-anchored by its operator.

### 3.9 Effect on a node holding the previous roster

- **Before a newer roster arrives:** the node keeps using its current roster until that roster's `not_after` plus skew.
- **After expiry:** every request is refused at level 0. The expired roster is still used to verify a successor.
- **Credential revocation latency:** this equals the time it takes to distribute the new roster. A verifier still holding the older roster honours the credential until it gets the newer one or the older roster expires.
- **If the new roster removes the node itself or its agents:** the node's own requests stop verifying elsewhere, and requests to its removed agents are refused (`bad_audience`).

### 3.10 Fail-closed table

Every condition below means access level 0 for every request evaluated while it holds. Nothing falls back to a looser backend, a cached decision or an older roster. The only exception is the explicit rule in section 3.9 that an unexpired current roster stays in use after a candidate is refused.

| Condition | Error code | Effect |
|---|---|---|
| No roster has been accepted yet | `no_roster` | Level 0 for all requests. |
| Current roster expired | `roster_expired` | Level 0 for all requests. |
| Current roster not yet valid (clock moved back) | `roster_not_yet_valid` | Level 0 for all requests. |
| Fork state | `roster_fork` | Level 0 for all requests until a higher `seq` is accepted. |
| Candidate fails parse, canonical form, schema or consistency | as in section 3.8 | Candidate refused. If no valid current roster exists, level 0 for all requests. |
| Candidate signature or threshold failure | `unknown_kid`, `bad_signature`, `threshold_not_met` | Candidate refused. Same as above. |
| Candidate `seq` or history failure | `seq_regression`, `revocation_dropped` | Candidate refused. Same as above. |
| Roster file unreadable or larger than 8 MiB | `io_error`, `too_large` | Candidate refused. Same as above. |
| Anchor missing or malformed at startup | `no_anchor` | Level 0 for all requests. The node logs and stays up. |
| Local scope or role table invalid (for example a role mapped to 4) | `bad_config` | The endpoint refuses to start. |

### 3.11 Minimal complete example

The keys, pins and signature below are obviously synthetic: they are repeated byte patterns. The signature will not verify, and verification fails with `bad_signature`. The two `kid` values are correctly derived from the synthetic keys. A verifiable example is in the test vectors (section 8, vector `r001-valid`).

On the wire the roster is the single canonical line shown first. The indented form after it is for reading only.

```
{"agents":[{"holders":["node-b"],"id":"agent-build","node":"node-a"}],"credentials":[{"agents":["agent-build"],"holder_for":["agent-build"],"id":"cred-ops-1","node":"node-b","not_after":"2027-01-24T09:00:00Z","not_before":"2027-01-10T09:00:00Z","scope":"hold"}],"issued_at":"2027-01-10T09:00:00Z","nodes":[{"id":"node-a","key":"ed25519:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","listen":"node-a.example.net:8443","roles":["agent-host"],"tls_spki_sha256":["5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"]},{"id":"node-b","key":"ed25519:b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1","roles":["operator"],"tls_spki_sha256":[]}],"not_after":"2027-02-09T09:00:00Z","not_before":"2027-01-10T09:00:00Z","revoked_credentials":[{"id":"cred-old-1","seq":6}],"revoked_keys":[{"key":"ed25519:dededededededededededededededededededededededededededededededede","seq":5}],"seq":7,"signatures":[{"kid":"56d2617ec4deb8c5","sig":"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"}],"signing_keys":[{"key":"ed25519:c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1","kid":"56d2617ec4deb8c5"},{"key":"ed25519:c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2","kid":"ae2a4ad16dc264b2"}],"threshold":1,"version":1}
```

```
{
  "agents": [
    {"holders": ["node-b"], "id": "agent-build", "node": "node-a"}
  ],
  "credentials": [
    {
      "agents": ["agent-build"],
      "holder_for": ["agent-build"],
      "id": "cred-ops-1",
      "node": "node-b",
      "not_after": "2027-01-24T09:00:00Z",
      "not_before": "2027-01-10T09:00:00Z",
      "scope": "hold"
    }
  ],
  "issued_at": "2027-01-10T09:00:00Z",
  "nodes": [
    {
      "id": "node-a",
      "key": "ed25519:a1a1...a1 (32 bytes of 0xa1)",
      "listen": "node-a.example.net:8443",
      "roles": ["agent-host"],
      "tls_spki_sha256": ["5a5a...5a (32 bytes of 0x5a)"]
    },
    {
      "id": "node-b",
      "key": "ed25519:b1b1...b1 (32 bytes of 0xb1)",
      "roles": ["operator"],
      "tls_spki_sha256": []
    }
  ],
  "not_after": "2027-02-09T09:00:00Z",
  "not_before": "2027-01-10T09:00:00Z",
  "revoked_credentials": [{"id": "cred-old-1", "seq": 6}],
  "revoked_keys": [{"key": "ed25519:dede...de (32 bytes of 0xde)", "seq": 5}],
  "seq": 7,
  "signatures": [{"kid": "56d2617ec4deb8c5", "sig": "0f0f...0f (64 bytes)"}],
  "signing_keys": [
    {"key": "ed25519:c1c1...c1 (32 bytes of 0xc1)", "kid": "56d2617ec4deb8c5"},
    {"key": "ed25519:c2c2...c2 (32 bytes of 0xc2)", "kid": "ae2a4ad16dc264b2"}
  ],
  "threshold": 1,
  "version": 1
}
```

What this example states:

- `node-b` is a named holder of `agent-build`.
- `node-b` holds a credential with scope `hold` (level 4 by default) whose `holder_for` names `agent-build`.
- Requests from `node-b` to `agent-build` therefore can reach level 4.
- Any other node can reach at most level 3 on `agent-build`, whatever its roles.

---

## 4. Request authentication

### 4.1 The header

Every HTTP request to an endpoint that uses the roster-backed backend MUST carry exactly one header line named `AgentStatus-Auth`. That includes health and metadata paths.

- A request with no such header is refused (`missing_auth`).
- A request with more than one such header is refused (`malformed_auth`).
- The header value MUST NOT be longer than 1024 bytes.

Example (one line on the wire):

```
AgentStatus-Auth: v=1; node=node-b; aud=agent-build@node-a.example.net; ts=2027-01-12T14:03:27Z; nonce=7f3c2a9e0d4b11e8a6c5f0e1d2c3b4a5; cred=cred-ops-1; sig=<128 lowercase hex characters>
```

### 4.2 Members and parsing

Parsing rules:

1. Split the value on `;`.
2. Trim spaces and horizontal tabs from both ends of each part. Empty parts are ignored.
3. Split each part on its first `=` into a name and a value, and trim spaces and tabs from both. A part with no `=` is refused (`malformed_auth`).
4. Names are case-sensitive.
5. A name that appears twice is refused (`malformed_auth`).
6. A missing required member is refused (`malformed_auth`).
7. An unknown member is ignored. Unknown members are never covered by the signature and MUST NOT affect the decision.

| Member | Req. | Value | Meaning |
|---|---|---|---|
| `v` | yes | `1` | Header version. Any other value is refused (`unsupported_version`). |
| `node` | yes | node id | The signing node. Its key is looked up in the current roster. |
| `aud` | yes | `<agent_id>@<host>` | Audience (section 4.6). |
| `ts` | yes | timestamp | Time of signing. |
| `nonce` | yes | 32 lowercase hex characters (16 random bytes) | Single-use value. |
| `cred` | no | credential id | The scoped credential being used, if any. |
| `sig` | yes | signature | Ed25519 signature over the signing input. |

### 4.3 Signing input

The signing input is exactly ten lines. Each line ends with one LF (0x0A), including the last. No line may contain CR, LF or any byte outside 0x20 to 0x7E. A request that would need one of those bytes is refused (`malformed_request`).

| Line | Content | Empty when |
|---|---|---|
| 1 | `AGENTSTATUS-REQUEST-V1` | never |
| 2 | HTTP method, uppercase, exactly as sent (for example `GET`) | never |
| 3 | Path part of the request target, byte for byte as sent, with no decoding or normalisation. It starts with `/`. For absolute-form targets, only the path is used. Asterisk-form targets are refused. | never |
| 4 | Query part of the request target, byte for byte as sent, without the leading `?`. | there is no query, or it is empty |
| 5 | Value of `aud` | never |
| 6 | Value of `node` | never |
| 7 | Value of `cred` | `cred` is absent |
| 8 | Value of `ts` | never |
| 9 | Value of `nonce` | never |
| 10 | Body digest: lowercase hex SHA-256 of the message body (section 4.4) | never. An empty body has the digest of the empty string. |

Example signing input for a GET with no query and no body:

```
AGENTSTATUS-REQUEST-V1
GET
/v1/status
                                  <- line 4: empty (no query)
agent-build@node-a.example.net
node-b
cred-ops-1
2027-01-12T14:03:27Z
7f3c2a9e0d4b11e8a6c5f0e1d2c3b4a5
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

The `<- line 4` annotation is not part of the input. Line 4 is the empty string followed by LF. The bytes signed are the UTF-8 (ASCII) bytes of the ten lines, not a hash of them.

The Host header is deliberately not signed. Proxies may rewrite it, and the audience already names the host end to end. Reverse proxies that rewrite the path or query are not supported.

### 4.4 Body digest

- The digest is SHA-256 over the message body bytes after any transfer coding has been removed and before any content coding is removed. In other words, it covers what the client put on the wire as the representation.
- The verifier buffers the body before verifying. The buffer limit is configurable and defaults to 1 MiB. A larger body is refused (`body_too_large`, HTTP 413).

### 4.5 Timestamp, skew and startup guard

- `ts` uses the timestamp grammar of section 2.3.
- The request is refused (`stale_timestamp`) if `|now - ts| > skew`.
- The skew defaults to 60 seconds and MAY be configured from 1 to 300 seconds.
- **Startup guard:** for the first `skew` seconds after a verifier process starts, requests with `ts` earlier than the process start time are also refused (`stale_timestamp`). The nonce cache is not persisted, so a request seen just before a restart could otherwise be replayed just after it.

### 4.6 Audience

The audience is the agent id, then `@`, then the host part of the owning node's `listen` member, copied from the roster exactly (lowercase; IPv6 keeps its brackets; no port). Example: `agent-build@node-a.example.net`.

The verifier builds the expected audience from three sources:

- its configured agent id;
- its configured node id, which MUST equal the agent's `node` in the roster;
- the roster's `listen` host for that node.

Why the audience binds a signature to one agent:

- One node key signs requests for many agents, and one host may serve several agents.
- Without the audience, a request captured on its way to agent A could be replayed within the skew window to agent B, on the same host or on another host. Each endpoint has its own nonce cache and would not detect the replay.
- Because `aud` is inside the signed input and each verifier accepts only its own audience, a captured signature is valid at exactly one agent endpoint.

### 4.7 Nonce uniqueness and the nonce cache

- The client generates `nonce` from a cryptographically secure random source.
- A verifier MUST refuse a second request with the same (`node`, `nonce`) pair while the first is still within its acceptance window (`replay`). The check covers every agent the verifier process serves.
- **Entry lifetime:** an entry is kept until `ts + skew + 1 s` by the verifier's clock. After that the timestamp check alone refuses any replay.
- **Capacity:** 65536 entries per verifier process by default. In addition, no single node may hold more than 4096 unexpired entries by default. Both values are configurable.
- **Eviction:** only expired entries are removed. An unexpired entry is never evicted, because evicting one would reopen a replay window.
- **When full:**
  - If inserting would exceed either the per-node quota or the total capacity after expired entries have been removed, the request is refused at level 0 with `nonce_cache_full`, HTTP 503 and `Retry-After: 1`.
  - The per-node quota means one misbehaving node cannot lock out the others.
- **Order of operations:** a nonce is inserted only after the signature has verified (step 10 below). Unauthenticated traffic therefore cannot fill the cache.

### 4.8 Verification algorithm

Checks run in this order. The first failing check decides the outcome. Every refusal yields level 0 and an HTTP response with no body and an `AgentStatus-Error: <code>` header. Operators MAY configure verifiers to send only the code `unauthorized` instead of the specific code.

1. **Header present exactly once.**
   - Missing: `missing_auth`, 401.
   - More than once: `malformed_auth`, 401.
2. **Parse per section 4.2.**
   - Fails: `malformed_auth`, 401.
3. **`v` is `1`.**
   - Fails: `unsupported_version`, 401.
4. **Roster state.** There is a current roster, it is inside its validity window, and the verifier is not in fork state.
   - Fails: `no_roster`, `roster_expired`, `roster_not_yet_valid` or `roster_fork`, 401.
5. **Audience.**
   - The configured agent id exists in the roster.
   - Its `node` equals the verifier's own node id.
   - `aud` equals the expected audience (section 4.6).
   - Fails: `bad_audience`, 401.
6. **Timestamp.** Format, skew and startup guard as in section 4.5.
   - Fails: `stale_timestamp`, 401.
7. **Node.**
   - `node` names a node in the roster. Fails: `unknown_node`, 401.
   - Its key is not in `revoked_keys`. Fails: `revoked_key`, 401.
8. **Body.** Body size is within the limit, then the digest is computed.
   - Fails: `body_too_large`, 413.
9. **Signature.** Build the signing input (section 4.3) and verify `sig` under the node's key.
   - Fails: `bad_signature`, 401.
   - A request containing forbidden bytes: `malformed_request`, 401.
10. **Nonce.** Check and insert (section 4.7).
    - Fails: `replay`, 401.
    - Cache full: `nonce_cache_full`, 503.
11. **Credential**, if `cred` is present. Each failure below is 401, and a failed credential never falls back to the role baseline.
    - 11.1. `cred` is in `revoked_credentials`: `revoked_credential`.
    - 11.2. `cred` is not in `credentials`: `unknown_credential`.
    - 11.3. The credential's `node` differs from the header `node`: `credential_mismatch`.
    - 11.4. Outside the credential window, with skew applied as in section 3.8 step 5: `credential_expired`.
    - 11.5. The agent is not in the credential's `agents`: `agent_not_in_scope`.
    - 11.6. The scope is not in the local scope table: `unknown_scope`.
    - 11.7. The scope maps to level 4, but the agent is not in `holder_for` or the node is not in the agent's `holders`: `holder_required`.
    - 11.8. Otherwise the credential level is the scope table value.
12. **Effective level.**
    - Effective level = max(role baseline, credential level). The credential level is 0 when `cred` is absent.
    - The role baseline is defined in section 5.3 and never exceeds 3.
13. **Policy.** The policy backend compares the effective level with the level the requested operation needs.
    - Fails: `insufficient_level`, 403.
    - A request that passes step 12 but has effective level 0 always fails here.

---

## 5. Scoped credentials

### 5.1 Member table

Credentials appear only inside the roster's `credentials` array. They are issued and revoked by publishing a new roster.

| Member | Type | Req. | Meaning | Bounds |
|---|---|---|---|---|
| `id` | credential id | yes | Credential identifier. It is never reused, even after revocation. | Unique across `credentials` and `revoked_credentials`. |
| `node` | node id | yes | The only node that may present this credential. | MUST name a node. |
| `scope` | scope | yes | A name looked up in the verifier's scope table. | 1 to 32 characters |
| `agents` | array of agent id | yes | The agents this credential applies to. There are no wildcards. | 1 to 1024 entries, sorted, unique, each existing. |
| `holder_for` | array of agent id | yes | The agents for which this credential claims holder standing. | 0 to 1024 entries, sorted, unique. Must be a subset of `agents`, and `node` must be a named holder of each (section 3.7). |
| `not_before` | timestamp | yes | Start of the credential window. | `not_before < not_after` |
| `not_after` | timestamp | yes | End of the credential window (exclusive). | `not_after - not_before <= 90 days` |

Wildcards are not allowed because a wildcard would silently extend to agents added later.

### 5.2 Scope-to-level table

Each verifier has a local scope table that maps scope names to levels. The default table is:

| Scope | Level | Intended use |
|---|---|---|
| `observe` | 1 | Lowest non-zero access. |
| `read` | 2 | Ordinary status reading. |
| `operate` | 3 | Highest access that does not need holder standing. |
| `hold` | 4 | Holder-only access. Subject to section 5.4. |

Rules:

- Operators MAY rename scopes, add scopes or change the mapping.
- A scope missing from the table yields `unknown_scope`, not a default level.
- Level 0 entries are allowed and have the same effect as no credential.
- The meaning of each level, that is which operations it permits, belongs to the policy backend and is not defined here.

### 5.3 Role baseline

- A verifier MAY configure a role-baseline table mapping role names to levels from 0 to 3.
- A node's baseline is the highest level among its roles. A node with no mapped roles has baseline 0.
- The default table is empty.
- Mapping any role to level 4 is a configuration error (`bad_config`), and the endpoint refuses to start.

### 5.4 Named-holder rule for level 4

Level 4 is granted on agent A to node N only when all of the following are true:

- N presents a valid credential whose scope maps to level 4;
- A is in that credential's `agents` and `holder_for`;
- N is in A's `holders` list in the current roster.

Role membership never grants level 4 under any configuration. A level-4 credential that fails the holder rule is refused outright (`holder_required`, level 0). It is not downgraded, so misconfiguration is visible rather than silently tolerated.

### 5.5 Revocation checking

- Revocation is checked on every request against the current roster snapshot.
- That covers both `revoked_credentials` and `revoked_keys`.
- Verifiers MUST NOT cache authorisation decisions across requests.

---

## 6. Transport security

1. **TLS is required for non-loopback listeners.**
   - TLS 1.3 or later. Earlier versions are refused.
   - TLS 1.3 removes cipher-suite configuration as an interoperability variable.
2. **Roster-backed backend.**
   - TLS is required on every listener, including loopback.
   - The server certificate MAY be self-signed if the SHA-256 fingerprint of its SubjectPublicKeyInfo appears in the `tls_spki_sha256` list of the owning node's roster entry.
3. **Static-token backend.** This backend's token format is outside this specification.
   - On non-loopback listeners TLS is required, and any certificate the operator chooses is allowed.
   - The client validates it however the operator configures: system roots, a private CA, or a locally configured pin.
4. **Plain HTTP** is permitted only when both of these are true:
   - the listener is bound to a loopback address only (127.0.0.0/8 or ::1);
   - the endpoint uses the static-token backend.
5. **How a client pins**, when the roster lists pins for the target node:
   - On every TLS connection, not only the first, compute SHA-256 over the DER SubjectPublicKeyInfo of the leaf certificate the server presents.
   - Compare the result with the `tls_spki_sha256` entries in the client's current roster.
   - Refuse the connection if nothing matches.
   - Pinning replaces chain, hostname and certificate-date validation for that connection. The roster's own validity window keeps the binding fresh.
   - There is no trust on first use.
   - Clients MUST NOT use TLS session resumption to pinned endpoints, because a resumed session skips the certificate the check needs.
6. **No pins listed.** If the roster lists no pins for a node that has `listen`, the client performs standard certificate validation against its configured roots and checks the certificate against the `listen` host.

---

## 7. Operator workflow and CLI

### 7.1 Files

| File | Format |
|---|---|
| Private key file | One line, `ed25519-seed:<64 hex>`, followed by LF. File mode MUST be 0600. On POSIX systems the tool refuses to read a key file readable by group or others (exit 3). |
| Public key file | One line, `ed25519:<64 hex>`, followed by LF. |
| Anchor file | Canonical JSON with members `version` (1), `threshold` and `signing_keys`, using the same entry format and ordering as the roster. |
| Draft file | Same members as a roster, except that `signatures` is absent and `seq`, `issued_at`, `not_before` and `not_after` are optional. Whitespace and any array order are allowed, and the tool normalises them when signing. Duplicate members are still refused. A revocation entry with no `seq` means "the `seq` of the next signed roster". |
| Roster file | Canonical, signed (section 3). |

### 7.2 Common conventions

- The helper is `agentstatus roster <command> [flags]`.
- Output goes to stdout. Diagnostics go to stderr as one line: `agentstatus roster: <code>: <message>`.
- Exit codes for every command:

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | Validation or verification refused. The code is printed. |
| 2 | Usage error. |
| 3 | I/O error or unsafe key-file permissions. |
| 4 | Output file exists. The tool never overwrites; use a new path. |

### 7.3 Commands

| Command | Arguments | Input | Output |
|---|---|---|---|
| `keygen` | `--out PREFIX` | none | Writes `PREFIX.key` (mode 0600) and `PREFIX.pub`. Prints `kid=<kid> key=ed25519:<hex>`. Used for both coordinator and node keys. |
| `pin` | `--cert FILE` | PEM certificate. The first certificate is taken as the leaf. | Prints the SPKI SHA-256 as 64 hex characters. |
| `init` | `--signing-key PUBFILE` (repeatable), `--threshold N`, `--out DRAFT` | Public key files | A new draft with signing keys and threshold set and empty lists. |
| `signers set` | `--draft DRAFT`, `--signing-key PUBFILE` (repeatable), `--threshold N` | Draft | Replaces the signing key set and threshold in the draft. |
| `node add` | `--draft DRAFT`, `--id ID`, `--key PUBFILE`, `--role R` (repeatable), `--listen HOST:PORT`, `--pin HEX` (repeatable, at most 2) | Draft | Adds the node. Exit 1 if the id or key already exists or the key is revoked. |
| `node update` | Same flags as `node add`. Only the given flags change. | Draft | Updates the node. Replacing `--key` does not revoke the old key; use `key revoke`. |
| `node remove` | `--draft DRAFT`, `--id ID` | Draft | Exit 1 if the node owns agents, is a holder or holds credentials. |
| `agent add` | `--draft DRAFT`, `--id ID`, `--node NODE` | Draft | Adds the agent. Exit 1 if the node has no `listen`. |
| `agent remove` | `--draft DRAFT`, `--id ID` | Draft | Exit 1 if any credential references the agent. |
| `holder add` / `holder remove` | `--draft DRAFT`, `--agent ID`, `--node NODE` | Draft | Edits `holders`. Removing a holder still referenced by a credential's `holder_for` gives exit 1. |
| `cred issue` | `--draft DRAFT`, `--id ID`, `--node NODE`, `--scope S`, `--agent ID` (repeatable), `--holder-for ID` (repeatable), `--not-before TS` (default: time of signing), `--valid-for DURATION` (at most 90 days) | Draft | Adds the credential. Exit 1 if the id was ever used or section 3.7 is violated. |
| `cred revoke` | `--draft DRAFT`, `--id ID` | Draft | Moves the credential to `revoked_credentials` with `seq` pending. |
| `key revoke` | `--draft DRAFT`, `--key ed25519:HEX` | Draft | Adds the key to `revoked_keys` with `seq` pending. Exit 1 if the key is still in `nodes` or `signing_keys`. |
| `sign` (first signer) | `--draft DRAFT`, `--key KEYFILE`, `--prev ROSTER` or `--seq N`, `--valid-for DURATION` (default 30 days, at most 90), `--out ROSTER` | Draft, plus the previous roster if given | Freezes the body: `seq` is the previous seq + 1 or N, `issued_at` and `not_before` are now, and `not_after` is now + duration. Pending revocation seqs are filled in, the encoding is canonicalised and one signature is added. Writes the roster even if the threshold is not yet met. |
| `sign` (co-signer) | `--roster ROSTER`, `--key KEYFILE`, `--out ROSTER2` | Partially signed roster | Adds one signature without changing the body. Exit 1 if this kid has already signed or is not in `signing_keys`. |
| `verify` | `ROSTER`, `--anchor FILE` or `--prev ROSTER` (repeatable for a chain, oldest first), `--at TS` (default now), `--skew DURATION` (default 60s), `--partial` | Roster files | Applies section 3.8. Prints `accepted seq=<n> sha256=<hex of file>` with exit 0, or `refused: <code>` with exit 1. With `--partial`, a threshold shortfall prints `incomplete <have>/<need>` and exits 1. |
| `list` | `ROSTER`, `--anchor FILE` or `--prev ROSTER` or `--unverified`, `--kind nodes\|agents\|holders\|credentials\|revoked\|signers` (default all), `--json` | Roster | One principal per line as `<kind> <id> <key or fields>`, or a JSON array with `--json`. Without verification flags it refuses (exit 2). `--unverified` prefixes every line with `UNVERIFIED`. |
| `export-anchor` | `--roster ROSTER`, `--anchor FILE` or `--prev ROSTER`, `--out FILE` | Verified roster | Anchor file holding that roster's signing keys and threshold. |
| `vectors` | `DIR` | Test vector directory | Runs section 8. Prints one `PASS <name>` or `FAIL <name>: <expected> got <actual>` per vector. Exit 0 only if all pass. |

### 7.4 Step-by-step guide for a new operator

1. **Decide key custody.**
   - Small deployment: two coordinator keys with threshold 1. One is used day to day on an offline or rarely connected machine. The other is kept offline as a recovery key.
   - Larger deployment: three keys with threshold 2, held by different people.
   - Never place a coordinator private key on a node that serves agents.
2. **Generate coordinator keys.** Run `keygen` once per key. Back up each `.key` file to separate offline media.
3. **Create the draft.** Run `init` with all coordinator public keys and the threshold. Keep the draft under version control. It contains no secrets.
4. **Prepare each node.** On every node:
   - run `keygen` for the node key, and keep the private key on the node;
   - create the TLS certificate (self-signed is fine) and run `pin` on it;
   - send the operator the node public key, the pin and the `host:port` it will listen on.
5. **Populate the draft.**
   - Run `node add` for each node and `agent add` for each agent.
   - Run `holder add` only for the nodes that truly need level 4.
   - Run `cred issue` for each grant. Keep credential lifetimes short (for example 14 days) and re-issue under new ids.
6. **Sign and verify.**
   - Run `sign` with `--seq 1` and `--valid-for 30d`.
   - Collect co-signatures until the threshold is met.
   - Run `verify` against the anchor and `export-anchor` once to produce the anchor file.
7. **Distribute.**
   - Install the anchor file on every node through your configuration management.
   - Deliver the roster file by any channel. The roster authenticates itself, so the channel only needs to be available, not trusted.
8. **Publish alongside each agent address:**
   - the agent id;
   - the owning node id;
   - the exact audience string `<agent_id>@<host>`;
   - the TLS SPKI pin or pins;
   - the coordinator key ids and threshold, or the SHA-256 of the anchor file.

   Third-party clients need all of these to connect and sign.
9. **Maintain on a schedule.**
   - Re-sign with `--prev` at about half the validity period, for example every 15 days for a 30-day roster, even if nothing changed. A roster that expires turns every endpoint to level 0.
   - Archive every signed roster. The archive is needed to investigate a fork and to bring a node that missed a rotation up to date.
10. **Revoke a credential.**
    - Run `cred revoke`, sign and distribute.
    - Revocation takes effect at each verifier when it receives the roster.
    - For urgent cases, also shorten the next roster's validity so that stragglers fail closed sooner.
11. **Rotate a node key.**
    - Add the new key with `node update` and revoke the old one with `key revoke`, then sign and distribute.
    - Wait until all verifiers report the new `seq`, then switch the node to its new private key. Requests from that node are refused in between.
12. **Rotate a TLS certificate.**
    - Add the new pin next to the old one and distribute.
    - Deploy the new certificate.
    - Remove the old pin in the next roster.
13. **Rotate a coordinator key.**
    - Run `signers set` with the new set, then sign with enough keys to meet both the old and the new threshold (section 3.8 step 4).
    - Also revoke the old key with `key revoke`, unless it is still meant to sign.
    - Afterwards, update the anchor files used for new installations.
14. **If a coordinator key is compromised:**
    - If the remaining keys still meet the threshold, rotate the compromised key out at once and revoke it.
    - If they do not, re-anchor every node by hand. The compromised key can sign anything until then.

---

## 8. Test vectors

### 8.1 Layout

```
testdata/roster-v1/
  README.md               description; this section is normative
  keys/                   synthetic test-only keys
    coord-1.key  coord-1.pub  coord-2.key  coord-2.pub
    node-a.key   node-a.pub   node-b.key   node-b.pub   node-c.key  node-c.pub
  anchor.json             anchor for coord-1 and coord-2, threshold 1
  config.json             default verifier config: skew 60, scope table,
                          role baseline {"operator": 3}, nonce capacities,
                          local node id node-a, local agent id agent-build
  roster/<NNN>-<name>/    roster acceptance vectors
    case.json
    candidate.json        candidate roster bytes, exactly as distributed
    prev.json             optional: the current roster before the candidate
  request/<NNN>-<name>/   request verification vectors
    case.json
    roster.json           the roster in force
    step-<k>.http         raw HTTP/1.1 request bytes, CRLF line endings
```

Every vector has a `case.json` with these members:

- `description`
- `now`: the verifier clock, as a timestamp
- `started_at`: optional; process start time for the startup guard, by default one hour before `now`
- `config_override`: optional; merged over `config.json`
- the expectation:
  - roster vectors: `{"result":"accept"}` or `{"result":"refuse","error":"<code>"}`;
  - request vectors: `steps`, an ordered list of `{"request":"step-<k>.http","now":"<optional per-step time>","required_level":<n>,"expect":{"error":"<code or null>","level":<n>,"status":<http status>}}`.

All signatures in the vectors are deterministic Ed25519 (RFC 8032), so the files are byte-stable and regenerating them must reproduce them exactly.

### 8.2 Required vectors

| Vector | Asserts |
|---|---|
| `roster/001-valid` | A correctly signed roster, checked against the anchor, is accepted. |
| `roster/002-tampered-body` | One byte changed in a signed value: `bad_signature`. |
| `roster/003-unknown-kid` | Signature `kid` not in `signing_keys`: `unknown_kid`. |
| `roster/004-kid-mismatch` | `kid` not derived from its key: `bad_kid`. |
| `roster/005-expired` | `now` is later than `not_after` + skew: `expired`. |
| `roster/006-not-yet-valid` | `now` is earlier than `not_before` - skew: `not_yet_valid`. |
| `roster/007-seq-regression` | Candidate seq lower than `prev.json`: `seq_regression`. |
| `roster/008-fork` | Same seq as `prev.json`, different body: `fork`. A follow-up request step expects `roster_fork`. |
| `roster/009-same-seq-identical` | Same seq, identical body: accepted as a no-op. |
| `roster/010-duplicate-member` | A member repeated inside a node object: `duplicate_member`. |
| `roster/011-noncanonical-number` | `"seq":7.0`: `noncanonical`. |
| `roster/012-noncanonical-order` | Nodes out of order: `noncanonical`. |
| `roster/013-threshold-not-met` | Threshold 2 with one signature: `threshold_not_met`. |
| `roster/014-rotation` | New signing set signed by both the old and the new key: accepted. A second candidate signed by only the new key: `threshold_not_met`. |
| `roster/015-revocation-dropped` | A revoked key from `prev.json` is missing: `revocation_dropped`. |
| `roster/016-holder-inconsistent` | `holder_for` names an agent where the node is not a holder: `inconsistent`. |
| `request/001-valid` | `node-c` with a `read` credential: level 2, status 200. |
| `request/002-replay-outside-skew` | `ts` 61 s before `now`: `stale_timestamp`, 401. |
| `request/003-nonce-reuse` | Step 1 accepted. Step 2 is the identical bytes 5 s later: `replay`, 401. |
| `request/004-wrong-audience` | `aud` names a different agent on the same host: `bad_audience`. |
| `request/005-revoked-credential` | `cred` is in `revoked_credentials`: `revoked_credential`. |
| `request/006-holder-escalation-role` | `node-b` with role `operator` (baseline 3), no credential, required level 4: `insufficient_level`, 403. |
| `request/007-holder-escalation-cred` | `node-c` with a `hold` credential, empty `holder_for`, not a holder: `holder_required`, level 0. |
| `request/008-holder-valid` | `node-b`, holder, with a `hold` credential: level 4. |
| `request/009-missing-header` | No header: `missing_auth`. |
| `request/010-tampered-body` | Body changed after signing: `bad_signature`. |
| `request/011-unknown-member` | An extra `foo=bar` member: accepted, same result as `001`. |
| `request/012-nonce-cache-full` | `config_override` sets the per-node quota to 1. Two distinct nonces: the second gives `nonce_cache_full`, 503. |
| `request/013-startup-guard` | `ts` earlier than `started_at`, within skew: `stale_timestamp`. |

### 8.3 Running the vectors in a third implementation

1. Provide an injectable clock and an entry point that takes a roster, a config and a raw HTTP request and returns (error code or none, level).
2. For each `roster/` directory:
   - start from `anchor.json`;
   - if `prev.json` exists, accept it at `now` first (it must be accepted);
   - submit `candidate.json` and compare the result and error code.
3. For each `request/` directory:
   - create a fresh verifier with `roster.json`, the merged config, an empty nonce cache and `started_at`;
   - run the steps in order against the same verifier instance;
   - compare error, level and status.
4. An implementation conforms only if every vector passes with exactly the expected error codes. The project's own `agentstatus roster vectors testdata/roster-v1` does the same.

---

## 9. Versioning and extension

### 9.1 Version rules

- **Version numbers.** The roster `version`, the header `v` and the domain-separation strings `AGENTSTATUS-ROSTER-V1` and `AGENTSTATUS-REQUEST-V1` all carry the version. A new version changes all of the relevant ones.
- **Closed roster schema.** In version 1, unknown roster members at any level are refused. A verifier that ignored a member it did not understand might also ignore a new restriction. Every roster change that affects security therefore needs a new `version`.
- **Open header.** Unknown header members are ignored, and they are never signed. A header extension that must be authenticated, or that changes a decision, needs `v=2` with a new signing-input label.
- **Transition.** During a migration, coordinators MAY publish rosters of both versions side by side, and a verifier MAY accept both. Each roster version keeps its own `seq` sequence.
- **Error codes.** Codes are part of the interface. New codes may be added in a minor revision of this document. Existing codes keep their meaning.

### 9.2 Out of scope

This specification deliberately does not cover:

- how rosters are transported or fetched, or the timing of distribution;
- coordinator availability, replication or consensus;
- confidentiality of the roster (it is public data, but operators may restrict who receives it);
- client authentication by TLS client certificates;
- signing or integrity of responses beyond TLS;
- the static-token backend's token format;
- which operations require which level;
- hardware key storage;
- clock synchronisation;
- federation of several coordinators;
- rate limiting;
- reverse proxies that rewrite the path or query;
- Ed25519 edge-case point encodings beyond the S < L check (the vectors avoid them).

---

## Decisions taken in this document

The approved design did not specify any of the following. Each decision is followed by its reason.

1. **Header name `AgentStatus-Auth`.** A product-prefixed name avoids the deprecated `X-` prefix and avoids colliding with `Authorization`, which a static-token backend may use.
2. **Key id = first 8 bytes of SHA-256 of the public key, in hex.** A derived id cannot drift out of sync with its key, and verifiers can recompute it.
3. **Lowercase hex for every binary value (keys, pins, signatures, nonces, digests).** One encoding removes base64 alphabet and padding variants.
4. **Second-precision UTC timestamps as strings, not numbers.** They are readable, they sort as strings, and they avoid number-range questions.
5. **Signature arrays sorted by `kid`, other arrays sorted by their id field.** Each roster then has exactly one canonical encoding.
6. **Domain-separation prefixes on all signed bytes.** A signature made for one purpose can never verify for another.
7. **Signatures exclude the `signatures` member and do not cover each other.** Co-signers can then sign independently and in any order.
8. **A rotating roster must meet both the old and the new threshold.** This proves that the old keys approved the change and that someone holds the new keys.
9. **Same seq with different content enters a persistent fail-closed fork state.** Equivocation means a compromised key or operator error, and neither should be resolved automatically.
10. **The distributed roster file must be byte-canonical, with no trailing newline.** Re-encoding and comparing bytes is the simplest strict check, and there is only one form to sign.
11. **Unknown roster members are refused; unknown header members are ignored.** The header rule is the one the request asked for. The roster rule stops a verifier from silently skipping a restriction it does not understand.
12. **Credentials live only inside the roster.** There is one signed artifact and one distribution path, and issuance and revocation share the same latency.
13. **Maximum validity of 90 days for rosters and credentials, with a 30-day default.** This limits how long a stale or captured document can last, while still allowing monthly operations.
14. **Ten-line signing input; the Host header is not signed.** Proxies rewrite Host, and the audience already names the host end to end.
15. **16-byte hex nonce; the cache is keyed by (node, nonce); capacity 65536 with a 4096 per-node quota; expired-first eviction; 503 when full.** Never evicting a live entry keeps replay impossible, and the quota contains one noisy node.
16. **Nonce inserted after signature verification.** Unauthenticated traffic cannot fill the cache.
17. **Startup guard refusing `ts` earlier than process start during the first skew interval.** The cache is not persisted, so this closes the replay window across a restart.
18. **The audience host comes from the roster `listen` member.** Client and verifier then build the audience from the same signed source.
19. **Default scope names `observe`, `read`, `operate` and `hold` for levels 1 to 4.** These are short names that do not depend on any product. Operators may remap them.
20. **The role baseline is capped at 3 and a level-4 credential failing the holder rule is refused, not downgraded.** Role membership must never grant level 4, and misconfiguration should be visible.
21. **One key per node.** This keeps the schema small. Rotation costs a short, documented window of refusals.
22. **Up to two TLS pins per node.** This allows a certificate rollover without downtime.
23. **TLS 1.3 minimum; no session resumption to pinned peers.** This removes cipher configuration, and a resumed session would skip the pin check.
24. **Pins replace chain, name and date validation.** The roster window already bounds how fresh the binding is.
25. **Refusals return a code in the `AgentStatus-Error` header (401, 403, 413 or 503) with an option to suppress specific codes.** Debugging across implementations needs the codes, and the roster they would reveal is not secret.
26. **CLI is a subcommand, `agentstatus roster`, with exit codes 0 to 4 and refusal to overwrite files.** It ships with the main binary, and signed history is never destroyed by accident.
27. **Ed25519 verification is cofactorless with the S < L check, and edge-case encodings are left out of scope.** This matches common library behaviour while keeping the test vectors portable.
