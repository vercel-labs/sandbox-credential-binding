# RFC 0001: Lowering SCB v0.1 Grants to Vercel Sandbox `NetworkPolicy`

- **Status:** Withdrawn (Superseded by RFC 0002)
- **Superseded By:** [RFC 0002: Session-Scoped `forwardURL` Proxy for Vercel Sandbox](./0002-vercel-sandbox-forward-proxy.md)
- **Date:** 2026-12-09 (Withdrawn 2026-12-21)
- **Spec Version:** SCB `0.1-draft`
- **Target API:** `@vercel/sandbox@5.1.0` `NetworkPolicy`

---

## Withdrawal Notice

Static `NetworkPolicy` lowering (Tier 1) has been **withdrawn** and removed from `@scb/vercel-sandbox-adapter`, superseded by [RFC 0002](./0002-vercel-sandbox-forward-proxy.md) (`forwardURL` + session-scoped OIDC proxy).

### Why Tier 1 static lowering was retired

Live qualification against `@vercel/sandbox@5.1.0` (preserved in Section 8 below) demonstrated that compiling SCB grants into static `NetworkPolicy` header transforms cannot achieve full SCB v0.1 conformance:

- **No dynamic revocation or rotation on keep-alive sockets (`SCB-08`, `SCB-09`, `SCB-10`).** `NetworkPolicy` snapshots rules per TLS connection (HTTP/1.1 keep-alive and HTTP/2), so `sandbox.update({ networkPolicy })` cannot cut off or rotate credentials on already-open connections.
- **`Sandbox.fork()` and pause/resume copy embedded secrets (`SCB-7.4`).** Because static `transform.headers` rules embed raw secret bytes inside `NetworkPolicy`, secrets persist with durable sandbox config and transfer across `Sandbox.fork()`.
- **Bypassable `match.path` denials (`SCB-16`).** `NetworkPolicy` `match.path` does not canonicalize `//`, `%2e%2e`, `%2f`, or `\`, allowing path-based `deny` rules to be bypassed while still injecting credentials.
- **No `deny` rules or placeholder-mode safety without degradations.** Basic auth (`SCB-02`, `SCB-18`), query/path placements (`SCB-19`), explicit `deny` rules, multi-slot placeholder hosts, and confused-deputy `403 scb_placeholder_misbound` rejections (`SCB-04`, `SCB-05`) all failed closed or required passive `degradations[]`.

Collapsing to two full-conformance substrates—**Dev = `guest-sandbox` (`native` embedded MITM)** and **Prod = Vercel Sandbox (`forwarded` `forwardURL` + `/api/scb-proxy`, RFC 0002)**—behind the shared `ScbSessionBinder` interface eliminates the dev → prod security cliff and removes ~1,940 lines of Tier 1 lowering, hybrid routing, and degradation machinery.

### Preserved historical evidence

The original draft design remains below for reference. In particular, **Section 8 (Live Qualification Proof against `@vercel/sandbox@5.1.0`)** and **Section 10.2 (Upstream Firewall Feature Asks)** are explicitly preserved as the empirical evidence that motivated RFC 0002 and future native `scb.core` platform support.

---

## 1. Problem Statement

A control plane running sandboxes across both local microVMs (such as `guest-sandbox-scb`, which implements `scb.core` natively) and hosted Vercel Sandboxes needs to describe credential access once using SCB v0.1 Profiles and Resolved Proxy Grants.

Vercel Sandbox enforces egress policy outside the guest VM in two ways:

1. **Declarative `NetworkPolicy` rules** (`Sandbox.create({ networkPolicy })` and `sandbox.update({ networkPolicy })`), which match headers, methods, and paths and apply header transforms or synthetic HTTP responses with zero extra infrastructure.
2. **External proxy forwarding (`forwardURL` + `defineSandboxProxy`)**, which routes matched hosts out of the sandbox through an authenticated external HTTP proxy.

Declarative `NetworkPolicy` rules are not a full `scb.core` proxy. Live probes against `@vercel/sandbox@5.1.0` (Section 8) show that `NetworkPolicy` snapshots rules per TLS connection (both HTTP/1.1 keep-alive and HTTP/2), evaluates exact host keys exclusively over wildcards, substitutes only the first matching rule per host, and does not canonicalize `//`, `%2e%2e`, `%2f`, or `\` in `match.path`. Treating `NetworkPolicy` as equivalent to `scb.core` would silently drop security invariants; refusing to share Profiles would force control planes to maintain two separate credential schemas.

This RFC specifies a two-tier model for Vercel Sandbox:

- **Tier 1 (Zero-infra `NetworkPolicy` lowering):** A pure, stateless TypeScript compiler ([`packages/vercel-sandbox-adapter/`](../packages/vercel-sandbox-adapter/)) targeting `@vercel/sandbox@5.1.0` exclusively. It lowers `mode: "inject"` grants (including multi-header `inject` bundles on one host) and opt-in single-slot `mode: "placeholder"` grants (`placeholderStrategy: "match-headers"`), fails closed on anything `NetworkPolicy` cannot enforce safely (`deny` rules, Basic auth, non-header placements, multi-slot placeholder hosts, overlapping exact/wildcard host keys), and reports every remaining gap in a passive `degradations[]` array.
- **Tier 2 (`forwardURL` + `defineSandboxProxy` polyfill for native `scb.core`):** Grants that Tier 1 rejects—or workloads that require per-request keep-alive revocation, RFC 3986 path canonicalization, Basic auth, non-443 HTTPS ports, or hard `403 scb_placeholder_misbound` responses—route through an external SCB proxy via `forwardURL`. Live qualification (Section 8.3) confirmed that `forwardURL` + `defineSandboxProxy` is a viable `scb.core` polyfill today—carrying verified RS256 OIDC tokens, stripping guest-forged forwarding headers, blocking direct guest egress to the proxy host, preserving raw paths in `Vercel-Forwarded-Path`, preserving duplicate headers on the wire, and enforcing mid-connection rotation and revocation over HTTP/1.1 keep-alive—provided the proxy reads raw `Vercel-Forwarded-Path` and raw multi-value headers *before* `defineSandboxProxy` normalizes URLs and joins Fetch `Headers`. Tier 2 serves both as an immediate polyfill and as a concrete illustration of what native `scb.core` support in Vercel Sandbox would eliminate.

Note that for ordinary private npm registry installs inside Vercel Sandboxes, `@vercel/sandbox@5.1.0` already ships first-class `credentials: { npm: true }`; SCB lowering is aimed at general HTTP API credentials shared across local and hosted sandboxes.

---

## 2. Concrete Example

Here is what lowering produces for a single placeholder-mode grant with an `allow` rule under opt-in `placeholderStrategy: "match-headers"` (grants with `deny` rules fail closed; see Section 5.1 and Section 8.2):

**Input (Resolved Proxy Grant):**

```json
{
  "spec_version": "0.1",
  "grant_id": "gr-api",
  "mode": "placeholder",
  "expires_at": "2026-12-09T21:00:00Z",
  "profile": {
    "spec_version": "0.1",
    "id": "example.api",
    "credentials": [
      {
        "id": "token",
        "env": ["EXAMPLE_API_TOKEN"],
        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
      }
    ],
    "endpoints": [
      {
        "host": "api.example.test",
        "rules": [
          { "action": "allow", "methods": ["GET", "POST"], "paths": ["/v1/**"] }
        ]
      }
    ]
  },
  "bindings": {
    "token": {
      "placeholder": "scb_ph_v1_91ab4f02c8e71234567890abcdef12",
      "secret": { "kind": "inline", "value": "sk_live_real_secret" }
    }
  }
}
```

**Lowered output (`lowerScbGrantsToNetworkPolicy([grant], { placeholderStrategy: "match-headers", basePolicy: "allow-all" })`):**

- `guestEnv`: `{ "EXAMPLE_API_TOKEN": "scb_ph_v1_91ab4f02c8e71234567890abcdef12" }` (never contains the real secret).
- `nextExpiryMs`: `1796850000000` (earliest future expiry across grants, as a control-plane reconciliation hint).
- `grants`: `[{ grantId: "gr-api", profileId: "example.api", mode: "placeholder", hosts: ["api.example.test"], expiresAt: "2026-12-09T21:00:00Z", expiresAtMs: 1796850000000, ttlMs: ..., expired: false }]`.
- `networkPolicy`:

```json
{
  "allow": {
    "*": [],
    "api.example.test": [
      {
        "match": {
          "headers": [
            {
              "key": { "regex": "^(?i:authorization)$" },
              "value": { "regex": "^(?i:bearer) scb_ph_v1_91ab4f02c8e71234567890abcdef12$" }
            }
          ],
          "method": ["GET", "POST"],
          "path": { "regex": "^/v1(?:/.*)?$" }
        },
        "transform": [{ "headers": { "Authorization": "Bearer sk_live_real_secret" } }]
      },
      {
        "match": {
          "headers": [
            {
              "key": { "regex": "^(?i:authorization)$" },
              "value": { "regex": "^(?i:bearer) scb_ph_v1_91ab4f02c8e71234567890abcdef12$" }
            }
          ]
        },
        "response": {
          "statusCode": 403,
          "contentType": "application/json",
          "body": "{\"error\":\"scb_endpoint_denied\"}"
        }
      }
    ]
  }
}
```

- `degradations`: lists each remaining gap with `conformanceId`, `code`, `severity`, and `confidentiality` (`SCB-01`, `SCB-04`, `SCB-05`, `SCB-06`, `SCB-07`, `SCB-08`, `SCB-09`, `SCB-10`, `SCB-12`, `SCB-16`, and `SCB-7.4`).

Unauthenticated requests to `api.example.test` do not match the placeholder header rule and pass through untouched (`SCB-15`). When the grant expires or is revoked, the host control plane can drop the secret immediately and pass a secret-free `LowerTombstone` in `options.tombstones` so new connections receive `403 scb_grant_expired` or `403 scb_grant_revoked`.

---

## 3. Alternatives, Scope Decisions, and Tradeoffs

We considered three overall directions before settling on the two-tier model with `placeholderStrategy: "fail-closed"` as the default:

1. **Wait for native `scb.core` in Vercel Sandbox.** Cleanest long-term semantics, but leaves control planes running both local microVMs (`guest-sandbox-scb`) and hosted Vercel Sandboxes maintaining two credential formats until native support ships.
2. **Require an external `forwardURL` proxy for every grant.** Preserves full `scb.core` semantics (pending boundary qualification), but adds an always-on proxy hop even for simple `mode: "inject"` grants (like an AI Gateway key) that `NetworkPolicy` already handles directly.
3. **Default placeholder grants to `match-headers` lowering.** Convenient, but violates SCB's fail-closed admission contract: callers expecting full `scb.core` enforcement would silently inherit keep-alive TTL, path-normalization, and persistent secret-residency gaps. Defaulting to `fail-closed` makes degraded lowering an explicit caller choice.

During Stage 2 review and live probing, we also cut five features that existed in earlier drafts because they added surface area without improving safety:

- **Single target (`@vercel/sandbox@5.1.0`) only:** Dropped legacy `vercel-sandbox-v2` and generic `transform-only` targets (`LowerTarget`, `options.target`). One live target keeps the compiler small and grounded in empirically tested proxy behavior.
- **No `placeholderStrategy: "ambient"`:** Silently turning a `mode: "placeholder"` grant into ambient injection breaks multi-grant dispatch (`SCB-14`) and stamps unauthenticated requests (`SCB-15`). Callers who want unconditional header injection should declare `mode: "inject"` on the grant.
- **No `emitMisboundDenyRules`:** Synthesizing `403` rules across a fixed list of known header names still left arbitrary custom headers and unbound hosts unguarded while multiplying per-host rules. Hard `403 scb_placeholder_misbound` enforcement belongs in the `forwardURL` polyfill or native `scb.core`.
- **No in-compiler CSPRNG placeholder minting:** Dropped `options.mintPlaceholder`. Per SCB §4.4.2, a Resolved Proxy Grant already carries its placeholders, keeping `lowerScbGrantsToNetworkPolicy` pure and deterministic. Host admission code can call the exported `mintScbPlaceholder(prefix?)` helper before invoking the compiler.
- **No separate `timers[]` array:** Folded `expiresAtMs` and `ttlMs` onto `grants[]` (`LoweredGrantSummary`) and added top-level `nextExpiryMs: number | null`. Calling these fields expiry reconciliation hints rather than "timers" reflects that `sandbox.update({ networkPolicy })` cannot enforce mid-connection cutoffs on its own.

**Tradeoffs accepted by this design:**

- The adapter is stateless and pure: it cannot hold open connections or run background loops. Lifecycle updates (`SCB-08`–`SCB-10`) depend on the host control plane scheduling re-lowering around `nextExpiryMs` and calling `sandbox.update({ networkPolicy })`.
- As confirmed empirically in Section 8, `sandbox.update({ networkPolicy })` applies only to **new** TLS connections and leaves already-open HTTP/1.1 keep-alive and HTTP/2 connections injecting the previous secret. Workloads that need hard mid-connection revocation or short-TTL cutoffs on long-lived sockets must use Tier 2 (`forwardURL`) or native `scb.core`.

---

## 4. Target Contract (`@vercel/sandbox@5.1.0`)

The adapter emits objects with structural parity against `@vercel/sandbox@5.1.0`:

```ts
type NetworkTransformer = { headers?: Record<string, string> };
type NetworkPolicyMatcher = { exact?: string } | { startsWith?: string } | { regex?: string };
type NetworkPolicyKeyValueMatcher = { key?: NetworkPolicyMatcher; value?: NetworkPolicyMatcher };
type NetworkPolicyMatch = {
  path?: NetworkPolicyMatcher;
  method?: string[];
  queryString?: NetworkPolicyKeyValueMatcher[];
  headers?: NetworkPolicyKeyValueMatcher[];
};
type NetworkPolicyResponse = {
  statusCode: number;
  headers?: Record<string, string>;
  body?: string;
  contentType?: string;
};
type NetworkPolicyRule = { match?: NetworkPolicyMatch } & (
  | { transform: NetworkTransformer[]; forwardURL?: never; response?: never }
  | { forwardURL: string; transform?: never; response?: never }
  | { response: NetworkPolicyResponse; transform?: never; forwardURL?: never }
);
type NetworkPolicy =
  | "allow-all"
  | "deny-all"
  | {
      allow?: string[] | Record<string, NetworkPolicyRule[]>;
      subnets?: { allow?: string[]; deny?: string[] };
    };
```

Key proxy semantics verified against `@vercel/sandbox@5.1.0` (Section 8):

- `NetworkPolicyMatcher.regex` uses RE2 (no lookahead, lookbehind, or backreferences).
- `NetworkPolicyResponse.contentType` is required whenever `response.body` is set.
- Rules in `allow[host]` evaluate **first-match-wins** in declaration order: once a rule matches, its action executes and no later rule on that host runs.
- **Exact host keys shadow wildcard keys completely:** If `allow` contains both `*.example.test` (or `*`) and `api.example.test`, requests to `api.example.test` evaluate *only* `allow["api.example.test"]`—even when `allow["api.example.test"]` is `[]`, which also disables TLS interception for that host.

---

## 5. Mapping Classification and Multi-Grant Composition

### 5.1 Always Fail-Closed (`scb_unsupported`)

Capability requirements are computed across **all** credentials declared in `profile.credentials` (including optional unbound credentials, per SCB §6.1 Step 2). Regardless of `placeholderStrategy`, the adapter rejects any grant requiring mechanics that `@vercel/sandbox@5.1.0` `NetworkPolicy` cannot enforce safely:

| Grant Feature | Missing Capability | Reason |
| --- | --- | --- |
| `authorization_basic_password` (`SCB-02`, `SCB-15`) | `scb.core` | Static `transform.headers` cannot Base64-decode `Authorization: Basic`, split on the first `:`, preserve the guest-supplied username, and re-encode `<user>:<secret>`. |
| `authorization_basic_username` (`SCB-18`) | `scb.basic_username` | Same limitation for preserving the guest-supplied password in `<secret>:<pass>`. |
| `query` placement (`SCB-19`) | `scb.query` | `NetworkTransformer` modifies HTTP headers only, not URL query parameters. |
| `path_template` placement (`SCB-20`) | `scb.path_template` | `NetworkTransformer` cannot rewrite URL path segments. |
| `aws_sigv4` placement (`SCB-21`) | `scb.aws_sigv4` | Declarative rules cannot hash request payloads or compute AWS SigV4 HMAC signatures. |
| Non-443 endpoint `port` | `scb.core` | `NetworkPolicy.allow` keys are DNS host patterns bound to HTTPS port 443, not `(host, port)` tuples. |
| Any `deny` rule (`SCB-15`, `SCB-16`) | `scb.l7_rules` | Live Probe #2 proved that `/v1//admin/keys`, `/v1/items/%2e%2e/admin/keys`, `/v1/admin%2fkeys`, and `/v1/admin\keys` bypass `match.path` denies on v5 and still substitute the secret (Section 8.2). In `mode: "inject"`, a `403` `response` rule would also block unauthenticated requests (`SCB-15`). Use Tier 2 (`forwardURL`) or native `scb.core` for `deny` rules. |
| `mode: "placeholder"` under default `placeholderStrategy: "fail-closed"` | `scb.core` | Callers must explicitly opt into `placeholderStrategy: "match-headers"` to accept the degraded invariants below. |

### 5.2 Direct Lowering (`mode: "inject"`)

Grants with `mode: "inject"`, port `443`, a single `authorization` or `header` placement, and no `deny` rules lower under both `fail-closed` and `match-headers`:

- Each `allow` rule lowers to `{ match: { method?, path? }, transform: [{ headers: { [name]: value } }] }`.
- When `rules` is omitted or empty, a single unguarded `{ transform: [{ headers: { [name]: value } }] }` rule is emitted.
- **Same-host multi-credential merging (Maintainer Phase 1):** Multiple active `inject` grants targeting the exact same host with disjoint header slots and identical normalized `allowRules` merge into one multi-header `transform` per `(method, path)` rule (using `Object.fromEntries` so keys such as `__proto__` are never corrupted). This lets a control plane bind, for example, both `Authorization: Bearer <token>` and `x-vercel-team-id: <team>` on `ai-gateway.vercel.sh` without first-match-wins dropping the second header.
- **Fail closed on incompatible overlaps (`scb_grant_conflict`):**
  - Duplicate host entries within a single profile fail closed.
  - Overlapping `(host, header slot)` claims across grants fail closed unless their declared `methods` sets are disjoint on the exact same host.
  - **Overlapping wildcard and exact grant hosts** (e.g., `*.example.test` and `api.example.test`, `SCB-17`) always fail closed—even with disjoint methods or slots—because exact host keys shadow wildcards completely on v5 (Section 8.2).
  - Multiple `inject` grants on the same host with differing `allowRules` fail closed rather than silently dropping one credential under first-match-wins.
- **Expired `inject` grants emit no host entry:** When `nowMs >= expiresAtMs`, an expired `inject` grant emits nothing into `networkPolicy.allow`—never an empty `allow[host]: []`, which would shadow outer wildcard denials and disable TLS interception (Section 8.2).

### 5.3 Opt-In Placeholder Lowering (`placeholderStrategy: "match-headers"`)

Passing `placeholderStrategy: "match-headers"` enables lowering for `mode: "placeholder"` grants with `authorization` or `header` placements and no `deny` rules. Invalid runtime values for `placeholderStrategy` fail closed with `scb_invalid_grant`.

- **Single-slot per host (`SCB-14` preserved):** Multiple placeholder grants on the same host are supported when they share the **same** header slot (e.g., two different Bearer placeholders on `api.github.com` dispatching to two different upstream tokens).
- **Multi-slot placeholder hosts and mixed `placeholder` + `inject` fail closed (`scb_grant_conflict`):** Because first-match-wins runs only the first matching rule on a host (confirmed in Probe #2, Section 8.2), two different placeholder slots on the same host—or a `placeholder` grant paired with an `inject` grant on the same host (such as Maintainer's OAuth token + static `team` header)—would leave one header unreplaced or uninjected. Those combinations must either both use `mode: "inject"` with identical `allowRules` or route through Tier 2 (`forwardURL`).

### 5.4 Passive Degradation Diagnostics (`degradations[]`)

Every successful lowering reports a deterministic, passive `degradations[]` array (there is no `acceptDegradations` allow-list). Each entry carries a closed `code`, `severity` (`"warning"` | `"high"`), and `confidentiality` (`"preserved"` | `"degraded"`):

| Conformance / Spec ID | `code` | `severity` | `confidentiality` | Meaning |
| --- | --- | --- | --- | --- |
| `SCB-01` | `scheme_casing_normalized` | `warning` | `preserved` | Lowercase `bearer` matches on input, but `transform.headers` normalizes outbound `Authorization` to `Bearer <secret>`. |
| `SCB-04` | `cross_host_misbound_no_403` | `warning` | `preserved` | Cross-host placeholder replay never substitutes a secret (confidentiality holds), but returns no `403 scb_placeholder_misbound`. |
| `SCB-05` | `wrong_slot_misbound_no_403` | `warning` | `preserved` | Wrong-slot placeholder replay never substitutes a secret (confidentiality holds), but returns no `403 scb_placeholder_misbound`. |
| `SCB-06` | `plaintext_http_no_403` | `warning` | `preserved` | Probe #3b confirmed port 80 connections to rule-bearing hosts fail closed with `ECONNRESET` (no substitution), rather than returning `403 scb_plaintext_refused`. |
| `SCB-07` | `sni_host_non_scb_error` | `warning` | `preserved` | Probe #3b confirmed the proxy blocks `SNI != Host` (HTTP/1.1) and `SNI != :authority` (HTTP/2) with plain-text `403` (0 bytes forwarded upstream), differing only from SCB's JSON `scb_authority_mismatch` body. |
| `SCB-08` | `ttl_expiry_timer_based` | `high` | `degraded` | `sandbox.update({ networkPolicy })` applies only to new connections; open HTTP/1.1 keep-alive and HTTP/2 connections keep injecting expired secrets. |
| `SCB-09` | `revocation_policy_rewrite` | `high` | `degraded` | Revoking a grant via `sandbox.update({ networkPolicy })` applies only to new connections and does not retire already-open tunnels. |
| `SCB-10` | `rotation_policy_rewrite` | `high` | `degraded` | Rotating a secret via `sandbox.update({ networkPolicy })` applies only to new connections; already-open tunnels keep injecting the old secret. |
| `SCB-12` | `duplicate_slot_no_400` | `warning` | `preserved` | Probe #2 confirmed the proxy replaces all duplicate auth headers via `Header.Set` (no smuggling), though it does not return `400 scb_duplicate_slot`. |
| `SCB-16` | `raw_path_no_canonicalization` | `high` | `degraded` | Emitted whenever lowered `allow` rules constrain paths; v5 does not canonicalize `//`, `%2e%2e`, `%2f`, or `\` before matching. |
| `SCB-7.4` | `persistent_fork_secret_residency` | `high` | `degraded` | Emitted whenever any secret is embedded in `networkPolicy`; persistent sandbox config and `Sandbox.fork()` retain `networkPolicy` secrets across pause/resume and forks (Section 7.3). |

---

## 6. Matchers, Path Globs, Rule Ordering, and Tombstones

### 6.1 Header Matchers

HTTP header names are matched case-insensitively using RE2 scoped case-insensitive groups (`(?i:...)`), which are valid in both RE2 and ES2025 `RegExp`:

- **`authorization` placement** (`{ kind: "authorization", scheme }`):
  - `key: { regex: "^(?i:authorization)$" }`
  - `value: { regex: "^(?i:<escaped-scheme>) <escaped-placeholder>$" }`
  - The scheme matches case-insensitively while the placeholder remains case-sensitive.
  - Outbound `transform.headers` sets `Authorization` to `"Bearer <secret>"` when `scheme` is `"bearer"` (case-insensitive) and `"<scheme> <secret>"` otherwise (§4.3.1), emitting `scheme_casing_normalized` (`SCB-01`).
- **`header` placement** (`{ kind: "header", name, prefix }`):
  - `key: { regex: "^(?i:<escaped-name>)$" }`
  - `value: { exact: "<prefix><placeholder>" }`
  - Outbound `transform.headers` sets `[name]` to `"<prefix><secret>"`.

### 6.2 Path Glob Compilation (`compilePathGlobToRe2`)

SCB v0.1 `path-glob` patterns (§4.1, §6.4) compile to anchored RE2 regular expressions without lookahead or backreferences:

- `/` compiles to `^/$`.
- `/**` compiles to `^/.*$` (and is omitted from `NetworkPolicyMatch.path` when redundant).
- Literal segments with no `*` escape all RE2 metacharacters; a path with no wildcards uses `{ exact: glob }`.
- A `*`-only segment compiles to `[^/]+` (one non-empty segment); a partial wildcard segment like `item-*.json` compiles `*` to `[^/]*`.
- Adjacent `**` segments collapse to one `**`:
  - Leading `/**/<rest>` compiles to `^/(?:[^/]+/)*<rest>$`.
  - Trailing `<prefix>/**` compiles to `^<prefix>(?:/.*)?$` (matching `/v1`, `/v1/`, and `/v1/a/b`, and rejecting `/v10/items`).
  - Interior `<prefix>/**/<rest>` compiles to `^<prefix>/(?:[^/]+/)*<rest>$`.

Because `NetworkPolicy` path matchers do not perform full SCB §6.3 canonicalization (`//` collapsing, `%2e%2e` decoding, or `400 scb_malformed_path` rejection on `%2f` or `\`), `deny` rules fail closed and any lowered endpoint with path-constrained `allow` rules emits the `SCB-16` high-severity degradation.

### 6.3 Per-Host 3-Layer Rule Stack

For each host in `networkPolicy.allow`, rules are emitted in deterministic order across three layers:

1. **Outer `basePolicy` `response` (denial) rules** (including any `response` rules inherited from covering wildcard entries in `basePolicy.allow`), so lowered SCB rules never bypass outer L7 firewall denials (§3.1).
2. **Placeholder `match-headers` and tombstone rules** (sorted by `grant_id`, credential, placement):
   - Tombstones (`options.tombstones`) and active grants with `nowMs >= expiresAtMs`: emit `403 {"error":"scb_grant_expired"}` or `403 {"error":"scb_grant_revoked"}` matched on `[headerMatcher]`, with zero secret bytes in the policy.
   - Active grants: emit `allow` `transform` rules scoped to `[headerMatcher]` plus `method` and `path` (or unguarded by path/method if `allowRules` is empty per §6.4), followed by a trailing catch-all `403 {"error":"scb_endpoint_denied"}` matched on `[headerMatcher]` when `allowRules.length > 0`.
3. **Merged `inject` `transform` rules** (sorted by `grant_id`, with same-host identical-`allowRules` credentials merged into one multi-header `transform` per `(method, path)` rule).

Unauthenticated requests carry no placeholder, so on placeholder-mode hosts they skip layer 2 and fall through to the outer firewall policy (`SCB-15`).

### 6.4 Lifecycle Reconciliation and Secret-Free Tombstones (§7.3)

Each entry in `grants[]` (`LoweredGrantSummary`) includes `expiresAt`, `expiresAtMs`, `ttlMs`, and `expired`, and `LowerSuccess.nextExpiryMs` gives the earliest future expiry across all grants (or `null`).

When a grant expires or is explicitly revoked, SCB §7.3 calls for zeroizing the secret bytes immediately rather than keeping the dead grant around in memory. Under `placeholderStrategy: "match-headers"`, the host control plane can drop the revoked/expired grant (and zeroize its secret) and pass a secret-free `LowerTombstone` in `options.tombstones`:

```ts
type LowerTombstone = {
  grantId: string;
  hosts: string[];
  placeholder: string;
  placements: ScbHeaderLikePlacement[];
  reason: "expired" | "revoked";
};
```

The compiler validates each tombstone (host syntax, header placement, placeholder syntax, no conflict with active grants) and emits `403 {"error":"scb_grant_expired"}` or `403 {"error":"scb_grant_revoked"}` matched on the tombstone's placeholder header—so new connections fail with the exact SCB error code without retaining any secret material. Passing `tombstones` under `placeholderStrategy: "fail-closed"` fails closed with `scb_unsupported` (`["scb.core"]`).

---

## 7. Outer Firewall Composition (§3.1), Validation (§8.2), and Secret Residency (§7.4)

### 7.1 Outer Firewall Composition

SCB §3.1 prohibits attaching a credential grant from silently widening an outer deny-all or allow-list firewall. The adapter enforces this through `options.basePolicy` and `options.widenOuterPolicy` (default `false`), using `hostsOverlap` for all outer conflict checks:

| `basePolicy` | `widenOuterPolicy: false` (default) | `widenOuterPolicy: true` |
| --- | --- | --- |
| `undefined` | Emits `{ allow: loweredHostRules }`. | Same. |
| `"allow-all"` | Emits `{ allow: { "*": [], ...loweredHostRules } }` (or `"allow-all"` if no host rules are emitted), preserving general egress alongside per-host rules. | Same. |
| `"deny-all"` | Fails closed (`scb_grant_conflict`) if any active host exists (returns `"deny-all"` if empty). | Emits `{ allow: loweredHostRules }`. |
| `{ allow, subnets }` | Verifies every bound host is covered by `basePolicy.allow` (`*`, exact match, or covering wildcard via `hostPatternCovers`). Fails closed (`scb_grant_conflict`) if any bound host is uncovered, if any overlapping outer entry carries `forwardURL` or `transform` rules, or if a wildcard SCB grant overlaps a narrower rule-bearing exact outer host. Preserves existing outer `response` rules (including from covering wildcards) ahead of lowered SCB rules and preserves `subnets`. | Allows adding uncovered bound hosts to `allow`, while still **never** overriding overlapping outer `forwardURL` or `transform` rules (always `scb_grant_conflict`). Preserves outer `response` rules ahead of SCB rules and preserves `subnets`. |

### 7.2 Validation and Secret-Free Diagnostics

Before lowering, `validateScbGrant` enforces SCB v0.1 schema and binding rules:

- Rejects unknown keys that do not start with `x-` (§4).
- Requires explicit placeholders by default (`requirePlaceholders: true`, per §4.4.2) and enforces the default `scb_ph_v1_` prefix (`DEFAULT_PLACEHOLDER_PREFIX`) when `placeholder_prefix` is not customized. Callers creating grants on the host can mint compliant placeholders with `mintScbPlaceholder(prefix?)`.
- Rejects `placeholder === secret.value` or either string containing the other (§3.2.1, §5.1).
- Rejects `secret.kind === "ref"` in Resolved Proxy Grants (`scb_invalid_grant`, §4.4.2, `SCB-13`).
- Rejects control bytes (`0x00`–`0x1F`, `0x7F`) and non-ASCII bytes (`>= 0x80`) in header secrets without including secret bytes in error messages (§5.2, §6.1).
- Rejects framing and hop-by-hop headers (`host`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `proxy-connection`, `te`, `trailer`, `upgrade`, `authorization`, `proxy-authorization`, and HTTP/2 `:` pseudo-headers, §4.3.3).
- Rejects invalid host wildcards (`*`, `*.com`, uppercase, trailing dot, IP wildcards, §4.1), invalid `path-glob` syntax, and unsafe `query.param` names (delimiters/CTLs).
- Rejects `mode: "inject"` grants with more than one placement or non-injectable placement kinds (§6.1 Step 5).
- Rejects grants omitting the `expires_at` key, and rejects `expires_at: null` unless `allowNonExpiring: true` (§4.4.1).
- Restricts `files[].mode` to `0`..`0o777` (no setuid/setgid/sticky bits) and rejects `files[].path` containing `..`, backslashes (`\`), or control bytes (§5.3).
- Skips unbound optional credentials during intra-grant `env[]` collision checks; rejects duplicate `grant_id`, duplicate `placeholder`, colliding `env[]` names, and colliding `files[].path` with `scb_grant_conflict`.

Per §8.2, raw secret values and `secret.uri` strings never appear in `reasons`, `degradations`, `nextExpiryMs`, `guestEnv`, `guestFiles`, `grants`, or `match`/`response` entries of `networkPolicy`. Secret bytes exist solely in `transform[].headers` inside `networkPolicy`.

### 7.3 Secret Residency, Persistent Config, and `Sandbox.fork` (§7.4)

SCB §7.4 requires that VM snapshots, paused sandboxes, and forks carry **zero** live secret material and resume with an empty `active_grants` set until the host re-authorizes them.

Unlike an in-memory local proxy, `@vercel/sandbox@5.1.0` stores `networkPolicy` in the sandbox's server-side configuration:

- `Sandbox.fork()` copies both `networkPolicy` and `env` from the source sandbox to the fork.
- `Sandbox.getOrCreate()` does not apply creation-time `networkPolicy` to an already-existing sandbox, and `onResume` runs after the session starts.
- `sandbox.update({ networkPolicy })` updates the running session and the saved sandbox configuration in two separate writes (not atomic).

Because lowering embeds real secret bytes into `networkPolicy.allow[host][].transform[].headers`, any lowered policy that contains secrets emits a `high` / `degraded` `SCB-7.4` (`persistent_fork_secret_residency`) degradation. Control planes using persistent sandboxes or `Sandbox.fork()` should strip secrets from `networkPolicy` before pausing or forking—or immediately replace `networkPolicy` on the forked sandbox before unpausing untrusted workloads—and re-issue fresh grants on authorized resume.

---

## 8. Live `@vercel/sandbox@5.1.0` Verification Findings

On `2026-12-09`, we ran three live wire-probe suites (Probes #1, #2, and #3) inside ephemeral (`persistent: false`) `@vercel/sandbox@5.1.0` microVMs against HTTPS echo and `forwardURL` endpoints.

### 8.1 Confirmed Behaviors (Tier 1 `NetworkPolicy`)

- **RE2 `(?i:...)` header matching and OWS handling (`SCB-01`, `SCB-03`, `SCB-15`):** `sandbox.update({ networkPolicy })` accepted all lowered RE2 patterns. Both `Authorization: Bearer <ph>` and lowercase `authorization: bearer <ph>` substituted `Bearer <secret>`; leading/trailing OWS around the header value was trimmed before matching; a double space after the scheme (`Bearer  <ph>`) did not match; uppercasing the placeholder left it unreplaced; unauthenticated requests reached upstream with no credentials injected.
- **First-match-wins across rule layers:** Outer `basePolicy` `451` denial rules beat valid SCB placeholder rules; `allow` rules substituted secrets while unmatched methods/paths hit the trailing `403 {"error":"scb_endpoint_denied"}` catch-all without forwarding upstream.
- **Selective TLS interception:** Dialing `example.com` (permitted via `"example.com": []`) presented its upstream certificate (`Cloudflare TLS Issuing ECC CA 3`), confirming TLS passthrough. Dialing hosts carrying rules presented `Vercel Network Proxy CA`, confirming MITM triggers selectively on rule-bearing hosts.
- **SNI vs. `Host` / `:authority` reconciliation (`SCB-07`):** Probe #3b confirmed that the v5 proxy rejects `SNI != Host` (HTTP/1.1) and `SNI != :authority` (HTTP/2) with `403 Forbidden: request authority does not match SNI` (0 bytes forwarded upstream), and drops the TLS handshake if the SNI host is not allowed.
- **Plaintext port 80 refusal (`SCB-06`):** Probe #3b confirmed plaintext TCP port 80 requests to a rule-bearing host fail closed with `ECONNRESET` at the proxy boundary (no substitution; no `403 scb_plaintext_refused` body).
- **Duplicate auth headers (`SCB-12`):** Sending two `Authorization` headers on one HTTP/1.1 request (e.g., an attacker header plus the placeholder header, or vice versa) replaced **all** `Authorization` occurrences atomically with the single `transform.headers` value (`Header.Set` semantics). No dual-header smuggling reached upstream, though the proxy did not return `400 scb_duplicate_slot`.

### 8.2 Confirmed Boundaries (Empirical Basis for Fail-Closed Rules and Degradations)

- **Exact host keys shadow wildcard keys completely—even when `[]`:** With `allow` containing `"*.example.test": [{ response: 451 }]` and `"api.example.test": []`, requests to `api.example.test` bypassed the wildcard `451` denial completely and dropped back to TLS passthrough (no MITM). This directly motivates two compiler invariants:
  1. Overlapping wildcard and exact grant hosts always fail closed (`scb_grant_conflict`).
  2. Expired `inject` grants must never emit an empty `allow[host]: []` entry.
- **Two simultaneous placeholder slots on one host shadow each other:** With two `match.headers` rules on the same host (`Authorization` and `X-API-Key`), sending both placeholders on one request matched only the first rule, substituted only the first header, and forwarded the second placeholder unreplaced upstream. This directly motivates rejecting multi-slot placeholder hosts and mixed `placeholder` + `inject` on the same host (`scb_grant_conflict`).
- **Per-connection policy snapshotting on both HTTP/1.1 keep-alive AND HTTP/2 (`SCB-08`, `SCB-09`, `SCB-10`):**
  1. On a persistent HTTP/1.1 keep-alive TLS socket, calling `sandbox.update({ networkPolicy })` to rotate `secret_v1` → `secret_v2` or expire the grant (`403 scb_grant_expired`) took effect immediately on **new** connections, while the already-open socket remained open and continued injecting `secret_v1`.
  2. Probe #2 repeated the same test over **HTTP/2 (`ALPN: h2`)**: the open `h2` session received no `GOAWAY` frame (`goaway: false`) after `sandbox.update({ networkPolicy })` and continued injecting `secret_v1` on new streams after both rotation and expiry, while a fresh `h2` connection immediately saw `secret_v2` / `403`.
- **Path normalization bypasses (`SCB-16`):** Sending raw HTTP/1.1 request targets over TLS against `deny /v1/admin/**` + `allow /v1/**` showed:
  - `GET /v1/items/../admin/keys` → `403` (literal `..` was normalized before matching).
  - `GET /v1//admin/keys` (double slash) → `200 OK` with real secret injected.
  - `GET /v1/items/%2e%2e/admin/keys` → `200 OK` with real secret injected.
  - `GET /v1/admin%2fkeys` → `200 OK` with real secret injected.
  - `GET /v1/admin\keys` → `200 OK` with real secret injected (proxy percent-encoded `\` to `%5C`).

  Because even a double slash (`//`) bypasses `deny /v1/admin/**` and still injects the real secret, the compiler now fails closed (`scb_unsupported`, `["scb.l7_rules"]`) on **all** `deny` rules rather than emitting a bypassable `403` rule.

### 8.3 Tier 2 Qualification: `forwardURL` + `defineSandboxProxy` (Probe #3)

Probe #3 tested `allow: { [targetHost]: [{ forwardURL: "https://<proxyHost>/scb-proxy" }] }` (with `<proxyHost>` intentionally **omitted** from `allow`) against a raw HTTP receiver and replayed every captured wire request through `@vercel/sandbox/proxy`'s real `defineSandboxProxy` against live `oidc.vercel.com` JWKS:

- **OIDC auth, header-spoofing resistance, and proxy isolation:** Every forwarded request carried a valid RS256 OIDC JWT in `Vercel-Sandbox-Oidc-Token` (`iss: https://oidc.vercel.com/<team_id>`, `aud: <forwardURL>`, `team_id`, `project_id`, `sandbox_id`, `sandbox_name`, `workload_type: "sandbox"`), verified live by `defineSandboxProxy`. Direct guest requests to `<proxyHost>` failed DNS resolution (`EAI_AGAIN`) because `<proxyHost>` was outside `allow`. Guest-forged `vercel-forwarded-{host,scheme,port,path}` and `vercel-sandbox-oidc-token` headers were completely overwritten by the sandbox egress proxy (`defineSandboxProxy` also strips `x-vercel-oidc-token`).
- **SNI, plaintext port 80, non-443 HTTPS, Basic auth, multi-slot, and bodies:** `SNI != Host` was rejected by the sandbox egress proxy with `403 Forbidden: request authority does not match SNI` before forwarding (`SCB-07`). Plaintext port 80 reset with `ECONNRESET`. Non-443 HTTPS (tested port `8443`) was forwarded with `Vercel-Forwarded-Port: 8443`. `Authorization: Basic ...`, multi-slot headers (`Authorization` + `X-Vercel-AI-Gateway-Team`), query strings, and JSON request bodies quoting placeholders arrived intact (`SCB-02`, `SCB-11`, `SCB-18`, `SCB-19`, Maintainer Phase 2).
- **Mid-connection rotation and revocation (`SCB-08`–`SCB-10`):** On a single persistent HTTP/1.1 keep-alive TLS socket to `targetHost`, mutating the external proxy's in-memory grant state immediately rotated `secret_v1` → `secret_v2` and then rejected with `403 {"error":"scb_grant_revoked"}` on the same open socket without calling `sandbox.update()`. (`sandbox.update()` removing `forwardURL` still snapshots per TLS connection, but Tier 2 grant lifecycle runs inside the external SCB proxy per request rather than via `sandbox.update()`.) Note that `forwardURL` hosts negotiate **`http/1.1` ALPN only** (`["h2", "http/1.1"]` clients fall back cleanly to `http/1.1`, while `h2`-only clients receive TLS alert `120 no_application_protocol`).
- **Raw path preservation (`SCB-16`) — wire passes, `defineSandboxProxy` caveat:** The egress proxy preserved the raw guest request target in the `Vercel-Forwarded-Path` header for `/v1/items/../admin/keys`, `/../../escape`, `/v1/../../escape`, `/v1//admin/keys`, `/v1/items/%2e%2e/admin/keys`, `/v1/items/%2E%2E/admin`, `/v1/admin%2fkeys`, and `/v1/admin/` (and encoded raw `\` to `%5C`, still detectable as `400 scb_malformed_path`), while keeping the forwarded URL bounded inside `/scb-proxy/...` so OIDC `aud` verification still passed even for `/../../escape`. **Caveat:** `defineSandboxProxy` builds `new Request(getProxiedRequestUrl(...))` (running the WHATWG URL parser, which silently collapses `..` and `%2e%2e`) and deletes `vercel-forwarded-path` before calling `handler`. An SCB Tier 2 proxy using `defineSandboxProxy` must inspect and canonicalize raw `vercel-forwarded-path` *before* handing the request to `defineSandboxProxy`.
- **Duplicate auth headers (`SCB-12`) — wire passes, `defineSandboxProxy` caveat:** The egress proxy forwarded duplicate header lines separately on the wire. On Vercel-hosted endpoints, Vercel's edge router rejected duplicate `Authorization` headers with `400 Bad request` before reaching the handler; duplicate custom headers (`X-API-Key`) arrived as separate entries in Node `req.rawHeaders`, **but** Fetch `Headers` inside `defineSandboxProxy` joined them into `"first_key, second_key"`. To enforce `400 scb_duplicate_slot` on custom header slots, an SCB Tier 2 proxy must check raw multi-value headers (`req.rawHeaders` or a native Rust/Go HTTP server) *before* converting to a Web Fetch `Request`.

---

## 9. Conformance Verification Across All 21 Vectors

The companion test suite ([`packages/vercel-sandbox-adapter/test/conformance.test.mjs`](../packages/vercel-sandbox-adapter/test/conformance.test.mjs)) loads all 21 JSON fixtures from [`conformance/v0.1/`](../conformance/v0.1/) (`SCB-01.json` through `SCB-21.json`), materializes `expires_at_offset_sec` relative to a fixed clock, and checks both strategies (`fail-closed` and `match-headers`) plus zero secret leakage:

| Vector | Primary Feature | `fail-closed` (default) | `match-headers` (`@vercel/sandbox@5.1.0`) |
| --- | --- | --- | --- |
| `SCB-01` | `authorization(bearer)` | `scb_unsupported` (`scb.core`) | Lowered (`match.headers`; `warning` `SCB-01` `scheme_casing_normalized`) |
| `SCB-02` | `authorization_basic_password` | `scb_unsupported` (`scb.core`) | `scb_unsupported` (`scb.core`) |
| `SCB-03` | `header` + `prefix` | `scb_unsupported` (`scb.core`) | Lowered (`match.headers`) |
| `SCB-04` | Cross-host probe (2 hosts) | `scb_unsupported` (`scb.core`) | Lowered (`warning`/`preserved` `SCB-04`) |
| `SCB-05` | Wrong placement slot | `scb_unsupported` (`scb.core`) | Lowered (`warning`/`preserved` `SCB-05`) |
| `SCB-06` | Plaintext HTTP refusal | `scb_unsupported` (`scb.core`) | Lowered (`warning`/`preserved` `SCB-06`) |
| `SCB-07` | SNI vs. `Host` mismatch | `scb_unsupported` (`scb.core`) | Lowered (`warning`/`preserved` `SCB-07` — v5 blocks with plain-text `403`) |
| `SCB-08` | Keep-alive TTL expiry | `scb_unsupported` (`scb.core`) | Lowered (`nextExpiryMs` + `high` `SCB-08`; post-expiry `403` on new conns) |
| `SCB-09` | Explicit revocation | `scb_unsupported` (`scb.core`) | Lowered (`high` `SCB-09`; tombstone `403` on new conns) |
| `SCB-10` | In-place rotation | `scb_unsupported` (`scb.core`) | Lowered (`high` `SCB-10`; re-lower rotates secret on new conns) |
| `SCB-11` | Placeholder in JSON body | `scb_unsupported` (`scb.core`) | Lowered (`SCB-11` preserved) |
| `SCB-12` | Duplicate `Authorization` | `scb_unsupported` (`scb.core`) | Lowered (`warning`/`preserved` `SCB-12`) |
| `SCB-13` | `ref` + `path_template` admission | Step 0: `scb_invalid_grant`; Step 1: `scb_unsupported` (`scb.core`, `scb.path_template`) | Step 0: `scb_invalid_grant`; Step 1: `scb_unsupported` (`scb.path_template`) |
| `SCB-14` | Multi-grant dispatch on same host | `scb_unsupported` (`scb.core`) | Lowered (`SCB-14` preserved on shared slot) |
| `SCB-15` | Basic auth + `allow`/`deny` rules | `scb_unsupported` (`scb.core`, `scb.l7_rules`) | `scb_unsupported` (`scb.core`, `scb.l7_rules`) |
| `SCB-16` | Bearer + `allow`/`deny` + traversal | `scb_unsupported` (`scb.core`, `scb.l7_rules`) | `scb_unsupported` (`scb.l7_rules`) — fails closed due to v5 path bypasses |
| `SCB-17` | `inject` + overlapping wildcard conflict | Step 0: Lowered; Step 1: `scb_grant_conflict` | Step 0: Lowered; Step 1: `scb_grant_conflict` |
| `SCB-18` | `authorization_basic_username` | `scb_unsupported` (`scb.core`, `scb.basic_username`) | `scb_unsupported` (`scb.basic_username`) |
| `SCB-19` | `query` placement | `scb_unsupported` (`scb.core`, `scb.query`) | `scb_unsupported` (`scb.query`) |
| `SCB-20` | `path_template` admission stub | `scb_unsupported` (`scb.core`, `scb.path_template`) | `scb_unsupported` (`scb.path_template`) |
| `SCB-21` | `aws_sigv4` admission stub | `scb_unsupported` (`scb.core`, `scb.aws_sigv4`) | `scb_unsupported` (`scb.aws_sigv4`) |

---

## 10. Follow-Up Work and Open Questions

### 10.1 Canonical Schema and `@scb/core` Split

Generic SCB v0.1 types, strict secret-free grant and batch validation, `mintScbPlaceholder()`, and host/path-glob utilities now live in [`packages/scb-core/`](../packages/scb-core/), backed by machine-readable Draft 2020-12 JSON Schemas in [`schema/v0.1/`](../schema/v0.1/) and the language-neutral admission conformance corpus in [`conformance/v0.1/admission/cases.json`](../conformance/v0.1/admission/cases.json) (`ADM-01`–`ADM-33`). `packages/vercel-sandbox-adapter` imports `@scb/core` and focuses strictly on `@vercel/sandbox@5.1.0` `NetworkPolicy` lowering, while downstream implementations (such as Maintainer's `scb.ts` and `guest-sandbox-scb/src/parse.rs`) can test directly against the same schemas and admission fixtures.

### 10.2 Open Questions for Vercel Sandbox

With the proxy wire mechanics verified empirically, the remaining questions are product and roadmap decisions for the Vercel Sandbox team:

1. **Keep-alive and HTTP/2 reload vs. tunnel teardown:** Should `sandbox.update({ networkPolicy })` re-evaluate rules per request on open HTTP/1.1 keep-alive and HTTP/2 sessions (or send `GOAWAY` / close affected MITM connections), closing `SCB-08`–`SCB-10` for lowered grants?
2. **Path canonicalization in `NetworkPolicy`:** Should the proxy collapse `//` and decode/reject `%2e%2e`, `%2f`, and `\` before evaluating `match.path` (or offer a strict mode), allowing `deny` rules to lower safely without `SCB-16` bypasses?
3. **Ephemeral vs. persistent secret policy:** Should `NetworkPolicy` distinguish ephemeral session-only transforms from persisted config copied across `Sandbox.fork()` and resume, closing `SCB-7.4`?
4. **Ergonomics of `defineSandboxProxy` vs. native `scb.core`:** Probe #3 showed `forwardURL` + `defineSandboxProxy` can polyfill `scb.core` today (including Basic auth, `deny` rules, multi-slot hosts, non-443 HTTPS, and mid-connection rotation/revocation), provided the SCB proxy inspects raw `Vercel-Forwarded-Path` and raw multi-value headers before `defineSandboxProxy` normalizes them (and accepts `http/1.1` ALPN on forwarded hosts). Exposing raw path/header access on `defineSandboxProxy` would simplify Tier 2 proxies; longer term, native `scb.core` grant admission in Vercel Sandbox would eliminate the external proxy hop altogether.
