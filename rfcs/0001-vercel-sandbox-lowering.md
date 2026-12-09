# RFC 0001: Lowering SCB v0.1 Grants to Vercel Sandbox `NetworkPolicy`

- **Status:** Stage 2 (Draft Design)
- **Date:** 2026-12-09
- **Spec Version:** SCB `0.1-draft`
- **Target API:** `@vercel/sandbox@5.1.0` `NetworkPolicy` (with `@vercel/sandbox@2.2.1` and `transform-only` fallbacks)
- **Reference Package:** [`packages/vercel-sandbox-adapter/`](../packages/vercel-sandbox-adapter/)

---

## 1. Problem Statement

A control plane running sandboxes across both local microVMs (such as `local-sandbox-scb`, which implements `scb.core` natively) and hosted Vercel Sandboxes needs to describe credential access once using SCB v0.1 Profiles and Resolved Proxy Grants.

Vercel Sandbox enforces egress policy outside the guest VM through declarative `NetworkPolicy` rules (`Sandbox.create({ networkPolicy })` and `sandbox.update({ networkPolicy })`). On `@vercel/sandbox@5.1.0`, those rules inspect headers, methods, and paths and apply header transforms or synthetic HTTP responses, which covers more of SCB than static header transforms alone—but they are still not a full `scb.core` proxy. Treating `NetworkPolicy` as equivalent to `scb.core` would quietly drop security invariants (such as Basic auth username preservation, full RFC 3986 path canonicalization, and mid-connection keep-alive expiry); refusing to share Profiles would force control planes to maintain two separate credential schemas.

This RFC specifies a stateless lowering adapter from SCB v0.1 Resolved Proxy Grants to Vercel Sandbox `NetworkPolicy` that:

1. Fails closed (`scb_unsupported`) by default for `mode: "placeholder"` and always fails closed for placements, ports, and deny rules that `NetworkPolicy` cannot express safely.
2. Provides explicit opt-in lowering strategies (`match-headers` and `ambient`) for `mode: "placeholder"` that report every degraded SCB conformance invariant in a machine-readable `degradations[]` array.
3. Preserves SCB §3.1 separation between credential authorization and outer network firewalling, and SCB §8.2 secret-free diagnostics.

---

## 2. Concrete Example

Before the target matrix and rule grammar, here is what lowering looks like for a single placeholder-mode grant with `deny`-before-`allow` rules on `vercel-sandbox-v5` under opt-in `placeholderStrategy: "match-headers"`:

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
          { "action": "deny", "paths": ["/v1/admin/**"] },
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

**Lowered output (`lowerScbGrantsToNetworkPolicy([grant], { target: "vercel-sandbox-v5", placeholderStrategy: "match-headers", basePolicy: "allow-all" })`):**

- `guestEnv`: `{ "EXAMPLE_API_TOKEN": "scb_ph_v1_91ab4f02c8e71234567890abcdef12" }` (never contains the real secret).
- `timers`: `[{ grantId: "gr-api", expiresAt: "2026-12-09T21:00:00Z", expiresAtMs: ..., ttlMs: ..., expired: false }]`.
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
          "path": { "regex": "^/v1/admin(?:/.*)?$" }
        },
        "response": {
          "statusCode": 403,
          "contentType": "application/json",
          "body": "{\"error\":\"scb_endpoint_denied\"}"
        }
      },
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

- `degradations`: lists the unverified/degraded invariants (`SCB-04`, `SCB-05`, `SCB-06`, `SCB-07`, `SCB-08`, `SCB-09`, `SCB-10`, `SCB-12`, and `SCB-16`) so the caller sees every gap explicitly.

Unauthenticated requests to `api.example.test` do not match the placeholder header rule and pass through untouched (`SCB-15`). Re-lowering after `expires_at` removes the secret transform completely and leaves only a `403 scb_grant_expired` rule matched on the placeholder.

---

## 3. Alternatives and Tradeoffs

We considered three alternatives before settling on a stateless lowering adapter with `placeholderStrategy: "fail-closed"` as the default:

1. **Wait for native `scb.core` in Vercel Sandbox.** Cleanest long-term semantics, but leaves control planes supporting both local microVMs (`local-sandbox-scb`) and hosted Vercel Sandboxes maintaining two incompatible credential formats until native support ships.
2. **Route hosted Vercel Sandbox egress through an external SCB proxy via `forwardURL`.** Preserves full `scb.core` semantics (including Basic auth, path canonicalization, and per-request keep-alive cutoffs), at the cost of deploying, scaling, and securing a separate proxy service in the request path. This remains a valid escape hatch for grants the adapter rejects (`SCB-02`, `SCB-18`–`SCB-21`).
3. **Default placeholder grants to `match-headers` or `ambient` lowering.** Convenient, but violates SCB's fail-closed contract: callers expecting full `scb.core` enforcement would silently inherit keep-alive TTL and path-canonicalization gaps. Defaulting to `fail-closed` makes every degraded lowering an explicit caller decision.

**Tradeoffs accepted by this design:**

- The adapter is stateless and pure: it cannot hold open connections or run timers itself. Lifecycle enforcement (`SCB-08`–`SCB-10`) depends on the host control plane scheduling re-lowering from `timers[]` and calling `sandbox.update({ networkPolicy })`.
- As confirmed empirically in Section 8, `sandbox.update({ networkPolicy })` only takes effect on new TLS connections and does not tear down open HTTP/1.1 keep-alive tunnels. Control planes that need hard mid-connection revocation or short-TTL enforcement on long-lived sockets cannot rely on `NetworkPolicy` lowering alone.

---

## 4. Target Matrix

The lowering adapter targets three proxy tiers with structural parity against `@vercel/sandbox@5.1.0` types:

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
  | { transform: NetworkTransformer[] }
  | { forwardURL: string }
  | { response: NetworkPolicyResponse }
);
type NetworkPolicy =
  | "allow-all"
  | "deny-all"
  | {
      allow?: string[] | Record<string, NetworkPolicyRule[]>;
      subnets?: { allow?: string[]; deny?: string[] };
    };
```

Regular expressions in `NetworkPolicyMatcher.regex` use RE2 (no lookahead, lookbehind, or backreferences). Rules in `allow[host]` evaluate first-match-wins in declaration order on `v5`.

| Target | Package Baseline | `match.headers` | `response` Rules | First-Match `deny` Lowering | Supported `placeholderStrategy` |
| --- | --- | --- | --- | --- | --- |
| `vercel-sandbox-v5` (default) | `@vercel/sandbox@5.1.0` | Yes | Yes | Yes (in `match-headers` mode) | `fail-closed`, `match-headers`, `ambient` |
| `vercel-sandbox-v2` | `@vercel/sandbox@2.2.1` | Yes | No | No (`scb_unsupported`) | `fail-closed`, `match-headers`, `ambient` |
| `transform-only` | Generic header-transform proxy | No | No | No (`scb_unsupported`) | `fail-closed`, `ambient` |

---

## 5. Mapping Classification

### 5.1 Always Fail-Closed (`scb_unsupported`)

Regardless of target or `placeholderStrategy`, the adapter rejects any grant requiring mechanics that static `NetworkPolicy` header transforms cannot implement:

| Grant Feature | Missing Capability | Reason |
| --- | --- | --- |
| `authorization_basic_password` (`SCB-02`, `SCB-15`) | `scb.core` | Static `transform.headers` cannot Base64-decode `Authorization: Basic`, split on the first `:`, preserve the guest-supplied username, and re-encode `<user>:<secret>`. |
| `authorization_basic_username` (`SCB-18`) | `scb.basic_username` | Same limitation for preserving the guest-supplied password in `<secret>:<pass>`. |
| `query` placement (`SCB-19`) | `scb.query` | `NetworkTransformer` modifies HTTP headers only, not URL query parameters. |
| `path_template` placement (`SCB-20`) | `scb.path_template` | `NetworkTransformer` cannot rewrite URL path segments. |
| `aws_sigv4` placement (`SCB-21`) | `scb.aws_sigv4` | Declarative rules cannot hash request payloads or compute AWS SigV4 HMAC signatures. |
| Non-443 endpoint `port` | `scb.core` | `NetworkPolicy.allow` keys are DNS host patterns bound to HTTPS port 443, not `(host, port)` tuples. |
| `deny` rules on `vercel-sandbox-v2` or `transform-only` | `scb.l7_rules` | Targets without `response` rules cannot return `403 scb_endpoint_denied` on denied paths. |
| `deny` rules in `mode: "inject"` or `placeholderStrategy: "ambient"` | `scb.l7_rules` | Without a placeholder header selector, emitting a `403` `response` rule would reject unauthenticated requests to the same host and violate `SCB-15` orthogonality. |

### 5.2 Direct Lowering (`mode: "inject"`)

Grants with `mode: "inject"`, port `443`, a single `authorization` or `header` placement, and no `deny` rules lower under all three targets and all three placeholder strategies (including the default `fail-closed`):

- Each `allow` rule lowers to `{ match: { method?, path? }, transform: [{ headers: { [name]: value } }] }`.
- When `rules` is omitted or empty, a single unguarded `{ transform: [{ headers: { [name]: value } }] }` rule is emitted.
- Overlapping `(host, header slot)` claims across grants (checked via `hostsOverlap`, e.g., `api.example.test` and `*.example.test` in `SCB-17`) fail closed with `scb_grant_conflict` unless their declared `methods` sets are disjoint.
- Overlapping unconditional rules targeting *different* header slots merge into a single multi-header `transform` rule when they share the exact same host and are both unguarded; overlapping wildcard hosts or differing match predicates fail closed with `scb_grant_conflict` so first-match-wins evaluation never silently drops a credential.
- Transport and lifecycle degradations (`SCB-07`, `SCB-08` when `expires_at !== null`, `SCB-09`, `SCB-10`, and `SCB-16` when `rules` is non-empty) are reported in `degradations[]`.

### 5.3 Opt-In Placeholder Lowering (`mode: "placeholder"`)

| Strategy | Behavior | Preserved Invariants | Degraded Invariants |
| --- | --- | --- | --- |
| `fail-closed` (default) | Rejects `mode: "placeholder"` with `scb_unsupported` (`["scb.core"]`). | All (no degraded policy emitted). | None. |
| `match-headers` (`v5`, `v2`) | Matches the declared header slot and placeholder value via `match.headers` and rewrites the header via `transform.headers`. Populates `guestEnv` and `guestFiles` with placeholders only. | `SCB-11` (no body scanning), `SCB-14` (multi-grant dispatch on one host), `SCB-15` unauthenticated passthrough (and on `v5`, `deny`-before-`allow` `403 scb_endpoint_denied` for header/bearer placements). | `SCB-04`, `SCB-05` (partial if `emitMisboundDenyRules: true` on `v5`), `SCB-06`, `SCB-07`, `SCB-08`, `SCB-09`, `SCB-10`, `SCB-12`; `SCB-16` when `rules` is present; `SCB-15` catch-all `403` on `v2` when `allow` rules exist. Note also that `SCB-01` matches lowercase `bearer` but `transform.headers` normalizes the outbound scheme to `Bearer`. |
| `ambient` (`v5`, `v2`, `transform-only`) | Lowers to unconditional `transform.headers` (same as `inject`), exports dummy placeholders in `guestEnv`/`guestFiles`, and rejects overlapping `(host, slot)` with `scb_grant_conflict`. | `SCB-11` (no body scanning). | All `match-headers` degradations plus `SCB-14` (no multi-grant dispatch on one host/slot) and `SCB-15` (unauthenticated requests are stamped with credentials). |

---

## 6. `match.headers`, Path Globs, and `response` Lowering Semantics

### 6.1 Header Matchers

HTTP header names are matched case-insensitively using RE2 scoped case-insensitive groups (`(?i:...)`), which are valid in both RE2 and ES2025 `RegExp`:

- **`authorization` placement** (`{ kind: "authorization", scheme }`):
  - `key: { regex: "^(?i:authorization)$" }`
  - `value: { regex: "^(?i:<escaped-scheme>) <escaped-placeholder>$" }`
  - The scheme is matched case-insensitively while the placeholder remains case-sensitive.
  - Outbound `transform.headers` sets `Authorization` to `"Bearer <secret>"` when `scheme` is `"bearer"` (case-insensitive) and `"<scheme> <secret>"` otherwise (§4.3.1).
- **`header` placement** (`{ kind: "header", name, prefix }`):
  - `key: { regex: "^(?i:<escaped-name>)$" }`
  - `value: { exact: "<prefix><placeholder>" }`
  - Outbound `transform.headers` sets `[name]` to `"<prefix><secret>"`.

### 6.2 Path Glob Compilation (`compilePathGlobToRe2`)

SCB v0.1 `path-glob` patterns (§4.1, §6.4) compile to anchored RE2 regular expressions without lookahead or backreferences:

- `/` compiles to `^/$`.
- `/**` compiles to `^/.*$` (and is omitted from `NetworkPolicyMatch.path` when redundant).
- Literal segments with no `*` escape all RE2 metacharacters; a path with no wildcards uses `{ exact: glob }` in `NetworkPolicyMatch.path`.
- A `*`-only segment compiles to `[^/]+` (one non-empty segment); a partial wildcard segment like `item-*.json` compiles `*` to `[^/]*`.
- Adjacent `**` segments collapse to one `**`:
  - Leading `/**/<rest>` compiles to `^/(?:[^/]+/)*<rest>$`.
  - Trailing `<prefix>/**` compiles to `^<prefix>(?:/.*)?$` (matching `/v1`, `/v1/`, and `/v1/a/b`, and rejecting `/v10/items`).
  - Interior `<prefix>/**/<rest>` compiles to `^<prefix>/(?:[^/]+/)*<rest>$`.

Because `NetworkPolicy` path matchers do not perform full SCB §6.3 canonicalization (`%2e%2e` decoding and `400 scb_malformed_path` rejection on `%2f` or `\`, see Section 8), any lowered endpoint with non-empty `rules` always emits an `SCB-16` high-severity degradation.

### 6.3 Per-Host Rule Ordering (First-Match-Wins on `v5`)

For each host in `networkPolicy.allow`, rules are emitted in deterministic order:

1. **Outer `basePolicy` `response` (denial) rules** (including any `response` rules inherited from covering wildcard entries in `basePolicy.allow`), so lowered SCB rules never bypass outer L7 firewall denials (§3.1).
2. **Cross-host misbound `403` rules** (optional, `v5` + `match-headers` + `emitMisboundDenyRules: true`): for every placeholder bound to a different host, match known inspected headers (`authorization`, `proxy-authorization`, `x-api-key`, `api-key`, plus any declared custom header names) containing that placeholder and return `403 {"error":"scb_placeholder_misbound"}`.
3. **Wrong-slot misbound `403` rules** (optional, `v5` + `match-headers` + `emitMisboundDenyRules: true`): for placeholders authorized on this host, match any known inspected header outside that credential's declared slots and return `403 {"error":"scb_placeholder_misbound"}`. Placing these ahead of step 4 prevents a valid placeholder in `Authorization` from shadowing a wrong-slot replay in `X-API-Key` on the same request (§6.5 Step 3).
4. **Placeholder `match-headers` rules** (sorted by `grant_id`, credential, placement):
   - If `nowMs >= Date.parse(expires_at)`: omit all secret `transform` rules; on `v5`, emit `403 {"error":"scb_grant_expired"}` matched on the placeholder header.
   - Otherwise:
     1. Leading `deny` rules -> `response: { statusCode: 403, contentType: "application/json", body: '{"error":"scb_endpoint_denied"}' }` scoped to `[headerMatcher]` plus rule `method` and `path`.
     2. `allow` rules -> `transform: [{ headers }]` scoped to `[headerMatcher]` plus rule `method` and `path` (or unguarded by path/method if `allowRules` is empty per §6.4).
     3. Trailing placeholder catch-all (`v5` only, when `allowRules.length > 0`) -> `response: { statusCode: 403, contentType: "application/json", body: '{"error":"scb_endpoint_denied"}' }` matched on `[headerMatcher]`.
5. **Unconditional `inject` / `ambient` `transform` rules** (sorted by `grant_id`, with unguarded multi-slot headers on the same host merged into one `transform` rule).
6. **Pre-existing non-response `basePolicy` rules** for that host, if `widenOuterPolicy: true` permitted overriding them.

Unauthenticated requests carry no placeholder, so they skip steps 2–4 and fall through to the outer firewall policy (`SCB-15`).

### 6.4 Lifecycle Timers (`SCB-08`, `SCB-09`, `SCB-10`)

Every grant with a non-null `expires_at` produces an entry in `timers[]` (`{ grantId, expiresAt, expiresAtMs, ttlMs, expired }`). The host control plane schedules re-lowering and calls `sandbox.update({ networkPolicy })` (preferred over the deprecated `updateNetworkPolicy`) on expiry, revocation, or token rotation. When re-lowered at `nowMs >= expiresAtMs`, the adapter omits the expired secret completely and (on `v5` `match-headers`) installs a `403 scb_grant_expired` rule in its place.

---

## 7. Outer Firewall Composition (§3.1) and Validation (§8.2)

### 7.1 Outer Firewall Composition

SCB §3.1 prohibits attaching a credential grant from silently widening an outer deny-all or allow-list firewall. The adapter enforces this through `options.basePolicy` and `options.widenOuterPolicy` (default `false`):

| `basePolicy` | `widenOuterPolicy: false` (default) | `widenOuterPolicy: true` |
| --- | --- | --- |
| `undefined` | Emits `{ allow: loweredHostRules }`. | Same. |
| `"allow-all"` | Emits `{ allow: { "*": [], ...loweredHostRules } }` (or `"allow-all"` if `grants` is empty), preserving general egress alongside per-host rules. | Same. |
| `"deny-all"` | Fails closed (`scb_grant_conflict`) if any bound host exists (returns `"deny-all"` if `grants` is empty). | Emits `{ allow: loweredHostRules }`. |
| `{ allow, subnets }` | Verifies every bound host is covered by an existing pattern in `basePolicy.allow` (`*`, exact match, or covering wildcard via `hostPatternCovers`) and fails closed (`scb_grant_conflict`) if any bound host is uncovered or if a matching/covering host carries existing non-response (`transform`/`forwardURL`) rules. Preserves existing `response` (denial) rules (including from covering wildcards) ahead of lowered SCB rules and preserves `subnets`. | Adds uncovered bound hosts to `allow`, preserves existing `response` rules ahead of lowered SCB rules, keeps existing non-response rules after SCB rules, and preserves `subnets`. |

### 7.2 Validation and Secret-Free Diagnostics

Before lowering, `validateScbGrant` enforces SCB v0.1 schema and binding rules:

- Rejects unknown keys that do not start with `x-` (§4).
- Rejects `secret.kind === "ref"` in Resolved Proxy Grants (`scb_invalid_grant`, §4.4.2, `SCB-13`).
- Rejects CR, LF, and NUL bytes in header secrets (§5.2, §6.1).
- Rejects framing and hop-by-hop headers (`host`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `proxy-connection`, `te`, `trailer`, `upgrade`, `authorization`, `proxy-authorization`, and HTTP/2 `:` pseudo-headers, §4.3.3).
- Rejects invalid host wildcards (`*`, `*.com`, uppercase, trailing dot, IP wildcards, §4.1) and invalid `path-glob` syntax.
- Rejects `mode: "inject"` grants with more than one placement or non-injectable placement kinds (§6.1 Step 5).
- Rejects grants omitting the `expires_at` key, and rejects `expires_at: null` unless `allowNonExpiring: true` (§4.4.1).
- Rejects `files[].path` containing NUL bytes or `..` segments (§5.3).
- Rejects duplicate `grant_id`, duplicate `placeholder`, colliding `env[]` names, colliding `files[].path`, and overlapping unconditional `(host, header slot)` bindings with `scb_grant_conflict`.

Per §8.2, raw secret values and `secret.uri` strings never appear in `reasons`, `degradations`, `timers`, `guestEnv`, `guestFiles`, `grants`, or `match`/`response` entries of `networkPolicy`. Secret bytes exist solely in `transform[].headers` inside `networkPolicy`.

---

## 8. Live `@vercel/sandbox@5.1.0` Verification Findings

On `2026-12-09`, we ran an end-to-end wire probe inside an ephemeral `@vercel/sandbox@5.1.0` microVM using the exact `NetworkPolicy` emitted by `lowerScbGrantsToNetworkPolicy` (`target: "vercel-sandbox-v5"`, `placeholderStrategy: "match-headers"`, `emitMisboundDenyRules: true`) against two bound HTTPS echo hosts plus an unbound host (`example.com`).

### 8.1 Confirmed Behaviors

- **RE2 `(?i:...)` header key and value matching (`SCB-01`, `SCB-03`, `SCB-15`):** `sandbox.update({ networkPolicy })` accepted all lowered RE2 patterns cleanly. Both `Authorization: Bearer <ph>` and lowercase `authorization: bearer <ph>` substituted `Bearer <secret>`; lowercase `x-api-key: Key <ph2>` substituted `Key <secret2>`; uppercasing the placeholder left it unreplaced (case-sensitive placeholder preserved); unauthenticated requests reached upstream with no credentials injected.
- **Strict first-match-wins across all 5 rule layers (`SCB-04`, `SCB-05`, `SCB-16`, §3.1):**
  - Outer `basePolicy` `451` denial on `/v1/outer-blocked` beat a valid SCB placeholder.
  - Wrong-slot replay (`Authorization: Bearer <ph>` paired with `X-API-Key: <ph>` on the same request) returned `403 {"error":"scb_placeholder_misbound"}`, confirming wrong-slot `response` rules ahead of `transform` rules preempt substitution.
  - Cross-host replay (`<ph>` sent to the second bound host) returned `403 {"error":"scb_placeholder_misbound"}`.
  - Leading `deny` (`/v1/admin/secret`) and trailing catch-all (`DELETE /v1/items`, `GET /v2/other`) returned `403 {"error":"scb_endpoint_denied"}` without forwarding upstream.
- **Selective TLS interception:** Dialing `example.com` (permitted via `"example.com": []`) presented its upstream certificate (`Cloudflare TLS Issuing ECC CA 3`), confirming TLS passthrough. Dialing bound hosts carrying `match.headers` / `response` / `transform` rules presented `Vercel Network Proxy CA`, confirming MITM triggers selectively on hosts with rules.

### 8.2 Confirmed Boundaries (Empirical Basis for Degradations)

- **Per-connection policy snapshotting on open HTTP/1.1 keep-alive sockets (`SCB-08`, `SCB-09`, `SCB-10`):** With a single persistent TLS HTTP/1.1 keep-alive socket held open inside the sandbox:
  1. Calling `sandbox.update({ networkPolicy })` to rotate `secret_v1` → `secret_v2` took effect immediately on a **new** connection (`Bearer secret_v2`), while subsequent requests on the **existing open keep-alive socket** stayed open and continued injecting the stale `secret_v1`.
  2. Calling `sandbox.update({ networkPolicy })` with an expired grant (`403 scb_grant_expired`, zero secret bytes in policy) immediately returned `403 {"error":"scb_grant_expired"}` on a **new** connection, while the **existing open keep-alive socket** remained open and continued returning `200 OK` with `secret_v1`.
  
  This confirms that `SCB-08`–`SCB-10` cannot be closed by control-plane policy rewrites alone; per-request policy re-evaluation or tunnel teardown on `sandbox.update` is required at the proxy layer.
- **Partial path normalization (`SCB-16`):** Sending raw HTTP/1.1 request targets over TLS (bypassing client URL normalization) against `deny /v1/admin/**` + `allow /v1/**` showed:
  - `GET /v1/items/../admin/keys` → `403 {"error":"scb_endpoint_denied"}` (the proxy normalized literal `..` segments before rule matching).
  - `GET /v1/items/%2e%2e/admin/keys` → `200 OK` with secret injected (proxy did not decode `%2e%2e` and forwarded `/v1/items/%2e%2e/admin/keys` upstream).
  - `GET /v1/admin%2fkeys` → `200 OK` with secret injected (not rejected with `400 scb_malformed_path`).
  - `GET /v1/admin\keys` → `200 OK` with secret injected (proxy percent-encoded `\` to `/v1/admin%5Ckeys` and allowed it).

  This confirms the high-severity `SCB-16` degradation is empirically warranted whenever endpoint `rules` are lowered to `NetworkPolicy`.

---

## 9. Conformance Verification Across All 21 Vectors

The companion test suite ([`packages/vercel-sandbox-adapter/test/conformance.test.mjs`](../packages/vercel-sandbox-adapter/test/conformance.test.mjs)) loads all 21 JSON fixtures from [`conformance/v0.1/`](../conformance/v0.1/) (`SCB-01.json` through `SCB-21.json`), materializes `expires_at_offset_sec` relative to a fixed test clock, and verifies every `(strategy, target)` cell plus zero secret leakage:

| Vector | Primary Feature | `fail-closed` (all targets) | `match-headers` (`v5`) | `match-headers` (`v2`) | `match-headers` (`transform-only`) | `ambient` (all targets) |
| --- | --- | --- | --- | --- | --- | --- |
| `SCB-01` | `authorization(bearer)` | `scb_unsupported` (`scb.core`) | Lowered (`match.headers`) | Lowered (`match.headers`) | `scb_unsupported` (`scb.core`) | Lowered (ambient) |
| `SCB-02` | `authorization_basic_password` | `scb_unsupported` (`scb.core`) | `scb_unsupported` (`scb.core`) | `scb_unsupported` (`scb.core`) | `scb_unsupported` (`scb.core`) | `scb_unsupported` (`scb.core`) |
| `SCB-03` | `header` + `prefix` | `scb_unsupported` (`scb.core`) | Lowered (`match.headers`) | Lowered (`match.headers`) | `scb_unsupported` (`scb.core`) | Lowered (ambient) |
| `SCB-04` | Cross-host probe (2 hosts) | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-04`; optional `403` on bound host) | Lowered (degraded `SCB-04`) | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-04`) |
| `SCB-05` | Wrong placement slot | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-05`; optional `403` on known headers) | Lowered (degraded `SCB-05`) | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-05`) |
| `SCB-06` | Plaintext HTTP refusal | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-06`) | Lowered (degraded `SCB-06`) | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-06`) |
| `SCB-07` | SNI vs. `Host` mismatch | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-07`) | Lowered (degraded `SCB-07`) | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-07`) |
| `SCB-08` | Keep-alive TTL expiry | `scb_unsupported` (`scb.core`) | Lowered (`timers` + degraded `SCB-08`; post-expiry `403` on new conns) | Lowered (`timers` + degraded `SCB-08`) | `scb_unsupported` (`scb.core`) | Lowered (`timers` + degraded `SCB-08`) |
| `SCB-09` | Explicit revocation | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-09`) | Lowered (degraded `SCB-09`) | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-09`) |
| `SCB-10` | In-place rotation | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-10`; re-lower rotates secret on new conns) | Lowered (degraded `SCB-10`) | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-10`) |
| `SCB-11` | Placeholder in JSON body | `scb_unsupported` (`scb.core`) | Lowered (`SCB-11` preserved) | Lowered (`SCB-11` preserved) | `scb_unsupported` (`scb.core`) | Lowered (`SCB-11` preserved) |
| `SCB-12` | Duplicate `Authorization` | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-12`) | Lowered (degraded `SCB-12`) | `scb_unsupported` (`scb.core`) | Lowered (degraded `SCB-12`) |
| `SCB-13` | `ref` + `path_template` admission | Step 0: `scb_invalid_grant`; Step 1: `scb_unsupported` | Step 0: `scb_invalid_grant`; Step 1: `scb_unsupported` (`scb.path_template`) | Step 0: `scb_invalid_grant`; Step 1: `scb_unsupported` (`scb.path_template`) | Step 0: `scb_invalid_grant`; Step 1: `scb_unsupported` (`scb.core`, `scb.path_template`) | Step 0: `scb_invalid_grant`; Step 1: `scb_unsupported` (`scb.path_template`) |
| `SCB-14` | Multi-grant dispatch on same host | `scb_unsupported` (`scb.core`) | Lowered (`SCB-14` preserved) | Lowered (`SCB-14` preserved) | `scb_unsupported` (`scb.core`) | `scb_grant_conflict` |
| `SCB-15` | Basic auth + `allow`/`deny` rules | `scb_unsupported` (`scb.core`; +`scb.l7_rules` on v2/transform-only) | `scb_unsupported` (`scb.core`) | `scb_unsupported` (`scb.core`, `scb.l7_rules`) | `scb_unsupported` (`scb.core`, `scb.l7_rules`) | `scb_unsupported` (`scb.core`, `scb.l7_rules`) |
| `SCB-16` | Bearer + `allow`/`deny` + traversal | `scb_unsupported` (`scb.core`; +`scb.l7_rules` on v2/transform-only) | Lowered (leading `deny` `403`, `allow` transform, catch-all `403`; degraded `SCB-16`) | `scb_unsupported` (`scb.l7_rules`) | `scb_unsupported` (`scb.core`, `scb.l7_rules`) | `scb_unsupported` (`scb.l7_rules`) |
| `SCB-17` | `inject` + overlapping wildcard conflict | Step 0: Lowered; Step 1: `scb_grant_conflict` | Step 0: Lowered; Step 1: `scb_grant_conflict` | Step 0: Lowered; Step 1: `scb_grant_conflict` | Step 0: Lowered; Step 1: `scb_grant_conflict` | Step 0: Lowered; Step 1: `scb_grant_conflict` |
| `SCB-18` | `authorization_basic_username` | `scb_unsupported` (`scb.core`, `scb.basic_username`) | `scb_unsupported` (`scb.basic_username`) | `scb_unsupported` (`scb.basic_username`) | `scb_unsupported` (`scb.core`, `scb.basic_username`) | `scb_unsupported` (`scb.basic_username`) |
| `SCB-19` | `query` placement | `scb_unsupported` (`scb.core`, `scb.query`) | `scb_unsupported` (`scb.query`) | `scb_unsupported` (`scb.query`) | `scb_unsupported` (`scb.core`, `scb.query`) | `scb_unsupported` (`scb.query`) |
| `SCB-20` | `path_template` admission stub | `scb_unsupported` (`scb.core`, `scb.path_template`) | `scb_unsupported` (`scb.path_template`) | `scb_unsupported` (`scb.path_template`) | `scb_unsupported` (`scb.core`, `scb.path_template`) | `scb_unsupported` (`scb.path_template`) |
| `SCB-21` | `aws_sigv4` admission stub | `scb_unsupported` (`scb.core`, `scb.aws_sigv4`) | `scb_unsupported` (`scb.aws_sigv4`) | `scb_unsupported` (`scb.aws_sigv4`) | `scb_unsupported` (`scb.core`, `scb.aws_sigv4`) | `scb_unsupported` (`scb.aws_sigv4`) |

---

## 10. Open Questions and Migration Path to Native `scb.core`

With the proxy wire mechanics verified empirically, the remaining questions are product and roadmap decisions for the Vercel Sandbox team:

1. **Keep-alive policy reload vs. tunnel teardown:** Should `sandbox.update({ networkPolicy })` re-evaluate rules per request on open HTTP/1.1 keep-alive connections (or close affected MITM connections), closing the `SCB-08`–`SCB-10` gap for lowered grants?
2. **Path canonicalization in `NetworkPolicy`:** Should the proxy reject `%2e%2e`, `%2f`, and `\` before evaluating `match.path` (or offer an opt-in strict mode), closing `SCB-16`?
3. **Lowering vs. native `scb.core`:** Does Vercel Sandbox want to extend `NetworkPolicy` further (e.g., Basic auth slot transforms and per-request expiry) or adopt native SCB v0.1 Resolved Proxy Grant admission directly?

When a hosted sandbox proxy adds native `scb.core` grant admission, the control plane replaces the lowering adapter call with direct Resolved Proxy Grant submission. Profiles, guest placeholder environment variables, and templated guest files remain unchanged, and the degraded invariants in Section 9 close without touching workload configuration.
