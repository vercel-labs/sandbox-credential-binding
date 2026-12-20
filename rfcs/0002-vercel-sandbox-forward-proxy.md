# RFC 0002: Session-Scoped `forwardURL` Proxy for Vercel Sandbox (Tier 2 `scb.core`)

- **Status:** Stage 1 (Proposal)
- **Date:** 2026-12-19
- **Spec Version:** SCB `0.1-draft`
- **Target API:** `@vercel/sandbox@5.1.0` `NetworkPolicy` (`forwardURL`) + OIDC (`Vercel-Sandbox-Oidc-Token`)
- **Related:** [RFC 0001: Lowering SCB v0.1 Grants to Vercel Sandbox `NetworkPolicy`](./0001-vercel-sandbox-lowering.md)

---

## 1. Summary

This RFC proposes a concrete **Tier 2** integration for Vercel Sandbox built on `forwardURL` and verified sandbox OIDC tokens, closing the conformance and secret-residency gaps that Tier 1 (`NetworkPolicy` lowering in [RFC 0001](./0001-vercel-sandbox-lowering.md)) cannot enforce safely. It specifies two pieces: a secret-free `forwardURL` policy compiler that composes with `@scb/vercel-sandbox-adapter`, and a session-scoped `scb.core` HTTP forward proxy that keys active grants by the sandbox's ephemeral runtime session identity (`sandbox_id`) rather than durable sandbox configuration.

Together, those pieces give Vercel Sandbox workloads full `scb.core` conformance (`SCB-01` through `SCB-17`, plus optional Basic username, query, path-template, and SigV4 capabilities) while keeping zero raw secrets in `NetworkPolicy`, enforcing immediate revocation and rotation on open keep-alive connections, and ensuring paused, resumed, or forked sandboxes start with an empty grant set.

---

## 2. Motivation

[RFC 0001](./0001-vercel-sandbox-lowering.md) established a two-tier architecture for running SCB v0.1 profiles on Vercel Sandbox, but only implemented Tier 1 (`lowerScbGrantsToNetworkPolicy`). Tier 1 works well for simple, ephemeral `mode: "inject"` and single-slot `mode: "placeholder"` grants when a control plane wants zero extra infrastructure. Live probes against `@vercel/sandbox@5.1.0` (RFC 0001, Section 8) also exposed four structural boundaries that Tier 1 cannot eliminate without runtime changes to `NetworkPolicy` itself:

1. **Secret residency across pause, resume, and fork (`SCB-7.4`).** Tier 1 embeds real secret bytes inside `networkPolicy.allow[host][].transform[].headers`. Because `NetworkPolicy` is stored with the sandbox configuration and copied by `Sandbox.fork()`, any secret left in `NetworkPolicy` survives pause/resume and transfers into forks. When a sandbox's durable configuration is shared across a team while live runtime sessions are isolated to individual callers, persisting secrets in `NetworkPolicy` lets a later caller who resumes or forks the sandbox inherit the earlier caller's credentials.
2. **Per-connection policy snapshotting (`SCB-08`, `SCB-09`, `SCB-10`).** Calling `sandbox.update({ networkPolicy })` applies only to new TLS connections. Already-open HTTP/1.1 keep-alive sockets and HTTP/2 streams keep injecting the previous secret after expiry, revocation, or rotation. In addition, every background token rotation requires permission to call `sandbox.update({ networkPolicy })` on the live session, coupling credential lifecycle workers to session-mutation privileges.
3. **Bypassable `match.path` denials (`SCB-16`) and missing placements.** Double slashes (`//`), percent-encoded traversals (`%2e%2e`, `%2f`), and backslashes (`\`) bypass `NetworkPolicy` path denies while still substituting secrets, so Tier 1 fails closed on every `deny` rule. Tier 1 also rejects Basic auth (`SCB-02`, `SCB-18`), query/path/SigV4 placements (`SCB-19` through `SCB-21`), multi-slot placeholder hosts, and non-443 HTTPS ports.
4. **Ambient injection vs. explicit placeholder binding (`SCB-14`, `SCB-15`).** Even when a hosted runtime binds session-level credentials via OIDC without env placeholders, ambient per-host injection cannot disambiguate multiple grants targeting the same host (`SCB-14`) or leave unauthenticated requests unauthenticated so SSRF bugs cannot inherit sandbox credentials (`SCB-15`).

RFC 0001 Section 8.3 verified live that `forwardURL` already carries the wire primitives needed to close all four gaps today: a platform-stamped RS256 `Vercel-Sandbox-Oidc-Token` JWT carrying `team_id`, `project_id`, `sandbox_id`, and `sandbox_name`; overwritten `Vercel-Forwarded-{Host,Port,Scheme,Path}` headers; pre-forward SNI-vs-Host enforcement; and raw path and duplicate-header fidelity on the wire. It also identified two concrete traps when using `@vercel/sandbox/proxy`'s `defineSandboxProxy` directly: URL normalization collapses `..` and `%2e%2e` before the handler runs, and Web Fetch `Headers` joins duplicate custom headers into comma-separated strings.

This RFC turns those probe findings into an explicit, implementable Tier 2 contract so control planes do not have to rediscover the raw-wire caveats or invent bespoke OIDC-to-grant bindings.

---

## 3. Guide-Level Explanation

A Tier 2 deployment splits responsibilities cleanly between the control plane that creates sandboxes and the HTTP endpoint that receives forwarded egress traffic.

### 3.1 Control-Plane Side: Secret-Free Policy + Session Grant Registration

When a control plane authorizes SCB grants for a running sandbox session, it compiles a secret-free `NetworkPolicy` pointing bound hosts to the SCB proxy's `forwardURL`, injects only placeholders into the guest environment and files, and writes the Resolved Proxy Grants into a session grant store keyed by the sandbox's runtime session ID (`sandbox.sandboxId`, which corresponds to `claims.sandbox_id` in the OIDC token).

```ts
import { Sandbox } from "@vercel/sandbox";
import { lowerScbGrantsToForwardPolicy } from "@scb/vercel-sandbox-adapter";

const compiled = lowerScbGrantsToForwardPolicy(grants, {
  forwardURL: "https://scb-proxy.example.com/v1/egress",
  basePolicy: "allow-all",
});

if (!compiled.ok) {
  throw new Error(`SCB admission failed: ${compiled.error} (${compiled.reasons.join("; ")})`);
}

// 1. Create or configure the sandbox with a secret-free NetworkPolicy.
const sandbox = await Sandbox.create({
  networkPolicy: compiled.networkPolicy,
});

// 2. Register active grants under the ephemeral runtime session identity.
await grantStore.putSessionGrants(
  {
    teamId,
    projectId,
    sessionId: sandbox.sandboxId,
  },
  grants,
);

// 3. Run commands with placeholders only (never raw secrets).
await sandbox.runCommand({
  cmd: "git",
  args: ["ls-remote", "https://github.com/org/repo.git"],
  env: compiled.guestEnv,
});
```

Notice what never enters Vercel Sandbox's persisted configuration: `compiled.networkPolicy` contains only `{ allow: { "github.com": [{ forwardURL: "https://scb-proxy.example.com/v1/egress" }] } }` and zero secret bytes. If the sandbox is stopped, resumed, or forked, the copied `NetworkPolicy` still points bound hosts at the proxy, but the new runtime session has a fresh `sandbox_id` with no entry in `grantStore`. Every request carrying a stale placeholder from the snapshot or fork fails closed at the proxy with `403 scb_grant_revoked` (or unauthenticated passthrough if no placeholder was presented), satisfying `SCB-7.4` structurally.

Rotating or revoking a grant also stops touching `sandbox.update({ networkPolicy })`:

```ts
// Immediate mid-connection rotation on open HTTP/1.1 keep-alive sockets.
await grantStore.upsertSessionGrant(sessionKey, rotatedGrant);

// Immediate mid-connection revocation (returns 403 scb_grant_revoked on next request).
await grantStore.revokeSessionGrant(sessionKey, grant.grant_id);
```

Because the proxy consults `grantStore` on every request, background token refreshers do not need permission to mutate the live sandbox's network policy, and open keep-alive connections pick up rotations and revocations on the very next request.

### 3.2 Proxy Side: Raw-Wire Verification + `scb.core` Evaluation

On the receiving end, the proxy runs a Node HTTP handler (or equivalent raw-wire runtime) that inspects the raw request *before* any Fetch `Request` normalization:

```ts
import { createServer } from "node:http";
import { createVercelSandboxScbHandler } from "@scb/vercel-sandbox-adapter/proxy";

const handler = createVercelSandboxScbHandler({
  forwardURL: "https://scb-proxy.example.com/v1/egress",
  allowedTeamIds: [process.env.VERCEL_TEAM_ID!],
  allowedProjectIds: [process.env.VERCEL_PROJECT_ID!],
  grantStore,
});

createServer((req, res) => {
  void handler(req, res);
}).listen(8080);
```

For each incoming request, the handler verifies the `Vercel-Sandbox-Oidc-Token` JWT, extracts `(team_id, project_id, sandbox_id)`, reads the raw `Vercel-Forwarded-{Host,Port,Scheme,Path}` headers and `req.rawHeaders`, runs `scb.core` request evaluation against the session's active grants, strips the internal forwarding headers, and forwards the authorized request upstream over HTTPS.

---

## 4. Reference-Level Design

### 4.1 Control-Plane Compiler (`lowerScbGrantsToForwardPolicy`)

The compiler reuses the same validation, placeholder rendering, host-overlap checks, and `basePolicy` composition rules established in RFC 0001 (`packages/scb-core` and `packages/vercel-sandbox-adapter/src/policy-compose.ts`), with two differences:

- **Capabilities admitted:** Instead of rejecting `mode: "placeholder"`, `deny` rules, `authorization_basic_password`, `authorization_basic_username`, `query`, `path_template`, `aws_sigv4`, multi-slot placeholder hosts, or non-443 HTTPS ports, the compiler admits every capability supported by the configured proxy (`capabilities?: readonly ScbCapability[]`, defaulting to `["scb.core", "scb.l7_rules", "scb.inject", "scb.basic_username", "scb.query"]`).
- **Rule emission:** For each distinct endpoint host across the batch, the compiler emits `allow[host] = [{ forwardURL }]` rather than `match`/`transform` rules. Exact/wildcard overlap rules from RFC 0001 Section 8.2 still apply: because exact host keys in `@vercel/sandbox@5.1.0` shadow wildcard keys completely, the compiler fails closed (`scb_grant_conflict`) if a forwarded grant host overlaps a conflicting outer `basePolicy` entry unless the outer rule can be preserved without shadowing.
- **Proxy host exclusion:** The compiler validates that `forwardURL` is an `https://` URL with no credentials or fragment, and checks that the proxy's own hostname is not accidentally exposed to direct guest egress inside `basePolicy` unless explicitly permitted (preserving RFC 0001 Section 8.3's isolation guarantee that guests cannot dial the proxy directly).
- **Zero-secret output:** The return value (`ForwardLowerSuccess`) contains `networkPolicy`, `guestEnv`, `guestFiles`, `grants` (metadata summaries), and `degradations` (reporting only residual wire differences, such as `http/1.1` ALPN on forwarded hosts). Raw secrets never appear in `networkPolicy` or any returned diagnostic field.

### 4.2 Session Identity & OIDC Verification

The proxy must treat `Vercel-Sandbox-Oidc-Token` as the sole authority for sandbox identity and ignore any guest-supplied headers or `sandbox_name` claims when authorizing grants.

Verification rules:

1. **Issuer & JWKS:** Parse the unverified JWT header and `team_id` / `iss` claims only far enough to enforce `allowedTeamIds` (fail closed if `allowedTeamIds` is empty or does not contain `team_id`), then fetch and cache JWKS from `https://oidc.vercel.com/${team_id}/.well-known/jwks.json` (with bounded TTL and key-rotation refresh on unknown `kid`).
2. **Signature & standard claims:** Verify the RS256 signature, `exp`, `nbf`, `iss === "https://oidc.vercel.com/" + team_id`, `aud === forwardURL`, and `workload_type === "sandbox"`.
3. **Project & session binding:** Require `project_id` to match `allowedProjectIds` when configured, and require a non-empty `sandbox_id` string. Construct the session lookup key strictly from:

```ts
export type ScbSandboxSessionKey = {
  readonly teamId: string;
  readonly projectId: string;
  readonly sessionId: string; // claims.sandbox_id (ephemeral runtime session)
};
```

Keying by `claims.sandbox_id` rather than `claims.sandbox_name` is essential. Durable named sandboxes keep the same `sandbox_name` across stop/resume and may be shared across teammates, whereas `sandbox_id` identifies one live runtime session.

### 4.3 Raw-Wire Header & Path Extraction (Closing Probe #3 Caveats)

Because `defineSandboxProxy` normalizes URLs via WHATWG `new Request(...)` and flattens duplicate headers via Web Fetch `Headers`, the Tier 2 proxy must parse the forwarded request directly from raw Node `IncomingMessage` fields before invoking any Fetch-based upstream client:

| Wire field | Raw source on `IncomingMessage` | Validation & SCB requirement |
| --- | --- | --- |
| Upstream host | `Vercel-Forwarded-Host` (single header) | Required, valid lowercase hostname, no port or whitespace; reject missing/duplicate with `400`. |
| Upstream scheme | `Vercel-Forwarded-Scheme` (single header) | Must be `https`; reject `http` with `403 scb_plaintext_refused` (`SCB-06`). |
| Upstream port | `Vercel-Forwarded-Port` (single header) | Optional, defaults to `443`; must be an integer `1..65535`. |
| Raw request target | `Vercel-Forwarded-Path` (single header) | Inspect raw bytes *before* URL parsing: reject raw `\` / `%5c` / invalid percent-encoding / control bytes with `400 scb_malformed_path`, then apply RFC 3986 path canonicalization (`//`, `/./`, `/../`, `%2e%2e`, `%2f`) before `deny`-before-`allow` matching (`SCB-16`). |
| Guest headers | `req.rawHeaders` (preserving duplicates and order) | Scan all occurrences of every bound header slot; reject duplicate occurrences of a bound slot with `400 scb_duplicate_slot` (`SCB-12`) before converting headers for upstream dispatch. |

Before dialing upstream, the proxy strips `vercel-sandbox-oidc-token`, `x-vercel-oidc-token`, `vercel-forwarded-host`, `vercel-forwarded-port`, `vercel-forwarded-scheme`, `vercel-forwarded-path`, and hop-by-hop connection headers.

### 4.4 Shared `scb.core` Request Evaluator & Grant Store Interface

To avoid tying `scb.core` request semantics exclusively to Vercel Sandbox, the request evaluation engine should be split into two layers:

1. **Transport-neutral evaluator (proposed in `@scb/core`):** A pure function `evaluateScbHttpRequest(request, sessionState, options)` that takes raw `(method, scheme, host, port, rawPath, rawHeaders)` plus the session's active grants and tombstones, and returns either:
   - `{ action: "forward", headers, path, matchedGrantId }` (with placeholders substituted or untouched for `SCB-15` unauthenticated passthrough), or
   - `{ action: "reject", status, error, message }` (covering `scb_plaintext_refused`, `scb_malformed_path`, `scb_duplicate_slot`, `scb_placeholder_misbound`, `scb_endpoint_denied`, `scb_grant_expired`, and `scb_grant_revoked`).
2. **Pluggable `ScbSessionGrantStore`:**

```ts
export type ScbSessionState = {
  readonly grants: readonly ScbGrant[];
  readonly revokedGrantIds?: ReadonlySet<string>;
  readonly tombstones?: readonly ScbSessionTombstone[];
};

export interface ScbSessionGrantStore {
  getSessionState(key: ScbSandboxSessionKey): Promise<ScbSessionState | null>;
}
```

A single-process control plane can back `ScbSessionGrantStore` with an in-memory `Map` (zero external storage). A serverless deployment running the proxy as a Vercel Function can back it with an encrypted short-TTL store (such as Redis/KV with envelope encryption keyed by `sessionId`) without changing any SCB evaluation logic.

### 4.5 Hybrid Tier 1 + Tier 2 Composition

A control plane may want simple low-latency `inject` hosts on Tier 1 and sensitive or complex hosts (Git over Basic auth, `deny` rules, multi-slot placeholder hosts, persistent-session credentials) on Tier 2 inside the same sandbox.

Because both compilers produce `@vercel/sandbox@5.1.0` `NetworkPolicy` objects, a single helper can partition grants by tier (explicitly per grant or automatically whenever Tier 1 returns `scb_unsupported` / exceeds an allowed degradation threshold), verify zero host overlap across tiers (`SCB-17`), and merge their `allow` maps into one `NetworkPolicy`.

---

## 5. Conformance Impact

Compared to RFC 0001 Tier 1 (`match-headers`), Tier 2 upgrades the conformance posture across all 21 SCB v0.1 vectors:

| Area | Tier 1 (`NetworkPolicy` lowering) | Tier 2 (`forwardURL` proxy) |
| --- | --- | --- |
| `SCB-01`, `SCB-03`, `SCB-14`, `SCB-15` | Opt-in single-slot; no `403` on wrong host/slot | Full `scb.core` (`403 scb_placeholder_misbound`, multi-slot, unauthenticated passthrough) |
| `SCB-02`, `SCB-18` (Basic auth) | Fails closed (`scb_unsupported`) | Supported (decodes Base64, preserves guest username or password) |
| `SCB-08`, `SCB-09`, `SCB-10` (TTL, revoke, rotate) | New TLS connections only; requires `sandbox.update()` | Per-request on open HTTP/1.1 keep-alive; zero `sandbox.update()` calls |
| `SCB-12` (Duplicate auth headers) | Overwrites atomically; no `400` | Enforces `400 scb_duplicate_slot` via `req.rawHeaders` |
| `SCB-16` (`deny` rules & path traversal) | Fails closed on all `deny` rules | Canonicalizes raw `Vercel-Forwarded-Path` + `deny`-before-`allow` |
| `SCB-19`, `SCB-20`, `SCB-21` (Query, path, SigV4) | Fails closed (`scb_unsupported`) | Supported when advertised by the proxy evaluator |
| `SCB-7.4` (Pause, resume, `Sandbox.fork()`) | High degradation (`NetworkPolicy` retains secrets) | Preserved structurally (secret-free `NetworkPolicy`; fresh `sandbox_id` starts empty) |
| Upstream ALPN | Supports HTTP/1.1 and HTTP/2 | `http/1.1` ALPN only on forwarded hosts (per Probe #3) |

---

## 6. Drawbacks and Operational Costs

- **Extra network hop and hosting surface.** Unlike Tier 1, Tier 2 requires operating an HTTPS proxy endpoint reachable from Vercel Sandbox egress (adding one network hop per proxied request and requiring the operator to own availability, logging hygiene, and rate limiting for that endpoint).
- **Serverless state management.** On a single long-lived control plane, `ScbSessionGrantStore` is just an in-memory map. When the proxy itself runs on serverless functions, the control plane must store encrypted session grants in a shared low-latency store so cold isolates can resolve `sandbox_id`.
- **HTTP/1.1 ALPN constraint.** Probe #3 showed that `forwardURL` hosts negotiate `http/1.1` ALPN only. Dual-stack HTTP clients fall back automatically, but strict HTTP/2-only clients (such as gRPC over `h2`) cannot route through `forwardURL` until the sandbox egress proxy supports `h2` forwarding.

---

## 7. Rationale and Alternatives

- **Wait for native `scb.core` or session-ephemeral `NetworkPolicy` in Vercel Sandbox.** Native runtime support remains the ideal long-term endpoint because it eliminates the extra network hop and preserves HTTP/2. However, even if `NetworkPolicy` eventually gains session-ephemeral rules, Tier 2 is still required today for Basic auth, `deny`-rule path canonicalization, multi-slot placeholder hosts, non-443 ports, and mid-connection revocation, and serves as a working reference implementation of what native `scb.core` needs to match.
- **Wrap `defineSandboxProxy` directly without raw-wire inspection.** Simpler to implement, but Probe #3 proved it silently breaks `SCB-16` (WHATWG URL normalization hides `..` and `%2e%2e` before the handler sees the path) and `SCB-12` (Fetch `Headers` merges duplicate custom headers). Inspecting `req.rawHeaders` and `Vercel-Forwarded-Path` directly on `IncomingMessage` is small, self-contained, and avoids those regressions.
- **Key grants by `sandbox_name` instead of `sandbox_id`.** Would survive stop/resume automatically, which directly violates `SCB-7.4` and lets a resumed or forked session inherit credentials authorized for an earlier session or caller.

---

## 8. Open Questions (To Settle Before Stage 2)

1. **Package boundary:** Should the Tier 2 proxy handler ship as a subpath export of `@scb/vercel-sandbox-adapter` (`@scb/vercel-sandbox-adapter/proxy`, keeping the root compiler zero-dependency and using Node 24 built-in `node:crypto` + `fetch` for JWKS verification) or as a separate `@scb/vercel-sandbox-proxy` package?
2. **Where does `evaluateScbHttpRequest` live?** Putting the transport-neutral `scb.core` evaluator in `@scb/core` lets any TypeScript proxy (Vercel Sandbox `forwardURL`, Envoy `ext_authz`, Cloudflare Workers, local Node proxies) share one conformant engine validated against `conformance/v0.1/SCB-01.json` through `SCB-21.json`. We should decide whether `@scb/core` stays validator/utility-only or owns the pure HTTP request evaluator too.
3. **Live verification of `sandbox_id` across `resume` and `fork`:** Before advancing to Stage 2, run a dedicated live probe against the next `@vercel/sandbox` release verifying that:
   - `claims.sandbox_id` is always freshly minted on both `resume` and `fork` (never reused from the previous session),
   - `NetworkPolicy` secret residency behavior on `fork`/`resume` is re-measured in case Vercel Sandbox introduces session-ephemeral rules,
   - `Vercel-Forwarded-Path`, `req.rawHeaders`, and `http/1.1` ALPN semantics still match Probe #3.
4. **Optional `sandbox_name` binding:** Should `ScbSandboxSessionKey` remain `(teamId, projectId, sessionId)` alone, or optionally record `sandboxName` as an additional defensive check when present in `claims`?
5. **Upstream `defineSandboxProxy` raw-wire escape hatch:** If `@vercel/sandbox/proxy` later exposes raw `Vercel-Forwarded-Path` and raw header pairs before Fetch normalization, should `createVercelSandboxScbHandler` adopt it under the hood for OIDC verification while keeping the same public SCB handler API?
6. **Streaming and body-size policy:** Confirm how the proxy handles large streaming bodies (such as `git-upload-pack` / `git-receive-pack` and SSE inference responses) without buffering whole payloads in memory, while ensuring `SCB-11` (never scanning or mutating request bodies for placeholders) holds strictly.
