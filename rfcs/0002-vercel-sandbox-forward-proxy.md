# RFC 0002: Session-Scoped `forwardURL` Proxy for Vercel Sandbox

- **Status:** Stage 2 (Draft Design)
- **Date:** 2026-12-19
- **Spec Version:** SCB `0.1-draft`
- **Target API:** `@vercel/sandbox@5.1.0` `NetworkPolicy` (`forwardURL`) + OIDC (`Vercel-Sandbox-Oidc-Token`)
- **Packages:** [`@scb/core`](../packages/scb-core/), [`@scb/vercel-sandbox-adapter`](../packages/vercel-sandbox-adapter/) (`@scb/vercel-sandbox-adapter/proxy`)
- **Supersedes:** [RFC 0001: Lowering SCB v0.1 Grants to Vercel Sandbox `NetworkPolicy`](./0001-vercel-sandbox-lowering.md) (Withdrawn)

---

## 1. Summary

This RFC specifies the full-conformance integration for Vercel Sandbox built on `forwardURL` and verified sandbox OIDC tokens, designed for production control planes running on standalone Node servers or Vercel Functions while proving the full SCB v0.1 contract. It introduces three cohesive pieces without adding external runtime dependencies:

1. A pure, transport-neutral `scb.core` HTTP request evaluator (`evaluateScbHttpRequest`) and runtime-agnostic `ScbSessionBinder` interface in `@scb/core`, covering `SCB-01` through `SCB-19` and `SCB-22` (`scb.core`, `scb.l7_rules`, `scb.inject`, `scb.companion`, `scb.basic_username`, and `scb.query`).
2. A secret-free `forwardURL` policy compiler (`lowerScbGrantsToForwardPolicy`) and `ScbSessionBinder` implementation (`createForwardedScbBinder`) in `@scb/vercel-sandbox-adapter`. (Static Tier 1 `NetworkPolicy` lowering from [RFC 0001](./0001-vercel-sandbox-lowering.md) and the hybrid `compileVercelSandboxPolicy` router were subsequently withdrawn so development and production run exclusively on full-conformance `scb.core` substrates.)
3. A session-scoped HTTP proxy handler (`@scb/vercel-sandbox-adapter/proxy`) that verifies `Vercel-Sandbox-Oidc-Token` using Node 24 built-in `node:crypto` and `fetch`, keys active grants strictly by `(teamId, projectId, sessionId)` from `claims.sandbox_id`, provides both a full-conformance Node `IncomingMessage`/`ServerResponse` handler and an opt-in Web Fetch `(Request) => Promise<Response>` adapter, and ships AES-256-GCM session-state sealing helpers for serverless KV/Redis backing stores.

Together, these pieces keep zero raw secrets in `NetworkPolicy`, enforce immediate per-request revocation and rotation on open HTTP/1.1 keep-alive connections, and guarantee that resumed or forked sandboxes fail closed until explicitly re-authorized (SCB v0.1 §7.4).

---

## 2. Motivation

[RFC 0001](./0001-vercel-sandbox-lowering.md) defined a two-tier model for Vercel Sandbox, but only implemented Tier 1 (`lowerScbGrantsToNetworkPolicy`). Tier 1 works well for simple, ephemeral `mode: "inject"` and opt-in single-slot `mode: "placeholder"` grants when a control plane wants zero extra infrastructure. Live probes against `@vercel/sandbox@5.1.0` (RFC 0001, Section 8) also established four structural limits that Tier 1 cannot close on its own:

1. **Secret residency across pause, resume, and fork (SCB v0.1 §7.4).** Tier 1 embeds real secret bytes inside `networkPolicy.allow[host][].transform[].headers`. Because `NetworkPolicy` is stored with the sandbox configuration and copied by `Sandbox.fork()`, secrets left in `NetworkPolicy` survive pause/resume and transfer into forks. When durable sandbox configuration is shared across a team while live runtime sessions are isolated to individual callers, keeping secrets in `NetworkPolicy` lets a later caller who resumes or forks the sandbox inherit the earlier caller's credentials.
2. **Per-connection policy snapshotting (`SCB-08`, `SCB-09`, `SCB-10`).** Calling `sandbox.update({ networkPolicy })` applies only to new TLS connections; open HTTP/1.1 keep-alive sockets and HTTP/2 streams continue injecting the previous secret after expiry, revocation, or rotation. Every background token rotation also requires permission to mutate the live session's `NetworkPolicy`, coupling credential lifecycle workers to session-control privileges.
3. **Bypassable `match.path` denials (`SCB-16`) and missing placements.** Double slashes (`//`), percent-encoded traversals (`%2e%2e`, `%2f`), and backslashes (`\`) bypass `NetworkPolicy` path denies while still injecting secrets, forcing Tier 1 to fail closed on every `deny` rule. Tier 1 also rejects Basic auth (`SCB-02`, `SCB-18`), query/path/SigV4 placements (`SCB-19` through `SCB-21`), multi-slot placeholder hosts, and non-443 HTTPS ports.
4. **Explicit placeholder binding vs. ambient host injection (`SCB-04`, `SCB-05`, `SCB-06`, `SCB-14`, `SCB-15`).** Even when a hosted runtime authenticates a sandbox session via OIDC without env placeholders, ambient per-host injection cannot reject cross-host, wrong-slot, or plaintext replays (`SCB-04`–`SCB-06`), disambiguate multiple grants targeting the same host (`SCB-14`), or preserve unauthenticated passthrough alongside L7 rules so SSRF bugs cannot inherit sandbox credentials (`SCB-15`).

RFC 0001 Section 8.3 confirmed live that `forwardURL` already carries every wire primitive needed to close these gaps: a platform-stamped RS256 `Vercel-Sandbox-Oidc-Token` JWT (`team_id`, `project_id`, `sandbox_id`, `sandbox_name`, `workload_type`), overwritten `Vercel-Forwarded-{Host,Port,Scheme,Path}` headers, pre-forward SNI-vs-Host enforcement, and raw path and duplicate-header fidelity on the wire. Probe #3 also exposed two traps when wrapping `@vercel/sandbox/proxy`'s `defineSandboxProxy` directly: WHATWG URL construction collapses `..` and `%2e%2e` before the handler sees the path, and Web Fetch `Headers` joins duplicate custom headers into comma-separated strings.

This RFC turns those findings into a production-ready, zero-dependency TypeScript library so control planes can deploy Tier 2 cleanly across both standalone Node servers and serverless Vercel Functions.

---

## 3. Guide-Level Explanation

A Tier 2 deployment separates sandbox creation from credential evaluation across a narrow, secret-free boundary.

### 3.1 Control-Plane Side: Secret-Free Policy & Session Registration

When authorizing SCB grants for a running sandbox session, the control plane compiles a secret-free `NetworkPolicy` pointing bound hosts at the proxy's `forwardURL`, injects only placeholders into the guest environment and files, and stores the session's active grants under the sandbox's runtime session ID (`sandbox.currentSession().sessionId` in `@vercel/sandbox@5.1.0`, which matches `claims.sandbox_id` in `Vercel-Sandbox-Oidc-Token`).

```ts
import { Sandbox } from "@vercel/sandbox";
import { lowerScbGrantsToForwardPolicy } from "@scb/vercel-sandbox-adapter";
import { sealSessionState } from "@scb/vercel-sandbox-adapter/proxy";

const compiled = lowerScbGrantsToForwardPolicy(grants, {
  forwardURL: "https://scb-proxy.example.com/v1/egress",
  basePolicy: "allow-all",
});

if (!compiled.ok) {
  throw new Error(`SCB admission failed: ${compiled.error} (${compiled.reasons.join("; ")})`);
}

// 1. Create the sandbox with a secret-free NetworkPolicy.
const sandbox = await Sandbox.create({
  networkPolicy: compiled.networkPolicy,
});

// 2. Register active grants under the ephemeral runtime session key.
//    On serverless Vercel Functions, seal the state with AES-256-GCM before storing in KV/Redis.
const sessionKey = {
  teamId,
  projectId,
  sessionId: sandbox.currentSession().sessionId,
};
const sealed = sealSessionState(sessionKey, { grants }, encryptionKey);
await kv.set(formatSessionKey(sessionKey), sealed, { ex: ttlSeconds });

// 3. Run guest commands with placeholders only.
await sandbox.runCommand({
  cmd: "git",
  args: ["ls-remote", "https://github.com/org/repo.git"],
  env: compiled.guestEnv,
});
```

`compiled.networkPolicy` contains only `{ allow: { "github.com": [{ forwardURL: "https://scb-proxy.example.com/v1/egress" }] } }` and zero secret bytes. If the sandbox is stopped, resumed, or forked, the copied `NetworkPolicy` still points bound hosts at the proxy, but the resumed or forked runtime session gets a fresh `sandbox_id` with no entry in the store. By default (`onUnknownSession: "deny"`), the proxy rejects requests from that unregistered session with `403`, satisfying SCB v0.1 §7.4 structurally.

Rotating or revoking a grant updates only the session grant store, never `sandbox.update({ networkPolicy })`. Open HTTP/1.1 keep-alive connections pick up the change on the very next request, and background token refreshers never need permission to mutate the live sandbox's network policy.

### 3.2 Proxy Side: Node Primary Handler & Opt-In Web Fetch Adapter

On standalone Node servers and Node.js Vercel Functions, the primary handler operates directly on `IncomingMessage` and `ServerResponse` so it can inspect both raw `Vercel-Forwarded-Path` (`SCB-16`) and raw multi-value `req.rawHeaders` (`SCB-12`):

```ts
import { createServer } from "node:http";
import {
  createInMemorySessionGrantStore,
  createVercelSandboxNodeHandler,
} from "@scb/vercel-sandbox-adapter/proxy";

const grantStore = createInMemorySessionGrantStore();

const handler = createVercelSandboxNodeHandler({
  forwardURL: "https://scb-proxy.example.com/v1/egress",
  allowedTeamIds: [process.env.VERCEL_TEAM_ID!],
  allowedProjectIds: [process.env.VERCEL_PROJECT_ID!],
  grantStore,
});

createServer((req, res) => {
  void handler(req, res);
}).listen(8080);
```

For Next.js App Router route handlers and Web Standard Vercel Functions (`export async function POST(req: Request)`), the package also exports an opt-in Web Fetch adapter (`createVercelSandboxFetchHandler`). Because the Web Fetch adapter reads `req.headers.get("vercel-forwarded-path")` directly before constructing any upstream URL, it still preserves full `SCB-16` raw-path canonicalization; its one runtime caveat is that Web Fetch `Headers` joins duplicate custom headers before the handler runs (`SCB-12` on custom headers; duplicate `Authorization` headers are already rejected with `400` by Vercel's edge router per Probe #3).

```ts
import { createVercelSandboxFetchHandler } from "@scb/vercel-sandbox-adapter/proxy";

const handle = createVercelSandboxFetchHandler({
  forwardURL: "https://scb-proxy.example.com/v1/egress",
  allowedTeamIds: [process.env.VERCEL_TEAM_ID!],
  grantStore,
});

export const GET = handle;
export const POST = handle;
export const PUT = handle;
export const PATCH = handle;
export const DELETE = handle;
```

### 3.3 Unified Session Binding (`createForwardedScbBinder`)

Control planes that run `guest-sandbox` (`native` embedded MITM) locally and Vercel Sandbox (`forwarded` `forwardURL` + `/api/scb-proxy`) in production bind both behind `@scb/core`'s `ScbSessionBinder` interface using `createForwardedScbBinder`:

```ts
import { createForwardedScbBinder } from "@scb/vercel-sandbox-adapter";

const binder = createForwardedScbBinder({
  forwardURL: "https://scb-proxy.example.com/v1/egress",
  basePolicy: "allow-all",
  teamId: process.env.VERCEL_TEAM_ID,
  projectId: process.env.VERCEL_PROJECT_ID,
  grantStore,
});

const prepared = await binder.prepare(grants);
// Pass prepared.networkConfig.networkPolicy to Sandbox.create({ networkPolicy }),
// then bind prepared grants with binder.replaceGrants({ sessionId }, grants).
```

> **Note:** An earlier draft of this RFC included an opt-in hybrid Tier 1/Tier 2 compiler (`compileVercelSandboxPolicy`). When [RFC 0001](./0001-vercel-sandbox-lowering.md) was withdrawn, Tier 1 lowering and the hybrid router were removed from `@scb/vercel-sandbox-adapter` so Vercel Sandbox deployments always use the secret-free `forwardURL` path.

---

## 4. Reference-Level Design

### 4.1 Package Layout (Zero Runtime Dependencies)

Both packages remain zero-dependency ESM TypeScript packages targeting Node `>= 24.0.0`:

- **`@scb/core`** adds the pure, transport-neutral HTTP request evaluator (`evaluateScbHttpRequest` plus RFC 3986 path canonicalization and Basic-auth / query-parameter helpers). Keeping the evaluator in `@scb/core` lets any TypeScript proxy (Vercel Sandbox `forwardURL`, Envoy `ext_authz`, Cloudflare Workers, or local Node proxies) share one conformant engine tested directly against `conformance/v0.1/SCB-01.json` through `SCB-19.json` and `SCB-22.json`.
- **`@scb/vercel-sandbox-adapter`** keeps its root export (`.`) pure and free of Node I/O, exporting `lowerScbGrantsToForwardPolicy` and `createForwardedScbBinder` (with Tier 1 lowering and `compileVercelSandboxPolicy` retired when RFC 0001 was withdrawn).
- **`@scb/vercel-sandbox-adapter/proxy`** adds the runtime proxy entry point (`createVercelSandboxNodeHandler`, `createVercelSandboxFetchHandler`, OIDC JWKS verification via `node:crypto` + `fetch`, `ScbSessionGrantStore`, `createInMemorySessionGrantStore`, and `sealSessionState` / `openSessionState`).

### 4.2 Transport-Neutral Evaluator (`evaluateScbHttpRequest` in `@scb/core`)

In v1, `evaluateScbHttpRequest` implements six capabilities covering **`SCB-01` through `SCB-19`** and **`SCB-22`**:

- `scb.core` (`authorization`, `header`, `authorization_basic_password`, placeholder matching, multi-slot and multi-grant dispatch, `SCB-04`/`SCB-05` misbound rejection, `SCB-06` plaintext refusal, `SCB-08`/`SCB-09`/`SCB-10` live lifecycle checks, `SCB-11` body non-mutation, `SCB-12` duplicate slot detection, `SCB-14` multi-grant same-host dispatch, `SCB-15` unauthenticated passthrough)
- `scb.l7_rules` (strict RFC 3986 path canonicalization, raw backslash / invalid percent-encoding rejection as `400 scb_malformed_path`, `deny`-before-`allow` evaluation)
- `scb.inject` (ambient injection mode)
- `scb.companion` (`SCB-22`, conditional companion headers such as `x-vercel-ai-gateway-team` attached only on matched placeholder requests, overwriting spoofed guest values while keeping unauthenticated requests untouched)
- `scb.basic_username` (`SCB-18`, preserving guest password while substituting username)
- `scb.query` (`SCB-19`, query-parameter placement)

Grants requiring `scb.path_template` (`SCB-20`) or `scb.aws_sigv4` (`SCB-21`) continue to fail closed at admission (`scb_unsupported`) until follow-up work adds them, keeping v1 purely header/URL-based so request bodies never need buffering or hashing.

```ts
export type ScbRawHeader = readonly [name: string, value: string];

export type ScbHttpEvalRequest = {
  readonly method: string;
  readonly scheme: string;
  readonly host: string;
  readonly port: number;
  readonly rawPath: string; // raw path + optional query string before URL normalization
  readonly rawHeaders: readonly ScbRawHeader[];
};

export type ScbHttpEvalDecision =
  | {
      readonly action: "forward";
      readonly headers: readonly ScbRawHeader[];
      readonly path: string; // updated only if query placement substituted a param
      readonly matchedGrantIds: readonly string[];
    }
  | {
      readonly action: "reject";
      readonly status: 400 | 403;
      readonly error:
        | "scb_authority_mismatch"
        | "scb_plaintext_refused"
        | "scb_malformed_path"
        | "scb_duplicate_slot"
        | "scb_placeholder_misbound"
        | "scb_endpoint_denied"
        | "scb_grant_expired"
        | "scb_grant_revoked"
        | "scb_grant_conflict";
      readonly message: string;
    };
```

Because `evaluateScbHttpRequest` takes raw `[name, value]` header pairs and `rawPath` as plain strings, it is 100% deterministic, side-effect-free, and testable against every vector in `conformance/v0.1/`.

### 4.3 Control-Plane Compilers (`@scb/vercel-sandbox-adapter`)

#### `lowerScbGrantsToForwardPolicy(grants, options)`

Reuses `@scb/core` batch validation, placeholder rendering, host-overlap detection, and `policy-compose.ts`:

- **Capability admission:** Admits `["scb.core", "scb.l7_rules", "scb.inject", "scb.companion", "scb.basic_username", "scb.query"]` by default (overrideable via `capabilities`), rejecting `scb.path_template` and `scb.aws_sigv4` fail-closed.
- **`forwardURL` validation:** Requires an `https://` URL with no userinfo and no fragment. Fails closed if `basePolicy` exposes the proxy's own hostname to direct guest egress unless `allowDirectProxyHost: true` is explicitly passed.
- **Rule emission:** Emits `allow[host] = [{ forwardURL }]` for each distinct endpoint host across the batch, enforcing RFC 0001 Section 8.2's exact-vs-wildcard shadowing rules against `basePolicy`.
- **Zero-secret guarantee:** Returns `networkPolicy`, `guestEnv`, `guestFiles`, `grants` (metadata only), `nextExpiryMs`, and `degradations` (noting only residual wire limits such as `http/1.1` ALPN on forwarded hosts). Raw secrets never appear anywhere in the return object.

#### `createForwardedScbBinder(options)`

Implements `@scb/core`'s runtime-agnostic `ScbSessionBinder<ForwardedNetworkConfig>` interface (`substrate: "forwarded"`):

- Validates `forwardURL`, `basePolicy`, and `capabilities` eagerly at startup.
- `prepare(grants, options?)` delegates to `lowerScbGrantsToForwardPolicy` and returns secret-free `{ guestEnv, guestFiles, grants, nextExpiryMs, networkConfig: { forwardURL, networkPolicy, degradations } }`.
- `replaceGrants`, `refreshGrant`, `revokeGrant`, and `unbindSession` apply the same capability admission, proxy-host loop checks, and §7.2 store lifecycle invariants directly against the caller's `ScbMutableSessionGrantStore` without ever mutating `NetworkPolicy` after sandbox creation.

### 4.4 OIDC Verification & Ephemeral Session Keying

The proxy treats `Vercel-Sandbox-Oidc-Token` as the sole identity authority and never trusts guest-supplied headers or `sandbox_name` for grant lookup:

1. Extract `Vercel-Sandbox-Oidc-Token` (reject missing or duplicate token headers with `401`).
2. Decode the unverified JWT header (`alg === "RS256"`, non-empty `kid`) and payload (`team_id`, `project_id`, `sandbox_id`, `iss`, `aud`, `workload_type`, `exp`/`nbf`), validating safe identifier syntax on `team_id` (`^[A-Za-z0-9_-]{1,128}$`) before touching any store or URL, then enforce tenant admission prior to JWKS retrieval:
   - **`tenantMode: "allowlist"` (default):** Require a non-empty `allowedTeamIds` allowlist and fail closed if `team_id` is omitted.
   - **`tenantMode: "grant-store"` (multi-tenant):** For multi-tenant control planes that provision sandboxes in customer teams, verify that `(team_id, project_id, sandbox_id)` has an active entry in `grantStore` *before* fetching team JWKS (rejecting unknown sessions with `403 scb_session_unauthorized` and zero outbound JWKS traffic), and always read `grantStore` fresh *after* RS256 signature verification completes so any concurrent `SCB-09` revocation or session deletion that occurred during JWKS retrieval is strictly observed. Combining `tenantMode: "grant-store"` with `onUnknownSession: "passthrough"` fails closed at startup. Note that checking `grantStore` before RS256 signature verification trades pre-signature status-code indistinguishability (`403` for unregistered tuples vs. `401` for invalid signatures on registered tuples) for zero-JWKS-fetch SSRF protection and SCB v0.1 §7.4 `403` parity on resumed/forked sandboxes; `sandbox_id` values are high-entropy, and deployments requiring strict pre-signature indistinguishability should front `forwardURL` with Vercel Deployment Protection or use `tenantMode: "allowlist"`.
3. Fetch and cache JWKS from `https://oidc.vercel.com/${team_id}/.well-known/jwks.json` using Node's `fetch` + `crypto.createPublicKey({ key: jwk, format: "jwk" })` inside a bounded LRU cache (`maxJwksCacheEntries`, default `512`), refreshing once on unknown `kid` with bounded negative caching.
4. Verify the RS256 signature, `exp`/`nbf` (configurable clock skew, default 5 seconds), `iss === "https://oidc.vercel.com/" + team_id`, `aud === forwardURL`, `workload_type === "sandbox"`, `allowedProjectIds` (when configured), and a non-empty `sandbox_id`.
5. Build the session key strictly from the verified claims:

```ts
export type ScbSandboxSessionKey = {
  readonly teamId: string;
  readonly projectId: string;
  readonly sessionId: string; // claims.sandbox_id (ephemeral runtime session)
};
```

When `grantStore.getSessionState(sessionKey)` returns `null` (for example, a resumed or forked sandbox whose new `sandbox_id` has not been registered):

- **`onUnknownSession: "deny"` (default):** Immediately reject with `403 {"error":"scb_session_unauthorized"}` without forwarding upstream.
- **`onUnknownSession: "passthrough"` (explicit opt-in):** Evaluate against an empty session state `{ grants: [], tombstones: [] }` so unauthenticated public requests pass through untouched while stale placeholders never receive real secrets.

### 4.5 Session Grant Store & AES-256-GCM Envelope Helpers

```ts
export type ScbSessionTombstone = {
  readonly grantId: string;
  readonly placeholders: readonly string[];
  readonly headers?: readonly { readonly name: string; readonly prefix?: string }[];
  readonly queryParams?: readonly string[];
  readonly reason: "expired" | "revoked";
  readonly expiresAtMs?: number;
};

export type ScbSessionState = {
  readonly grants: readonly ScbGrant[];
  readonly tombstones?: readonly ScbSessionTombstone[];
  /**
   * Optional defense-in-depth assertion against `claims.sandbox_name`.
   * Lookup always keys on `(teamId, projectId, sessionId)` alone so ephemeral
   * or renamed sandboxes work without requiring a name.
   */
  readonly expectedSandboxName?: string;
};

export interface ScbSessionGrantStore {
  getSessionState(key: ScbSandboxSessionKey): Promise<ScbSessionState | null>;
}
```

The proxy handler never caches `ScbSessionState` internally across requests: it calls `grantStore.getSessionState(key)` on every request so `SCB-09` revocation is synchronous across cold and warm isolates by default. Operators who explicitly want to trade revocation latency for lower store QPS can wrap their own `ScbSessionGrantStore` with a short-TTL cache.

`@scb/vercel-sandbox-adapter/proxy` ships two built-in building blocks:

- **`createInMemorySessionGrantStore()`:** A `Map`-backed store for standalone Node servers, local development, and tests with `putSessionGrants`, `upsertSessionGrant`, `revokeSessionGrant`, `deleteSession`, and automatic tombstone retention on expiry/revocation.
- **`sealSessionState(key, state, secretKey)` / `openSessionState(key, sealed, secretKey)`:** Zero-dependency AES-256-GCM envelope helpers using `node:crypto` (`randomBytes(12)` IV, 32-byte key or key-ring `{ kid, key }` for zero-downtime key rotation). The GCM Additional Authenticated Data (AAD) binds version + `teamId` + `projectId` + `sessionId`, so an encrypted blob stored in Redis, Upstash, KV, or Postgres cannot be tampered with or replayed under a different sandbox session.

### 4.6 Raw-Wire Extraction & Streaming Upstream Forwarding

Before calling `evaluateScbHttpRequest`:

- **Node handler (`createVercelSandboxNodeHandler`):** Parses `req.rawHeaders` directly into `[name, value]` pairs (preserving duplicate headers and exact wire order), extracts single-occurrence `Vercel-Forwarded-Host`, `Vercel-Forwarded-Scheme`, `Vercel-Forwarded-Port` (default `443`), and raw `Vercel-Forwarded-Path` (rejecting missing or duplicate forwarding headers with `400`).
- **Web Fetch handler (`createVercelSandboxFetchHandler`):** Extracts the same `Vercel-Forwarded-*` headers directly from `req.headers` (preserving raw `Vercel-Forwarded-Path` for `SCB-16`) and converts `req.headers` into `[name, value]` pairs while documenting that Web Fetch `Headers` merges duplicate custom header lines before invocation.

When `evaluateScbHttpRequest` returns `{ action: "forward" }`:

1. **Header scrubbing:** Strip `vercel-sandbox-oidc-token`, `x-vercel-oidc-token`, `vercel-forwarded-*`, and hop-by-hop headers (`connection`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `te`, `trailer`, `transfer-encoding`, `upgrade`) before dialing upstream.
2. **No automatic redirects:** Always forward with `redirect: "manual"` semantics and return `3xx` responses verbatim to the sandbox so a malicious redirect can never carry substituted credentials to a third-party host.
3. **Streaming bodies untouched (`SCB-11`):** Pipe request and response bodies directly as streams without buffering full payloads in memory or inspecting/mutating body bytes (supporting `git-upload-pack`, `git-receive-pack`, and SSE responses). Note that hosting `createVercelSandboxFetchHandler` on Vercel Functions is still subject to the platform's request-body limit before the handler runs: **4.5 MB by default** (and on the Edge runtime), expandable up to **20 MiB** on eligible Pro/Enterprise Node.js Functions using Fluid Compute, Performance (4 GB) memory, and `VERCEL_SUPPORT_LARGE_REQUEST_BODY=1`. Workloads that exceed the applicable Function limit (such as >20 MiB `git-receive-pack` packs or Git LFS uploads, or >4.5 MB payloads where the opt-in is unavailable) should deploy `createVercelSandboxNodeHandler` on a target without that cap (such as a container, dedicated Node server, or long-running service/daemon).
4. **Upstream SSRF & DNS-rebinding defense (Node):** By default, the Node upstream `https.request` transport resolves DNS via a custom `lookup` hook, rejects loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), CGNAT (`100.64.0.0/10`), and unspecified/multicast addresses (including IPv4-mapped IPv6 `::ffff:0:0/96`), and dials the exact validated IP with TLS `servername` set to the validated upstream host. Operators targeting internal corporate APIs can pass `allowPrivateUpstreamHosts?: readonly string[]` or inject a custom `upstreamTransport`. On the Web Fetch adapter (where `fetch()` does not expose a socket `lookup` hook), operators must rely on their runtime's egress firewall or supply a custom `upstreamFetch`.
5. **Secret-free request telemetry (`onRequestComplete`):** Both the Node and Web Fetch handlers accept an optional `onRequestComplete?: (summary: ScbProxyRequestSummary) => void` hook that emits `{ action, stage, status, method, host?, port?, sessionKey?, matchedGrantIds, errorCode?, durationMs }` on every handled request without mutating grant-store state or exposing credentials, substituted headers, paths, or query values (SCB v0.1 §8.2(1)). Exceptions thrown by `onRequestComplete` are caught so telemetry failures never disrupt proxy responses.

---

## 5. Live Probe #4 Findings (`@vercel/sandbox@5.1.0`)

On `2026-12-20`, we ran Probe #4 against live `@vercel/sandbox@5.1.0` across a full persistent named sandbox lifecycle (`Sandbox.create({ persistent: true })` → `stop()` → `Sandbox.getOrCreate({ name, resume: true })` → `Sandbox.fork({ sourceSandbox, name, resume: true })`) forwarding through an external receiver sandbox:

- **Fresh `claims.sandbox_id` on both `resume` and `fork`:** Each runtime session received a distinct `sbx_*` `claims.sandbox_id` (initial, resumed, and forked tokens all carried different `sandbox_id` values and matching `sub` claims), confirming that keying active grants on `claims.sandbox_id` isolates resumed and forked sessions structurally without relying on control-plane cleanup (SCB v0.1 §7.4).
- **Predictable `claims.sandbox_name` semantics:** `claims.sandbox_name` remained equal to the durable sandbox name across `stop()` → `resume` and updated to the new fork's name on `Sandbox.fork()`.
- **Secret-free `forwardURL` persistence:** The `allow[targetHost]: [{ forwardURL }]` policy persisted automatically across `stop()` → `resume` and copied automatically onto `Sandbox.fork()`, so resumed and forked sandboxes continue routing bound hosts through the proxy (where `onUnknownSession: "deny"` fails closed with `403` until re-authorized).
- **SDK session property:** `@vercel/sandbox@5.1.0` exposes the ephemeral session ID via `sandbox.currentSession().sessionId` (`Session.sessionId`), not `sandbox.sandboxId`.
- **Zero-dependency JWKS verification:** Verifying the `Vercel-Sandbox-Oidc-Token` RS256 signature directly with Node built-in `fetch` and `crypto.createPublicKey({ key: jwk, format: "jwk" })` against `https://oidc.vercel.com/<team_id>/.well-known/jwks.json` succeeded on all three lifecycle stages.

---

## 6. Conformance Impact

Compared to RFC 0001 Tier 1 (`match-headers`), Tier 2 closes every high-severity Tier 1 degradation across `SCB-01` through `SCB-19` and `SCB-22`:

| Vector / Requirement | Tier 1 (`NetworkPolicy` lowering) | Tier 2 Node Handler | Tier 2 Web Fetch Handler |
| --- | --- | --- | --- |
| `SCB-01`, `SCB-03`, `SCB-14`, `SCB-15` | Opt-in single-slot; no `403` on wrong host/slot | Full `scb.core` | Full `scb.core` |
| `SCB-02`, `SCB-18` (Basic auth) | Fails closed (`scb_unsupported`) | Supported | Supported |
| `SCB-08`–`SCB-10` (TTL, revoke, rotate) | New TLS connections only; needs `sandbox.update()` | Per-request keep-alive; zero `sandbox.update()` | Per-request keep-alive; zero `sandbox.update()` |
| `SCB-12` (Duplicate bound headers) | Overwrites atomically; no `400` | Enforces `400 scb_duplicate_slot` via `rawHeaders` | `Authorization` `400` at edge; custom headers joined by Fetch `Headers` |
| `SCB-16` (`deny` rules & path traversal) | Fails closed on all `deny` rules | Raw `Vercel-Forwarded-Path` + RFC 3986 canonicalization | Raw `Vercel-Forwarded-Path` + RFC 3986 canonicalization |
| `SCB-19` (Query placement) | Fails closed (`scb_unsupported`) | Supported | Supported |
| `SCB-22` (Companion headers) | Fails closed (`scb_unsupported`) | Supported | Supported |
| `SCB-20`, `SCB-21` (Path template, SigV4) | Fails closed (`scb_unsupported`) | Fails closed in v1 (`scb_unsupported`) | Fails closed in v1 (`scb_unsupported`) |
| SCB v0.1 §7.4 (Pause, resume, `Sandbox.fork()`) | High degradation (`NetworkPolicy` retains secrets) | Preserved structurally (secret-free policy + `403` on unknown `sandbox_id`) | Preserved structurally (secret-free policy + `403` on unknown `sandbox_id`) |
| Upstream ALPN | HTTP/1.1 and HTTP/2 | `http/1.1` ALPN on forwarded hosts (Probe #3) | `http/1.1` ALPN on forwarded hosts (Probe #3) |

---

## 7. Drawbacks and Operational Costs

- **Extra network hop and hosting surface.** Tier 2 requires hosting an HTTPS endpoint reachable from Vercel Sandbox egress, adding one network hop per proxied request and requiring operators to own availability, logging hygiene (never logging substituted headers or raw secrets), and rate limiting.
- **Serverless shared state.** On serverless Vercel Functions, callers must back `ScbSessionGrantStore` with a shared low-latency store (such as KV/Redis storing `sealSessionState` blobs) rather than `createInMemorySessionGrantStore()`, adding one store read per proxied request unless cached briefly per isolate with a bounded invalidation window.
- **Vercel Functions request-body limits (4.5 MB default, 20 MiB opt-in).** Deploying `createVercelSandboxFetchHandler` on Vercel Functions caps incoming request payloads at 4.5 MB by default (or up to 20 MiB on eligible Pro/Enterprise Node.js Functions with Fluid Compute, Performance memory, and `VERCEL_SUPPORT_LARGE_REQUEST_BODY=1`). Workloads requiring larger request bodies (such as >20 MiB `git-receive-pack` pushes or Git LFS uploads) should run `createVercelSandboxNodeHandler` on a non-Function target without that request-size cap (see §4.6).
- **HTTP/1.1 ALPN on forwarded hosts.** Probe #3 observed that `forwardURL` hosts negotiate `http/1.1` ALPN only. Dual-stack clients fall back transparently, while strict HTTP/2-only clients (such as gRPC over `h2`) cannot use `forwardURL` until Vercel Sandbox supports `h2` forwarding.

---

## 8. Rationale and Alternatives

- **Put `evaluateScbHttpRequest` in `@scb/core` instead of a new `@scb/proxy` package.** Keeping the pure evaluator in `@scb/core` alongside types, validation, and path/host globs avoids splitting tightly coupled invariants across extra packages while staying zero-dependency and reusable across non-Vercel proxies.
- **Support Node `IncomingMessage` first with an opt-in Web Fetch adapter.** Refusing Web Fetch would lock out Next.js App Router and Fetch-based Vercel Functions; making Web Fetch primary would silently weaken `SCB-12` on custom headers. Shipping both keeps full conformance on Node while giving Fetch runtimes explicit, honest `SCB-16` fidelity.
- **Ship AES-256-GCM envelope helpers instead of a hard-coded Redis client.** Every production team uses a different store (Upstash, Redis, Postgres, DynamoDB). Providing zero-dep AAD-bound encryption (`sealSessionState`/`openSessionState`) eliminates the security-critical crypto mistakes without coupling `@scb/vercel-sandbox-adapter` to any vendor SDK.
- **Key sessions strictly by `claims.sandbox_id`, never `claims.sandbox_name`.** Keying by durable `sandbox_name` would carry credentials across stop/resume and `Sandbox.fork()`, breaking SCB v0.1 §7.4.

---

## 9. Implementation Status and Pre-Stage-3 Verification

Reference implementation and conformance verification are now complete across both packages:

- **`@scb/core` ([`evaluate.ts`](../packages/scb-core/src/evaluate.ts)):** Pure transport-neutral `evaluateScbHttpRequest`, `canonicalizeRequestPath`, `evaluateEndpointRules`, `matchPathGlob`, `rfc3986PercentEncode`, and `validateScbInPlaceRefresh`, verified against all 22 `conformance/v0.1/SCB-01.json`–`SCB-22.json` fixtures (`SCB-01`–`SCB-19` and `SCB-22` executed end-to-end; `SCB-20`/`SCB-21` failing closed with `scb_unsupported`).
- **`@scb/vercel-sandbox-adapter` ([`forward.ts`](../packages/vercel-sandbox-adapter/src/forward.ts), [`binder.ts`](../packages/vercel-sandbox-adapter/src/binder.ts)):** Secret-free `forwardURL` compiler `lowerScbGrantsToForwardPolicy` and `ScbSessionBinder` implementation `createForwardedScbBinder`.
- **`@scb/vercel-sandbox-adapter/proxy` ([`src/proxy/`](../packages/vercel-sandbox-adapter/src/proxy/)):** Zero-dependency RS256 OIDC JWKS verifier (`createSandboxOidcVerifier`), Node primary handler (`createVercelSandboxNodeHandler`) with DNS-pinned private-IP SSRF blocking and HTTP/1.1 keep-alive streaming, opt-in Web Fetch adapter (`createVercelSandboxFetchHandler`), `createInMemorySessionGrantStore`, and AAD-bound AES-256-GCM session sealing (`sealSessionState` / `openSessionState`).

Before advancing to **Stage 3 (Implemented, in Reconciliation)**:

1. **Re-verify Probe #4 on future `@vercel/sandbox` releases:** Re-run Probe #4 once the next `@vercel/sandbox` release ships to confirm `claims.sandbox_id` freshness on `resume`/`fork`, `Vercel-Forwarded-Path` / `req.rawHeaders` fidelity, and whether `NetworkPolicy` introduces session-ephemeral rules (updating RFC 0001's `SCB-7.4` table if so).
2. **Production dogfooding:** Exercise `createVercelSandboxNodeHandler` and `createVercelSandboxFetchHandler` behind a real Vercel Sandbox `forwardURL` deployment with an encrypted KV/Redis `ScbSessionGrantStore`.
3. **Future internal optimization (not a blocker):** If `@vercel/sandbox/proxy`'s `defineSandboxProxy` later exposes raw `Vercel-Forwarded-Path` and raw multi-value headers before Fetch normalization, `@scb/vercel-sandbox-adapter/proxy` can adopt it internally for OIDC verification without changing any public SCB handler API.
