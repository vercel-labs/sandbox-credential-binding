# `@scb/vercel-sandbox-adapter`

Zero-dependency TypeScript adapter implementing [RFC 0002](../../rfcs/0002-vercel-sandbox-forward-proxy.md) for Vercel Sandbox (`@vercel/sandbox@5.1.0`):

- **Secret-free `forwardURL` policy compiler** (`lowerScbGrantsToForwardPolicy`) that compiles SCB v0.1 Resolved Proxy Grants into a secret-free `NetworkPolicy` pointing bound hosts at your egress proxy, plus placeholder-only `guestEnv` and `guestFiles`.
- **`ScbSessionBinder` implementation** (`createForwardedScbBinder`) with `substrate: "forwarded"`, exposing the same session lifecycle contract (`prepare`, `replaceGrants`, `refreshGrant`, `revokeGrant`, `unbindSession`) used by native local substrates like `guest-sandbox`.
- **Session-scoped OIDC egress proxy** (`@scb/vercel-sandbox-adapter/proxy`) verifying `Vercel-Sandbox-Oidc-Token` with zero external runtime dependencies, enforcing `SCB-01`–`SCB-19` on live HTTP/1.1 keep-alive connections (Node primary handler + opt-in Web Fetch handler), and providing AES-256-GCM AAD-bound session state sealing for KV/Redis stores.

> Static Tier 1 `NetworkPolicy` lowering ([RFC 0001](../../rfcs/0001-vercel-sandbox-lowering.md)) was withdrawn and removed so development and production run exclusively on full-conformance `scb.core` substrates with zero dev → prod security cliff.

## Exports

### `@scb/vercel-sandbox-adapter` (runtime-agnostic root)

- `createForwardedScbBinder(options)`
- `lowerScbGrantsToForwardPolicy(grants, options)`
- Re-exports [`@scb/core`](../scb-core/README.md) (`ScbSessionBinder`, `validateScbGrant`, `validateScbGrantBatch`, `evaluateScbHttpRequest`, `mintScbPlaceholder`, `renderScbGuestArtifacts`, path/host utilities, and all SCB v0.1 types)
- `@vercel/sandbox@5.1.0` `NetworkPolicy`, `ForwardedNetworkConfig`, and `ScbSessionGrantStore` / `ScbMutableSessionGrantStore` TypeScript definitions

### `@scb/vercel-sandbox-adapter/proxy` (Node.js 24+ runtime)

- `createVercelSandboxNodeHandler(options)` — primary full-conformance `IncomingMessage` / `ServerResponse` handler (`SCB-01`–`SCB-19`, raw `req.rawHeaders`, raw `Vercel-Forwarded-Path`, DNS-pinned SSRF protection, optional `authorizeMatchedRequest` L7 policy hook)
- `createVercelSandboxFetchHandler(options)` — opt-in Web Fetch `(Request) => Promise<Response>` handler for Next.js App Router / Vercel Functions (supports `authorizeMatchedRequest`)
- `createSandboxOidcVerifier(options)` — zero-dependency RS256 JWKS verifier for `Vercel-Sandbox-Oidc-Token`
- `createInMemorySessionGrantStore()` — in-memory `ScbMutableSessionGrantStore` enforcing §7.2 refresh/revocation invariants and permanent placeholder tombstones
- `sealSessionState` / `openSessionState` / `formatSessionKey` — AES-256-GCM AAD-bound session sealing for external KV/Redis stores
- `createNodeHttpsUpstreamTransport` / `isBlockedUpstreamIp` / `UpstreamSsrfBlockedError`

## Usage

```ts
import { Sandbox } from "@vercel/sandbox";
import { createForwardedScbBinder } from "@scb/vercel-sandbox-adapter";
import { createInMemorySessionGrantStore } from "@scb/vercel-sandbox-adapter/proxy";

const grantStore = createInMemorySessionGrantStore();

const binder = createForwardedScbBinder({
  forwardURL: "https://scb-proxy.example.com/v1/egress",
  basePolicy: "allow-all",
  teamId: process.env.VERCEL_TEAM_ID,
  projectId: process.env.VERCEL_PROJECT_ID,
  grantStore,
});

// 1. Compile secret-free NetworkPolicy + placeholder-only guest env/files
const prepared = await binder.prepare(grants);
if (!prepared.ok) {
  throw new Error(`${prepared.error}: ${prepared.reasons.join("; ")}`);
}

// 2. Create the sandbox (NetworkPolicy contains zero secret bytes)
const sandbox = await Sandbox.create({
  networkPolicy: prepared.networkConfig.networkPolicy,
});

// 3. Bind active grants to the ephemeral runtime session ID
const session = { sessionId: sandbox.currentSession().sessionId };
await binder.replaceGrants(session, grants);

// 4. Rotate or revoke live without calling sandbox.update({ networkPolicy })
await binder.refreshGrant(session, rotatedGrant);
await binder.revokeGrant(session, rotatedGrant.grant_id);
```

## Building & Testing

Requires Node.js 24+ (zero runtime dependencies):

```bash
npm run build
npm run typecheck
node --test test/*.test.ts
```
