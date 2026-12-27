# `sandbox-credential-binding`

Zero-dependency TypeScript implementation of **Sandbox Credential Binding (SCB) v0.1** — binding authenticated HTTP access to sandboxes without placing real secrets inside them.

- **Zero external runtime dependencies** (standard ESM + TypeScript declarations)
- **Provider-agnostic core** (`sandbox-credential-binding`)
- **Vercel Sandbox RFC 0002 `forwardURL` compiler & `ScbSessionBinder`** (`sandbox-credential-binding/vercel-sandbox`)
- **Session-scoped OIDC egress proxy & pluggable L7 policy hook** (`sandbox-credential-binding/vercel-sandbox/proxy`)

See the [SCB v0.1 Specification](https://sandbox-credential-binding.labs.vercel.dev) and [repository](https://github.com/vercel-labs/sandbox-credential-binding) for full protocol and conformance details (`SCB-01`–`SCB-22`).

## Installation

```bash
pnpm add sandbox-credential-binding
```

Requires Node.js 24+ for the `./vercel-sandbox/proxy` Node runtime entrypoint. The root (`.`) and `./vercel-sandbox` subpaths are runtime-agnostic.

## Subpath Exports

### `sandbox-credential-binding` (Core)

Pure, runtime-agnostic SCB v0.1 primitives:

- `validateScbGrant`, `validateScbGrantBatch`
- `evaluateScbHttpRequest`, `evaluateEndpointRules`, `canonicalizeRequestPath`, `matchPathGlob`, `rfc3986PercentEncode`
- `validateScbInPlaceRefresh`, `validateScbOwnerReplace`
- `renderScbGuestArtifacts`, `mintScbPlaceholder`, `DEFAULT_PLACEHOLDER_PREFIX`, `SCB_ERROR_CODES`
- `computeRequiredCapabilities`, `sortCapabilities`, `DEFAULT_EVALUATOR_CAPABILITIES`
- `compilePathGlobToRe2`, `isValidPathGlob`, `escapeRe2`, `isValidHostPattern`, `hostMatchesPattern`, `hostPatternCovers`, `hostsOverlap`
- Full TypeScript definitions (`ScbGrant`, `ScbProfile`, `ScbSessionBinder`, `ScbHttpEvalDecision`, etc.)

### `sandbox-credential-binding/vercel-sandbox` (Adapter)

Secret-free `forwardURL` policy compiler and `ScbSessionBinder` implementation for `@vercel/sandbox@5.1.0` (RFC 0002):

- `lowerScbGrantsToForwardPolicy(grants, options)`
- `createForwardedScbBinder(options)`
- Re-exports core SCB utilities and `@vercel/sandbox` `NetworkPolicy` structural types

### `sandbox-credential-binding/vercel-sandbox/proxy` (Egress Proxy)

Zero-dependency OIDC-authenticated egress proxy enforcing `SCB-01`–`SCB-19` and `SCB-22` (`scb.companion`):

- `createVercelSandboxNodeHandler(options)` — primary full-conformance `IncomingMessage` / `ServerResponse` handler (raw `req.rawHeaders`, raw `Vercel-Forwarded-Path`, DNS-pinned SSRF protection, optional `tenantMode: "grant-store"` for multi-tenant customer teams, and secret-free `onRequestComplete` telemetry)
- `createVercelSandboxFetchHandler(options)` — opt-in Web Fetch `(Request) => Promise<Response>` handler (supports the same `tenantMode`, `authorizeMatchedRequest`, and `onRequestComplete` options)
- `createSandboxOidcVerifier(options)` — zero-dependency RS256 JWKS verifier for `Vercel-Sandbox-Oidc-Token` with bounded LRU JWKS caching (`maxJwksCacheEntries`)
- `createInMemorySessionGrantStore()` — in-memory `ScbMutableSessionGrantStore` enforcing §7.2/§7.3 invariants and permanent tombstones
- `sealSessionState`, `openSessionState`, `formatSessionKey` — AES-256-GCM AAD-bound session sealing for external KV/Redis stores
- `createNodeHttpsUpstreamTransport`, `isBlockedUpstreamIp`, `UpstreamSsrfBlockedError`

## Quickstart

```ts
import { createForwardedScbBinder } from "sandbox-credential-binding/vercel-sandbox";
import {
  createInMemorySessionGrantStore,
  createVercelSandboxNodeHandler,
} from "sandbox-credential-binding/vercel-sandbox/proxy";

const grantStore = createInMemorySessionGrantStore();

const binder = createForwardedScbBinder({
  forwardURL: "https://scb-proxy.example.com/v1/egress",
  basePolicy: "allow-all",
  teamId: process.env.VERCEL_TEAM_ID,
  projectId: process.env.VERCEL_PROJECT_ID,
  grantStore,
});

const proxyHandler = createVercelSandboxNodeHandler({
  forwardURL: "https://scb-proxy.example.com/v1/egress",
  allowedTeamIds: [process.env.VERCEL_TEAM_ID!],
  grantStore,
  // Optional provider-agnostic L7 caveat hook for matched credential requests:
  authorizeMatchedRequest: async (ctx) => {
    if (ctx.method === "DELETE" && ctx.canonicalPath.startsWith("/v1/protected/")) {
      return {
        allow: false,
        status: 403,
        code: "policy_action_denied",
        message: "destructive operation blocked by policy",
      };
    }
    return { allow: true };
  },
});
```

## License

MIT
