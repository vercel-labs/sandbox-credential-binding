# `@scb/vercel-sandbox-adapter`

Zero-dependency TypeScript compiler that validates SCB v0.1 Resolved Proxy
Grants and lowers supported grants to `@vercel/sandbox@5.1.0` `NetworkPolicy`
objects, alongside secret-free guest environment variables, rendered guest
files, expiry reconciliation hints, and explicit degradation diagnostics.

See [`rfcs/0001-vercel-sandbox-lowering.md`](../../rfcs/0001-vercel-sandbox-lowering.md)
for the two-tier Vercel Sandbox model (`NetworkPolicy` lowering vs.
`forwardURL` + `defineSandboxProxy` polyfill), live `@vercel/sandbox@5.1.0`
probe findings, and conformance breakdown across `SCB-01` through `SCB-21`.

## Exports

- `lowerScbGrantsToNetworkPolicy(grants, options)`
- `validateScbGrant(grant, options)`
- `mintScbPlaceholder(prefix?)` and `DEFAULT_PLACEHOLDER_PREFIX`
- `compilePathGlobToRe2(glob)`
- `hostsOverlap(a, b)`, `hostMatchesPattern(host, pattern)`, `hostPatternCovers(outer, inner)`
- Full TypeScript definitions for SCB v0.1 grants, `LowerTombstone`, and `@vercel/sandbox@5.1.0` `NetworkPolicy`

## Usage

```ts
import {
  lowerScbGrantsToNetworkPolicy,
  mintScbPlaceholder,
} from "./src/index.ts";

// Mint placeholders on the host before constructing Resolved Proxy Grants
const placeholder = mintScbPlaceholder();

const result = lowerScbGrantsToNetworkPolicy([grant], {
  placeholderStrategy: "match-headers", // default is "fail-closed"
  basePolicy: "allow-all",
  // Optional: emit 403 scb_grant_expired / scb_grant_revoked for already-zeroized grants
  tombstones: [],
});

if (!result.ok) {
  throw new Error(`${result.error}: ${result.reasons.join("; ")}`);
}

// Pass result.networkPolicy to Sandbox.create({ networkPolicy }) or
// sandbox.update({ networkPolicy: result.networkPolicy }), export
// result.guestEnv and result.guestFiles into the sandbox, inspect
// result.degradations, and schedule re-lowering around result.nextExpiryMs.
```

## Testing

Requires Node.js 24+ (zero runtime dependencies):

```bash
node --test test/*.test.mjs
```
