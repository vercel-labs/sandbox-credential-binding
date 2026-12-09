# `@scb/vercel-sandbox-adapter`

Zero-dependency TypeScript adapter that validates SCB v0.1 Resolved Proxy Grants
and lowers them to `@vercel/sandbox` `NetworkPolicy` objects (structural parity
with `@vercel/sandbox@5.1.0`), alongside secret-free guest environment variables,
rendered guest files, expiry timers, and explicit degradation diagnostics.

See [`rfcs/0001-vercel-sandbox-lowering.md`](../../rfcs/0001-vercel-sandbox-lowering.md)
for the target matrix, rule ordering semantics, and conformance breakdown across
`SCB-01` through `SCB-21`.

## Exports

- `lowerScbGrantsToNetworkPolicy(grants, options)`
- `validateScbGrant(grant, options)`
- `compilePathGlobToRe2(glob)`
- `hostsOverlap(a, b)`
- Full TypeScript definitions for SCB v0.1 grants and `@vercel/sandbox@5.1.0` `NetworkPolicy`

## Usage

```ts
import { lowerScbGrantsToNetworkPolicy } from "./src/index.ts";

const result = lowerScbGrantsToNetworkPolicy([grant], {
  target: "vercel-sandbox-v5",
  placeholderStrategy: "match-headers",
  basePolicy: "allow-all",
});

if (!result.ok) {
  throw new Error(`${result.error}: ${result.reasons.join("; ")}`);
}

// Pass result.networkPolicy to Sandbox.create({ networkPolicy }) or
// sandbox.update({ networkPolicy: result.networkPolicy }), export
// result.guestEnv and result.guestFiles into the sandbox, and schedule
// re-lowering on result.timers.
```

## Testing

Requires Node.js 24+ (zero runtime dependencies):

```bash
node --test test/*.test.mjs
```
