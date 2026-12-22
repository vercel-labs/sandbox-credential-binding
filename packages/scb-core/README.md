# `@scb/core`

Zero-dependency TypeScript core library for Sandbox Credential Binding (SCB)
v0.1. Provides canonical types, strict secret-free grant and batch validation,
the transport-neutral HTTP request evaluator (`evaluateScbHttpRequest`), the
runtime-agnostic `ScbSessionBinder` interface and `renderScbGuestArtifacts`
helper, CSPRNG placeholder minting, capability calculation, and host-pattern /
path-glob utilities aligned with [`schema/v0.1/`](../../schema/v0.1/) and
[`conformance/v0.1/`](../../conformance/v0.1/).

## Exports

- `validateScbGrant(grant, options)` and `validateScbGrantBatch(grants, options)`
- `evaluateScbHttpRequest(request, sessionState, options)`, `evaluateEndpointRules(...)`, `canonicalizeRequestPath(...)`, `matchPathGlob(...)`, `rfc3986PercentEncode(...)`
- `validateScbInPlaceRefresh(...)` and `validateScbOwnerReplace(...)`
- `ScbSessionBinder`, `ScbSubstrateKind`, `ScbSessionKey`, and `renderScbGuestArtifacts(grants, nowMs?)`
- `mintScbPlaceholder(prefix?)`, `DEFAULT_PLACEHOLDER_PREFIX`, and `SCB_ERROR_CODES`
- `computeRequiredCapabilities(grant)`, `sortCapabilities(caps)`, and `DEFAULT_EVALUATOR_CAPABILITIES`
- `compilePathGlobToRe2(glob)`, `isValidPathGlob(glob)`, `escapeRe2(literal)`
- `isValidHostPattern(host)`, `hostMatchesPattern(host, pattern)`, `hostPatternCovers(outer, inner)`, `hostsOverlap(a, b)`
- `isValidPlaceholderValue(value, expectedPrefix)`, `isValidRfc3339Timestamp(value)`, `isValidGuestFilePath(path)`, `canonicalizeGuestFilePath(path)`, `isHeaderBasedPlacement(placement)`
- Full TypeScript definitions for SCB v0.1 Profiles, Grants, Placements, Evaluator Decisions, Session Binders, and admission diagnostics

## Build & Testing

Requires Node.js 24+ (zero runtime dependencies):

```bash
node --test test/*.test.ts
```

Build publishable `.js` and `.d.ts` artifacts into `dist/`:

```bash
../../site/node_modules/.bin/tsc -p tsconfig.build.json
```
