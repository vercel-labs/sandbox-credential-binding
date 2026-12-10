# `@scb/core`

Zero-dependency TypeScript core library for Sandbox Credential Binding (SCB)
v0.1. Provides canonical types, strict secret-free grant and batch validation,
CSPRNG placeholder minting, capability calculation, and host-pattern / path-glob
utilities aligned with [`schema/v0.1/`](../../schema/v0.1/) and
[`conformance/v0.1/admission/cases.json`](../../conformance/v0.1/admission/cases.json).

## Exports

- `validateScbGrant(grant, options)`
- `validateScbGrantBatch(grants, options)`
- `mintScbPlaceholder(prefix?)` and `DEFAULT_PLACEHOLDER_PREFIX`
- `computeRequiredCapabilities(grant)` and `sortCapabilities(caps)`
- `compilePathGlobToRe2(glob)`, `isValidPathGlob(glob)`, `escapeRe2(literal)`
- `isValidHostPattern(host)`, `hostMatchesPattern(host, pattern)`, `hostPatternCovers(outer, inner)`, `hostsOverlap(a, b)`
- `isValidPlaceholderValue(value, expectedPrefix)`, `isValidRfc3339Timestamp(value)`, `isValidGuestFilePath(path)`, `isHeaderBasedPlacement(placement)`
- Full TypeScript definitions for SCB v0.1 Profiles, Grants, Placements, and admission diagnostics

## Testing

Requires Node.js 24+ (zero runtime dependencies):

```bash
node --test test/*.test.mjs
```
