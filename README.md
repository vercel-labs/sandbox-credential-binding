# Sandbox Credential Binding (SCB)

**Status:** Draft Specification (`v0.1`) · MIT · [Documentation](https://sandbox-credential-binding.labs.vercel.dev)

A minimal, standards-based specification and conformance suite for binding
authenticated HTTP access to sandboxes without placing real secrets inside
them.

## Position in the standards stack

SCB is designed to sit between the identity and transport standards you already
use:

| Layer | Existing Standards |
| --- | --- |
| **Upstream identity & token minting** | OAuth 2.0 (RFC 6749), Device Flow (RFC 8628), Token Exchange (RFC 8693), OIDC, SPIFFE / IETF WIMSE, DPoP (RFC 9449) |
| **Wire transport & auth slots** | TLS 1.3 & SNI (RFC 8446 / 6066), HTTP & `CONNECT` (RFC 9110), HTTP/2 (RFC 9113), URI Syntax (RFC 3986), Bearer (RFC 6750), Basic (RFC 7617) |
| **SCB v0.1 (binding layer)** | Zero-secret **Profile** & **Grant** JSON model, egress-proxy substitution & confused-deputy rules, and 22 conformance vectors (`SCB-01`–`SCB-19` & `SCB-22` end-to-end; `SCB-20`–`SCB-21` v0.1 admission stubs) |

## Repository layout

- [`spec/sandbox-credential-binding-v0.1.md`](spec/sandbox-credential-binding-v0.1.md) — Normative SCB v0.1 draft specification.
- [`spec/asec-v0.1.md`](spec/asec-v0.1.md) — Companion Agent Shell Execution Contract (ASEC) v0.1 draft specification.
- [`schema/v0.1/`](schema/v0.1/) — Canonical JSON Schema (Draft 2020-12) definitions for Profiles, Authoring Grants, and Resolved Proxy Grants.
- [`rfcs/`](rfcs/) — Design RFCs (including [RFC 0002: Session-Scoped `forwardURL` Proxy for Vercel Sandbox](rfcs/0002-vercel-sandbox-forward-proxy.md) and the withdrawn [RFC 0001](rfcs/0001-vercel-sandbox-lowering.md)).
- [`conformance/v0.1/`](conformance/v0.1/) — Declarative JSON conformance vectors (`SCB-01.json`–`SCB-22.json`) and admission validation corpus (`admission/cases.json`).
- [`packages/scb-core/`](packages/scb-core/) — Zero-dependency TypeScript core types, strict validator, HTTP request evaluator, `ScbSessionBinder` interface, placeholder minter, and glob/host utilities.
- [`packages/vercel-sandbox-adapter/`](packages/vercel-sandbox-adapter/) — Zero-dependency TypeScript RFC 0002 adapter for `@vercel/sandbox@5.1.0`: secret-free `forwardURL` compiler, `createForwardedScbBinder`, and session-scoped OIDC egress proxy (`@scb/vercel-sandbox-adapter/proxy`).
- [`packages/sandbox-credential-binding/`](packages/sandbox-credential-binding/) — Unified, publishable zero-dependency npm package (`sandbox-credential-binding`) exporting `.`, `./vercel-sandbox`, and `./vercel-sandbox/proxy`.
- [`site/`](site/) — Documentation website (Next.js + Geistdocs/Fumadocs).
- [`locald.toml`](locald.toml) — Optional local dev preview configuration (`https://scb.localhost`).

## Local documentation preview

```bash
cd site
pnpm install
pnpm dev
```
