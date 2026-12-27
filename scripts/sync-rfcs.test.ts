import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  parseRfcContent,
  renderIndexMdx,
  transformBodyForMdx,
} from "./sync-rfcs.ts";

describe("sync-rfcs", () => {
  it("safely serializes JSX-hostile characters in RFC index cards", () => {
    const rfc = parseRfcContent(
      "0099-inline-object.md",
      [
        "# RFC 0099: Inline Objects & <Generics>",
        "",
        "- **Status:** Stage 1 (Proposal with {braces} & <tag>)",
        "- **Date:** 2026-12-20",
        "",
        "---",
        "",
        "## 1. Summary",
        "",
        "Passing `{ allow: { host: true } }` and `<Grant>` into `NetworkPolicy` must not break MDX.",
      ].join("\n"),
    );

    const indexMdx = renderIndexMdx([rfc]);
    assert.match(
      indexMdx,
      /\{"Passing \{ allow: \{ host: true \} \} and <Grant> into NetworkPolicy must not break MDX\."\}/,
    );
    assert.match(
      indexMdx,
      /\{"Stage 1 · Proposal with \{braces\} & <tag> · 2026-12-20"\}/,
    );
  });

  it("rewrites code-labeled relative links, auto-links SCB-NN vectors, and escapes prose braces/tags", () => {
    const out = transformBodyForMdx(
      [
        "## 1. Checking `SCB-02` in headings",
        "See [`packages/vercel-sandbox-adapter/`](../packages/vercel-sandbox-adapter/) and [RFC 0001](./0001-vercel-sandbox-lowering.md#sec).",
        "Conformance vectors `SCB-02`, `SCB-16`, and `SCB-22` link, while already-linked [`SCB-10`](/docs/conformance#SCB-10) stays single-linked.",
        "Raw {foo} and <Tag> vs `{kept}` and ``{also_kept}``.",
        "```ts",
        "const x: Record<string, unknown> = { a: 1 };",
        "```",
      ].join("\n"),
    );

    assert.match(out, /^## 1\. Checking `SCB-02` in headings/m);
    assert.match(
      out,
      /\[`packages\/vercel-sandbox-adapter\/`\]\(https:\/\/github\.com\/vercel-labs\/sandbox-credential-binding\/tree\/main\/packages\/vercel-sandbox-adapter\)/,
    );
    assert.match(out, /\[RFC 0001\]\(\/docs\/rfcs\/0001-vercel-sandbox-lowering#sec\)/);
    assert.match(
      out,
      /\[`SCB-02`\]\(\/docs\/conformance#SCB-02\), \[`SCB-16`\]\(\/docs\/conformance#SCB-16\), and \[`SCB-22`\]\(\/docs\/conformance#SCB-22\)/,
    );
    assert.match(out, /already-linked \[`SCB-10`\]\(\/docs\/conformance#SCB-10\)/);
    assert.match(out, /Raw \\\{foo\\\} and &lt;Tag> vs `\{kept\}` and ``\{also_kept\}``\./);
    assert.match(out, /const x: Record<string, unknown> = \{ a: 1 \};/);
  });

  it("derives concise sidebar navTitles for long RFC titles", () => {
    const rfc1 = parseRfcContent(
      "0001-vercel-sandbox-lowering.md",
      "# RFC 0001: Lowering SCB v0.1 Grants to Vercel Sandbox `NetworkPolicy`\n\n## 1. Problem\n\nSummary.",
    );
    const rfc2 = parseRfcContent(
      "0002-vercel-sandbox-forward-proxy.md",
      "# RFC 0002: Session-Scoped `forwardURL` Proxy for Vercel Sandbox (Tier 2 `scb.core`)\n\n## 1. Summary\n\nSummary.",
    );

    assert.equal(rfc1.navTitle, "RFC 0001: Sandbox Lowering");
    assert.equal(rfc2.navTitle, "RFC 0002: Sandbox Forward Proxy");
  });
});
