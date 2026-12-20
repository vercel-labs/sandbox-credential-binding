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

  it("rewrites code-labeled relative links and escapes prose braces/tags outside code", () => {
    const out = transformBodyForMdx(
      [
        "See [`packages/vercel-sandbox-adapter/`](../packages/vercel-sandbox-adapter/) and [RFC 0001](./0001-vercel-sandbox-lowering.md#sec).",
        "Raw {foo} and <Tag> vs `{kept}` and ``{also_kept}``.",
        "```ts",
        "const x: Record<string, unknown> = { a: 1 };",
        "```",
      ].join("\n"),
    );

    assert.match(
      out,
      /\[`packages\/vercel-sandbox-adapter\/`\]\(https:\/\/github\.com\/vercel-labs\/sandbox-credential-binding\/tree\/main\/packages\/vercel-sandbox-adapter\)/,
    );
    assert.match(out, /\[RFC 0001\]\(\/docs\/rfcs\/0001-vercel-sandbox-lowering#sec\)/);
    assert.match(out, /Raw \\\{foo\\\} and &lt;Tag> vs `\{kept\}` and ``\{also_kept\}``\./);
    assert.match(out, /const x: Record<string, unknown> = \{ a: 1 \};/);
  });
});
