#!/usr/bin/env node
/**
 * Syncs canonical Markdown RFCs from rfcs/ into Fumadocs MDX pages under
 * site/content/docs/rfcs/ so rfcs/*.md stays the single source of truth.
 *
 * Usage:
 *   node scripts/sync-rfcs.ts          # regenerate site/content/docs/rfcs/*
 *   node scripts/sync-rfcs.ts --check  # exit 1 if generated files are stale
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface RfcMetaSegment {
  text: string;
  code?: boolean;
  href?: string;
}

export interface RfcMetaField {
  label: string;
  segments: RfcMetaSegment[];
}

export interface ParsedRfc {
  filename: string;
  slug: string;
  number: string;
  title: string;
  shortTitle: string;
  description: string;
  date: string;
  stageNumber?: number;
  stageLabel: string;
  statusRaw: string;
  fields: RfcMetaField[];
  sourceUrl: string;
  sourceLabel: string;
  mdxBody: string;
}

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const REPO_ROOT = path.resolve(path.dirname(SCRIPT_PATH), "..");
const RFCS_DIR = path.join(REPO_ROOT, "rfcs");
const OUT_DIR = path.join(REPO_ROOT, "site", "content", "docs", "rfcs");
const REPO_WEB = "https://github.com/vercel-labs/sandbox-credential-binding";

export function stripInlineMarkdown(text: string): string {
  return text
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/\*([^*]+)\*/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
}

export function rewriteHref(href: string): string {
  if (/^(https?:|mailto:|#)/i.test(href)) return href;

  // Cross-RFC link: ./0001-vercel-sandbox-lowering.md or ./0001-...md#section
  const rfcMatch = href.match(/^(?:\.\/)?(\d{4}-[^/#?]+)\.md(#.*)?$/);
  if (rfcMatch?.[1]) {
    return `/docs/rfcs/${rfcMatch[1]}${rfcMatch[2] ?? ""}`;
  }

  // Relative repo path from rfcs/: ../packages/..., ../conformance/..., ../schema/...
  if (href.startsWith("../")) {
    const [rawPath = "", hash] = href.slice(3).split("#");
    const isDir = rawPath.endsWith("/");
    const cleanPath = rawPath.replace(/\/$/, "");
    const kind = isDir ? "tree" : "blob";
    return `${REPO_WEB}/${kind}/main/${cleanPath}${hash ? `#${hash}` : ""}`;
  }

  return href;
}

/**
 * Parse a metadata value string containing markdown links and inline code spans
 * into structured RfcMetaSegment[] objects for <RfcHeader />.
 */
export function parseMetaSegments(raw: string): RfcMetaSegment[] {
  const segments: RfcMetaSegment[] = [];
  const tokenRe = /\[([^\]]+)\]\(([^)]+)\)|`([^`]+)`/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = tokenRe.exec(raw)) !== null) {
    if (match.index > lastIndex) {
      segments.push({ text: raw.slice(lastIndex, match.index) });
    }
    if (match[1] !== undefined && match[2] !== undefined) {
      const label = match[1];
      const href = rewriteHref(match[2]);
      const codeMatch = label.match(/^`(.+)`$/);
      if (codeMatch?.[1] !== undefined) {
        segments.push({ text: codeMatch[1], code: true, href });
      } else {
        segments.push({ text: stripInlineMarkdown(label), href });
      }
    } else if (match[3] !== undefined) {
      segments.push({ text: match[3], code: true });
    }
    lastIndex = tokenRe.lastIndex;
  }

  if (lastIndex < raw.length) {
    segments.push({ text: raw.slice(lastIndex) });
  }

  return segments.filter((s) => s.text.length > 0);
}

function escapePlainMdxText(text: string): string {
  return text
    .replace(/<([A-Za-z/])/g, "&lt;$1")
    .replace(/\{/g, "\\{")
    .replace(/\}/g, "\\}");
}

/**
 * Transform a non-code line of Markdown so links point to site/GitHub URLs
 * and bare JSX-like angle brackets or braces outside inline code cannot break MDX.
 */
export function transformMarkdownLine(line: string): string {
  const tokenRe = /\[((?:``[^`]+``|`[^`]+`|[^\]])+)\]\(([^)]+)\)|(``[^`]+``|`[^`]+`)/g;
  let out = "";
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = tokenRe.exec(line)) !== null) {
    if (match.index > lastIndex) {
      out += escapePlainMdxText(line.slice(lastIndex, match.index));
    }

    if (match[1] !== undefined && match[2] !== undefined) {
      const label = match[1];
      const href = rewriteHref(match[2]);
      // Escape any non-code braces/angles inside the link label while keeping inline code intact
      const safeLabel = label
        .split(/(``[^`]+``|`[^`]+`)/g)
        .map((part, idx) => (idx % 2 === 1 ? part : escapePlainMdxText(part)))
        .join("");
      out += `[${safeLabel}](${href})`;
    } else if (match[3] !== undefined) {
      out += match[3];
    }

    lastIndex = tokenRe.lastIndex;
  }

  if (lastIndex < line.length) {
    out += escapePlainMdxText(line.slice(lastIndex));
  }

  return out;
}

export function transformBodyForMdx(body: string): string {
  const lines = body.split("\n");
  const out: string[] = [];
  let inFence = false;
  let fenceMarker = "";

  for (const line of lines) {
    const fenceMatch = line.match(/^(\s*)(`{3,}|~{3,})/);
    if (fenceMatch?.[2]) {
      const marker = fenceMatch[2][0] ?? "";
      if (!inFence) {
        inFence = true;
        fenceMarker = marker;
      } else if (marker === fenceMarker) {
        inFence = false;
        fenceMarker = "";
      }
      out.push(line);
      continue;
    }

    if (inFence) {
      out.push(line);
    } else {
      out.push(transformMarkdownLine(line));
    }
  }

  return out.join("\n").trim();
}

export function extractDescription(body: string): string {
  const lines = body.split("\n");
  const paragraphs: string[] = [];
  let current: string[] = [];
  let inFence = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (/^(`{3,}|~{3,})/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    if (
      !line ||
      line.startsWith("#") ||
      line === "---" ||
      line.startsWith("|") ||
      line.startsWith("- ") ||
      /^\d+\.\s/.test(line)
    ) {
      if (current.length > 0) {
        paragraphs.push(current.join(" "));
        current = [];
      }
      continue;
    }
    current.push(line);
  }
  if (current.length > 0) paragraphs.push(current.join(" "));

  const first = stripInlineMarkdown(paragraphs[0] ?? "");
  // Keep description crisp without mid-sentence truncation when the opening sentence fits cleanly
  if (first.length <= 280) return first;
  const firstSentence = first.match(/^.+?\.(?:\s|$)/);
  if (
    firstSentence?.[0] &&
    firstSentence[0].trim().length >= 80 &&
    firstSentence[0].trim().length <= 280
  ) {
    return firstSentence[0].trim();
  }
  return `${first.slice(0, 277).replace(/\s+\S*$/, "")}...`;
}

export function parseRfcContent(filename: string, rawInput: string): ParsedRfc {
  const slug = filename.replace(/\.md$/, "");
  const numMatch = slug.match(/^(\d{4})-/);
  if (!numMatch?.[1]) throw new Error(`Unexpected RFC filename: ${filename}`);
  const number = numMatch[1];

  const raw = rawInput.replace(/\r\n/g, "\n");
  const lines = raw.split("\n");

  const headingIdx = lines.findIndex((l) => /^#\s+/.test(l));
  if (headingIdx === -1) throw new Error(`Missing H1 title in ${filename}`);

  const rawTitle = (lines[headingIdx] ?? "").replace(/^#\s+/, "").trim();
  const title = stripInlineMarkdown(rawTitle);
  const shortTitle = title.replace(/^RFC\s+\d{4}:\s*/, "");

  // Collect metadata bullet block before the first `---`
  const metaLines: string[] = [];
  let bodyStartIdx = headingIdx + 1;
  for (let i = headingIdx + 1; i < lines.length; i++) {
    const trimmed = (lines[i] ?? "").trim();
    if (trimmed === "---") {
      bodyStartIdx = i + 1;
      break;
    }
    if (trimmed.startsWith("## ")) {
      bodyStartIdx = i;
      break;
    }
    if (trimmed.startsWith("- **")) {
      metaLines.push(trimmed);
    }
  }

  let statusRaw = "Draft";
  let date = "";
  const fields: RfcMetaField[] = [];

  for (const mLine of metaLines) {
    const m = mLine.match(/^-\s+\*\*([^:*]+):\*\*\s*(.+)$/);
    if (!m?.[1] || !m[2]) continue;
    const label = m[1].trim();
    const value = m[2].trim();
    if (label.toLowerCase() === "status") {
      statusRaw = stripInlineMarkdown(value);
      continue;
    }
    if (label.toLowerCase() === "date") {
      date = stripInlineMarkdown(value);
    }
    fields.push({
      label,
      segments: parseMetaSegments(value),
    });
  }

  const stageMatch = statusRaw.match(/Stage\s+(\d+)\s*\(([^)]+)\)/i);
  const stageNumber = stageMatch?.[1] ? Number(stageMatch[1]) : undefined;
  const stageLabel =
    stageMatch?.[1] && stageMatch[2]
      ? `Stage ${stageMatch[1]} · ${stageMatch[2]}`
      : statusRaw;

  const rawBody = lines.slice(bodyStartIdx).join("\n").trim();
  const description = extractDescription(rawBody);
  const mdxBody = transformBodyForMdx(rawBody);

  return {
    filename,
    slug,
    number,
    title,
    shortTitle,
    description,
    date,
    stageNumber,
    stageLabel,
    statusRaw,
    fields,
    sourceUrl: `${REPO_WEB}/blob/main/rfcs/${filename}`,
    sourceLabel: `rfcs/${filename}`,
    mdxBody,
  };
}

function parseRfcFile(filename: string): ParsedRfc {
  const raw = fs.readFileSync(path.join(RFCS_DIR, filename), "utf8");
  return parseRfcContent(filename, raw);
}

function yamlString(str: string): string {
  return JSON.stringify(str);
}

export function renderRfcMdx(rfc: ParsedRfc): string {
  const headerProps = [
    `  number=${JSON.stringify(rfc.number)}`,
    rfc.stageNumber !== undefined ? `  stageNumber={${rfc.stageNumber}}` : null,
    `  stageLabel=${JSON.stringify(rfc.stageLabel)}`,
    `  sourceUrl=${JSON.stringify(rfc.sourceUrl)}`,
    `  sourceLabel=${JSON.stringify(rfc.sourceLabel)}`,
    `  fields={${JSON.stringify(rfc.fields)}}`,
  ]
    .filter((line): line is string => line !== null)
    .join("\n");

  return [
    "---",
    `title: ${yamlString(rfc.title)}`,
    `description: ${yamlString(rfc.description)}`,
    "---",
    "",
    `{/* Generated from rfcs/${rfc.filename} by scripts/sync-rfcs.ts. Edit the source Markdown file instead. */}`,
    "",
    "<RfcHeader",
    headerProps,
    "/>",
    "",
    rfc.mdxBody,
    "",
  ].join("\n");
}

export function renderIndexMdx(rfcs: readonly ParsedRfc[]): string {
  const cards = rfcs
    .map((rfc) => {
      const cardMeta = [rfc.stageLabel, rfc.date].filter(Boolean).join(" · ");
      return [
        `  <Card title=${JSON.stringify(`RFC ${rfc.number}: ${rfc.shortTitle}`)} href=${JSON.stringify(`/docs/rfcs/${rfc.slug}`)}>`,
        `    <span className="mb-1.5 block font-mono text-xs text-gray-900">{${JSON.stringify(cardMeta)}}</span>`,
        `    {${JSON.stringify(rfc.description)}}`,
        "  </Card>",
      ].join("\n");
    })
    .join("\n");

  return [
    "---",
    'title: "RFCs"',
    'description: "Design proposals for extensions, runtime adapters, and companion mechanisms built around the SCB v0.1 specification."',
    "---",
    "",
    "{/* Generated from rfcs/ by scripts/sync-rfcs.ts. Edit rfcs/*.md instead. */}",
    "",
    "Design proposals for extensions, adapters, and companion mechanisms built around the [SCB v0.1 specification](/docs/spec-v0.1). Canonical Markdown sources live in [`rfcs/`](https://github.com/vercel-labs/sandbox-credential-binding/tree/main/rfcs).",
    "",
    "## Proposals",
    "",
    "<Cards>",
    cards,
    "</Cards>",
    "",
    "## Stages",
    "",
    "| Stage | Label | Meaning |",
    "| --- | --- | --- |",
    "| Stage\u00A00 | Idea | Rough sketch or problem note; not yet a concrete proposal. |",
    "| Stage\u00A01 | Proposal | Problem and proposed direction are framed clearly enough to evaluate. |",
    "| Stage\u00A02 | Draft Design | Detailed design with enough implementation or experimental evidence to harden. |",
    "| Stage\u00A03 | Implemented, in Reconciliation | Shipped and reconciled against live runtime behavior and real users. |",
    "| Stage\u00A04 | Settled | Stable contract backed by operational experience. |",
    "",
  ].join("\n");
}

export function renderMetaJson(rfcs: readonly ParsedRfc[]): string {
  const meta = {
    title: "RFCs",
    defaultOpen: true,
    pages: ["index", ...rfcs.map((r) => r.slug)],
  };
  return `${JSON.stringify(meta, null, 2)}\n`;
}

function main(): void {
  const checkOnly = process.argv.includes("--check");
  const rfcFiles = fs
    .readdirSync(RFCS_DIR)
    .filter((f) => /^\d{4}-.*\.md$/.test(f))
    .sort();

  if (rfcFiles.length === 0) {
    throw new Error(`No RFC files found in ${RFCS_DIR}`);
  }

  const rfcs = rfcFiles.map(parseRfcFile);

  const expectedFiles = new Map<string, string>();
  expectedFiles.set("meta.json", renderMetaJson(rfcs));
  expectedFiles.set("index.mdx", renderIndexMdx(rfcs));
  for (const rfc of rfcs) {
    expectedFiles.set(`${rfc.slug}.mdx`, renderRfcMdx(rfc));
  }

  if (checkOnly) {
    const diffs: string[] = [];
    if (!fs.existsSync(OUT_DIR)) {
      diffs.push(`Missing output directory: ${OUT_DIR}`);
    } else {
      const existing = fs.readdirSync(OUT_DIR).sort();
      for (const file of existing) {
        if (!expectedFiles.has(file)) {
          diffs.push(`Unexpected stale file: site/content/docs/rfcs/${file}`);
        }
      }
      for (const [name, expected] of expectedFiles) {
        const target = path.join(OUT_DIR, name);
        if (!fs.existsSync(target)) {
          diffs.push(`Missing generated file: site/content/docs/rfcs/${name}`);
          continue;
        }
        const actual = fs.readFileSync(target, "utf8");
        if (actual !== expected) {
          diffs.push(`Out-of-date generated file: site/content/docs/rfcs/${name}`);
        }
      }
    }

    if (diffs.length > 0) {
      console.error(
        `RFC site pages are out of sync with rfcs/*.md:\n${diffs.map((d) => `  - ${d}`).join("\n")}`,
      );
      console.error("\nRun `node scripts/sync-rfcs.ts` and commit the updated files.");
      process.exit(1);
    }

    console.log(`Verified ${rfcs.length} RFC page(s) in sync with rfcs/*.md.`);
    return;
  }

  fs.mkdirSync(OUT_DIR, { recursive: true });
  for (const existing of fs.readdirSync(OUT_DIR)) {
    if (!expectedFiles.has(existing)) {
      fs.rmSync(path.join(OUT_DIR, existing));
    }
  }
  for (const [name, content] of expectedFiles) {
    fs.writeFileSync(path.join(OUT_DIR, name), content, "utf8");
  }

  console.log(`Synced ${rfcs.length} RFC page(s) to site/content/docs/rfcs/:`);
  for (const rfc of rfcs) {
    console.log(`  - /docs/rfcs/${rfc.slug} (${rfc.stageLabel})`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === SCRIPT_PATH) {
  main();
}
