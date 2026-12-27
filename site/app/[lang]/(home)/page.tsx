import { ArrowRight, ArrowUpRight } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { ProblemDiagram } from "@/components/scb/problem-diagram";
import { StackCutaway } from "@/components/scb/stack-cutaway";
import { WireInspector } from "@/components/scb/wire-inspector";
import { description } from "@/geistdocs";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { getRootLang } from "@/lib/geistdocs/root-params";
import { versionedOgImage } from "@/lib/og-version";
import { HOME_OG_TITLE } from "@/lib/page-titles";

const pageTitle = "Sandbox Credential Binding (SCB)";

export const generateMetadata = async (): Promise<Metadata> => {
  const lang = await getRootLang();
  const image = versionedOgImage("/og", HOME_OG_TITLE);

  return {
    title: pageTitle,
    description,
    alternates: config.siteUrl
      ? {
          canonical: getLocalizedPath(lang, "/"),
          types: { "text/markdown": getLocalizedPath(lang, "/agents.md") },
        }
      : undefined,
    openGraph: {
      title: pageTitle,
      description,
      type: "website",
      ...(config.siteUrl ? { url: getLocalizedPath(lang, "/") } : {}),
      images: [{ url: image, width: 1200, height: 630, alt: HOME_OG_TITLE }],
    },
    twitter: {
      card: "summary_large_image",
      title: pageTitle,
      description,
      images: [{ url: image, width: 1200, height: 630, alt: HOME_OG_TITLE }],
    },
  };
};

const optionalCapabilities = [
  {
    name: "l7_rules",
    href: "/docs/spec-v0.1#64-rule-evaluation-and-path-globs",
    title: "Spec §6.4 — Method & canonicalized path-glob allow/deny rules",
  },
  {
    name: "inject",
    href: "/docs/spec-v0.1#step-4--evaluate-inject-grants",
    title: "Spec §6.5 Step 4 — Unconditional header injection without placeholder",
  },
  {
    name: "companion",
    href: "/docs/spec-v0.1#step-3b--evaluate-companion-headers-scbcompanion",
    title:
      "Spec §6.5 Step 3b — Conditional companion headers attached on matched placeholder requests",
  },
  {
    name: "basic_username",
    href: "/docs/spec-v0.1#434-authorization_basic_username",
    title: "Spec §4.3.4 — HTTP Basic username substitution (e.g. Stripe)",
  },
  {
    name: "query",
    href: "/docs/spec-v0.1#435-query",
    title: "Spec §4.3.5 — Query parameter substitution",
  },
  {
    name: "path_template",
    href: "/docs/spec-v0.1#436-path_template",
    title: "Spec §4.3.6 — Path-segment template substitution",
  },
  {
    name: "aws_sigv4",
    href: "/docs/spec-v0.1#437-aws_sigv4",
    title: "Spec §4.3.7 — AWS SigV4 request re-signing on proxy",
  },
];

const rfcStandards = [
  {
    label: "HTTP",
    rfcs: [
      { num: "9110", title: "RFC 9110 — HTTP Semantics" },
      { num: "9113", title: "RFC 9113 — HTTP/2" },
    ],
  },
  {
    label: "TLS SNI",
    rfcs: [{ num: "6066", title: "RFC 6066 — TLS Server Name Indication (SNI)" }],
  },
  {
    label: "OAuth 2.0",
    rfcs: [{ num: "6749", title: "RFC 6749 — The OAuth 2.0 Authorization Framework" }],
  },
  {
    label: "Bearer",
    rfcs: [{ num: "6750", title: "RFC 6750 — OAuth 2.0 Bearer Token Usage" }],
  },
  {
    label: "Basic Auth",
    rfcs: [{ num: "7617", title: "RFC 7617 — The 'Basic' HTTP Authentication Scheme" }],
  },
  {
    label: "URI Syntax",
    rfcs: [{ num: "3986", title: "RFC 3986 — Uniform Resource Identifier (URI) Syntax" }],
  },
];

const guideRows = [
  {
    index: "01",
    title: "Overview",
    href: "/docs",
    detail: "Why credential brokering needs a shared contract, and what SCB keeps small.",
  },
  {
    index: "02",
    title: "Existing Standards",
    href: "/docs/standards",
    detail: "How SCB maps onto OAuth 2.0, OIDC, SPIFFE/WIMSE, TLS SNI, and HTTP RFCs.",
  },
  {
    index: "03",
    title: "Architecture",
    href: "/docs/architecture",
    detail: "Trust boundaries, selective TLS, per-sandbox state, and VM snapshot safety.",
  },
  {
    index: "04",
    title: "Profiles & Grants",
    href: "/docs/profiles-and-grants",
    detail: "Annotated examples for GitHub, OAuth gateways, custom headers, Stripe, and npm.",
  },
  {
    index: "05",
    title: "Runtime Adoption",
    href: "/docs/adoption",
    detail: "One profile and grant model across microVMs, HTTP CONNECT containers, and cloud.",
  },
  {
    index: "06",
    title: "Conformance",
    href: "/docs/conformance",
    detail: "Interactive explorer for SCB-01..22, fixture schema, and the harness contract.",
  },
  {
    index: "07",
    title: "Specification v0.1",
    href: "/docs/spec-v0.1",
    detail: "Normative grammar, data model, proxy processing algorithm, and error codes.",
  },
];

const HomePage = async () => {
  const lang = await getRootLang();
  const path = (href: string) => getLocalizedPath(lang, href);

  return (
    <div className="mx-auto w-full max-w-[1160px] px-6 py-12 sm:py-16">
      {/* HERO: Asymmetric editorial header + spec contract ledger */}
      <section className="grid gap-10 border-b border-gray-alpha-400 pb-12 lg:grid-cols-[1.35fr_0.9fr] lg:items-end">
        <div>
          <p className="font-mono text-xs tracking-wider text-gray-900 uppercase">
            Sandbox Credential Binding · Draft v0.1
          </p>
          <h1 className="mt-4 text-[38px]! leading-[1.03]! font-medium! tracking-[-0.045em]! sm:text-[54px]!">
            Keep credentials out of sandboxes without breaking existing tools.
          </h1>
          <p className="mt-5 max-w-2xl text-base leading-7 text-gray-900 sm:text-lg sm:leading-8">
            SCB is a small specification and conformance suite for binding authenticated HTTP access
            to sandboxes through an external egress proxy. Your control plane or local runtime still
            gets tokens from OAuth or a secret store, and tools inside the sandbox still send
            ordinary HTTPS requests.
          </p>
          <div className="mt-7 flex flex-wrap items-center gap-3">
            <Link
              className="inline-flex h-10 items-center gap-2 bg-gray-1000 px-5 font-mono text-xs font-medium text-background-100 transition-opacity hover:opacity-90"
              href={path("/docs")}
              prefetch={true}
            >
              Read the docs
              <ArrowRight className="size-3.5" />
            </Link>
            <Link
              className="inline-flex h-10 items-center border border-gray-alpha-500 bg-background-100 px-5 font-mono text-xs font-medium text-gray-1000 transition-colors hover:bg-gray-alpha-200"
              href={path("/docs/spec-v0.1")}
              prefetch={true}
            >
              Specification v0.1
            </Link>
            <Link
              className="inline-flex h-10 items-center px-3 font-mono text-xs text-gray-900 underline-offset-4 hover:text-gray-1000 hover:underline"
              href={path("/docs/conformance")}
              prefetch={true}
            >
              22 conformance vectors
            </Link>
          </div>
        </div>

        {/* Spec dossier — sharp 1px architectural frame */}
        <aside className="border border-gray-alpha-400 bg-background-100 font-mono text-xs">
          {/* Header bar */}
          <div className="flex items-center justify-between border-b border-gray-alpha-400 bg-gray-alpha-100 px-4 py-2.5">
            <span className="inline-flex items-center gap-2 text-[11px] font-medium tracking-wider text-gray-1000 uppercase">
              <span className="size-1.5 bg-green-700" />
              SCB v0.1
            </span>
            <Link
              className="inline-flex items-center gap-1 text-[11px] text-gray-900 transition-colors hover:text-gray-1000"
              href={path("/docs/spec-v0.1")}
              prefetch={true}
            >
              Draft · MIT
              <ArrowUpRight className="size-3" />
            </Link>
          </div>

          {/* 2-up key contract metrics */}
          <div className="grid grid-cols-2 divide-x divide-gray-alpha-300 border-b border-gray-alpha-300">
            <Link
              className="group block px-4 py-3.5 transition-colors hover:bg-gray-alpha-100"
              href={path("/docs/architecture#capability-architecture")}
              prefetch={true}
            >
              <div className="text-[10px] tracking-wider text-gray-900 uppercase">
                Mandatory Floor
              </div>
              <div className="mt-1 flex items-baseline justify-between gap-2">
                <span className="text-sm font-semibold text-gray-1000">scb.core</span>
                <ArrowUpRight className="size-3 text-gray-900 opacity-0 transition-opacity group-hover:opacity-100" />
              </div>
              <div className="mt-0.5 text-[11px] text-gray-900">14 normative vectors</div>
            </Link>
            <Link
              className="group block px-4 py-3.5 transition-colors hover:bg-gray-alpha-100"
              href={path("/docs/conformance")}
              prefetch={true}
            >
              <div className="text-[10px] tracking-wider text-gray-900 uppercase">
                Conformance Suite
              </div>
              <div className="mt-1 flex items-baseline justify-between gap-2">
                <span className="text-sm font-semibold text-gray-1000">SCB-01..22</span>
                <ArrowUpRight className="size-3 text-gray-900 opacity-0 transition-opacity group-hover:opacity-100" />
              </div>
              <div className="mt-0.5 text-[11px] text-gray-900">Declarative JSON fixtures</div>
            </Link>
          </div>

          {/* Optional capabilities */}
          <div className="border-b border-gray-alpha-300 px-4 py-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] tracking-wider text-gray-900 uppercase">
                Optional Capabilities ({optionalCapabilities.length})
              </span>
              <Link
                className="text-[10px] text-gray-900 underline-offset-4 hover:text-gray-1000 hover:underline"
                href={path("/docs/architecture#capability-architecture")}
                prefetch={true}
              >
                Matrix
              </Link>
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {optionalCapabilities.map((cap) => (
                <Link
                  className="border border-gray-alpha-300 bg-background-200 px-2 py-0.5 text-[11px] text-gray-1000 transition-colors hover:border-gray-alpha-600 hover:bg-gray-alpha-200"
                  href={path(cap.href)}
                  key={cap.name}
                  prefetch={true}
                  title={cap.title}
                >
                  {cap.name}
                </Link>
              ))}
            </div>
          </div>

          {/* Normative references */}
          <div className="px-4 py-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] tracking-wider text-gray-900 uppercase">
                Normative References
              </span>
              <Link
                className="text-[10px] text-gray-900 underline-offset-4 hover:text-gray-1000 hover:underline"
                href={path("/docs/standards")}
                prefetch={true}
              >
                Standards map
              </Link>
            </div>
            <div className="mt-2.5 grid grid-cols-1 gap-x-6 gap-y-1.5 text-[11px] sm:grid-cols-2">
              {rfcStandards.map((item) => (
                <div className="flex items-baseline justify-between gap-2" key={item.label}>
                  <span className="text-gray-1000">{item.label}</span>
                  <span className="inline-flex items-baseline text-gray-900 tabular-nums">
                    <span className="mr-1 text-[10px] text-gray-800">RFC</span>
                    {item.rfcs.map((rfc, idx) => (
                      <span className="inline-flex items-baseline" key={rfc.num}>
                        {idx > 0 ? <span className="px-0.5 text-gray-700">/</span> : null}
                        <a
                          className="underline decoration-gray-alpha-400 underline-offset-2 transition-colors hover:text-gray-1000 hover:decoration-gray-1000"
                          href={`https://www.rfc-editor.org/rfc/rfc${rfc.num}`}
                          rel="noreferrer"
                          target="_blank"
                          title={rfc.title}
                        >
                          {rfc.num}
                        </a>
                      </span>
                    ))}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </aside>
      </section>

      {/* ACT 1: THE PROBLEM — Why a sandbox alone doesn't protect credentials */}
      <section className="border-b border-gray-alpha-400 py-14">
        <div className="mb-5 grid gap-4 md:grid-cols-[1fr_1.05fr] md:items-end">
          <div>
            <p className="font-mono text-[11px] tracking-wider text-red-900 uppercase">
              01 · The Problem
            </p>
            <h2 className="mt-1 text-2xl font-medium tracking-[-0.03em] sm:text-3xl">
              Sandbox isolation stops at the environment variable
            </h2>
          </div>
          <p className="text-sm leading-6 text-gray-900">
            A microVM or container keeps code off the host OS, but autonomous agents and build tools
            still need API tokens. Once you put a real token into{" "}
            <code className="font-mono">env</code> or <code className="font-mono">~/.npmrc</code>,
            anything in the sandbox can make irreversible writes, print the token into logs, freeze
            it into a snapshot, or send it somewhere else.
          </p>
        </div>

        <ProblemDiagram />
      </section>

      {/* ACT 2: INTERACTIVE WIRE INSPECTOR */}
      <section className="py-14">
        <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="font-mono text-[11px] tracking-wider text-gray-900 uppercase">
              02 · The Trust Boundary
            </p>
            <h2 className="mt-1 text-2xl font-medium tracking-[-0.03em] sm:text-3xl">
              Hold secrets in the egress proxy and check every request
            </h2>
          </div>
          <p className="max-w-md text-sm leading-6 text-gray-900">
            Inside the sandbox, tools see an opaque placeholder in their normal env vars and config
            files. When a request leaves the sandbox, the egress proxy checks the target host,
            header slot, and grant expiry before substituting the real token.
          </p>
        </div>

        <WireInspector />
      </section>

      {/* ACT 3: PROTOCOL STACK CUTAWAY */}
      <section className="border-t border-gray-alpha-400 py-14">
        <div className="mb-6 grid gap-4 md:grid-cols-[1fr_1.1fr] md:items-end">
          <div>
            <p className="font-mono text-[11px] tracking-wider text-gray-900 uppercase">
              03 · Standards Architecture
            </p>
            <h2 className="mt-1 text-2xl font-medium tracking-[-0.03em] sm:text-3xl">
              A narrow conduit between existing standards
            </h2>
          </div>
          <p className="text-sm leading-6 text-gray-900">
            Your Sandbox Runtime keeps using OAuth, OIDC, or SPIFFE to obtain tokens, and sandboxed
            tools keep speaking standard TLS and HTTP. SCB defines the small binding layer between
            them so different runtimes, secret stores, and egress proxies can work together.
          </p>
        </div>

        <StackCutaway />
      </section>

      {/* EDITORIAL DOCS INDEX */}
      <section className="border-t border-gray-alpha-400 pt-14 pb-6">
        <div className="mb-4 flex items-baseline justify-between gap-4">
          <h2 className="text-xl font-medium tracking-[-0.025em]">Documentation &amp; Spec</h2>
          <span className="font-mono text-xs text-gray-900">7 pages · MIT</span>
        </div>
        <div className="divide-y divide-gray-alpha-300 border-y border-gray-alpha-400">
          {guideRows.map((row) => (
            <Link
              className="group grid grid-cols-[36px_1fr_auto] items-baseline gap-4 bg-background-100 px-4 py-3.5 transition-colors hover:bg-gray-alpha-100 sm:grid-cols-[44px_240px_1fr_auto]"
              href={path(row.href)}
              key={row.href}
              prefetch={true}
            >
              <span className="font-mono text-xs text-gray-900">{row.index}</span>
              <span className="text-sm font-semibold text-gray-1000">{row.title}</span>
              <span className="col-span-2 col-start-2 text-sm text-gray-900 sm:col-span-1 sm:col-start-auto">
                {row.detail}
              </span>
              <ArrowRight className="size-4 text-gray-900 transition-transform group-hover:translate-x-0.5 group-hover:text-gray-1000" />
            </Link>
          ))}
        </div>
      </section>
    </div>
  );
};

export default HomePage;
