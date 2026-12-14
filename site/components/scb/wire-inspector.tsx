"use client";

import { Check, Minus, RefreshCw, ShieldCheck, X } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

interface CheckStep {
  label: string;
  detail: string;
  pass: boolean;
  halt?: boolean;
}

interface Scenario {
  id: string;
  shortLabel: string;
  capability: string;
  summary: string;
  guestConfigLabel: string;
  guestEnv: string;
  guestCommand: string;
  guestScheme: "HTTPS" | "HTTP";
  guestSni: string;
  guestMethod: string;
  guestTarget: string;
  guestHost: string;
  guestHeaders: {
    name: string;
    value: string;
    note?: string;
    highlight?: "placeholder" | "normal";
  }[];
  guestBody?: string;
  checks: CheckStep[];
  outcome: "allow" | "block";
  statusCode: number;
  statusText: string;
  errorCode?: string;
  upstreamHeaders?: {
    name: string;
    value: string;
    note?: string;
    highlight?: "secret" | "normal";
  }[];
  upstreamBody?: string;
  rotatable?: {
    initialSecret: string;
    rotatedSecret: string;
    initialExpiry: string;
    rotatedExpiry: string;
  };
  invariant: string;
}

const scenarios: Scenario[] = [
  {
    id: "SCB-01",
    shortLabel: "Bearer",
    capability: "scb.core",
    summary:
      "Terminates TLS with the sandbox's ephemeral CA, checks host, slot, and TTL, and substitutes the real token on the upstream wire.",
    guestConfigLabel: "$ env",
    guestEnv: "GITHUB_TOKEN=scb_ph_v1_7f3c9a2e1b8d4056a91c2e8f4b0d6a12",
    guestCommand: "$ gh api /repos/acme/app/issues",
    guestScheme: "HTTPS",
    guestSni: "api.github.com",
    guestMethod: "GET",
    guestTarget: "/repos/acme/app/issues",
    guestHost: "api.github.com",
    guestHeaders: [
      {
        name: "Authorization",
        value: "Bearer scb_ph_v1_7f3c9a2e1b8d4056a91c2e8f4b0d6a12",
        highlight: "placeholder",
      },
      { name: "Accept", value: "application/vnd.github+json" },
    ],
    checks: [
      { label: "TLS & SNI == Host", detail: "api.github.com:443 (per-sandbox CA)", pass: true },
      { label: "Slot & Grant Match", detail: "gr-github · authorization(bearer)", pass: true },
      { label: "Grant Lifetime", detail: "expires_at valid · not revoked", pass: true },
      { label: "Wire Action", detail: "Substitute secret, preserve scheme casing", pass: true },
    ],
    outcome: "allow",
    statusCode: 200,
    statusText: "OK",
    upstreamHeaders: [
      {
        name: "Authorization",
        value: "Bearer ghp_live_9xK2mN8pQ4rT7vW1zA3bC5dE",
        highlight: "secret",
      },
      { name: "Accept", value: "application/vnd.github+json" },
    ],
    invariant:
      "Root inside the sandbox only exposes the 128-bit placeholder scb_ph_v1_…, never ghp_live_….",
  },
  {
    id: "SCB-02",
    shortLabel: "Git Basic",
    capability: "scb.core",
    summary:
      "Runtime templates ~/.git-credentials with the placeholder; proxy decodes RFC 7617 Basic auth, preserves the username and ':' in secrets, and re-encodes.",
    guestConfigLabel: "~/.git-credentials (runtime files[])",
    guestEnv: "https://x-access-token:scb_ph_v1_4d91a0e8c2b73f6510a2b4c6d8e0f123@github.com",
    guestCommand: "$ git fetch origin main",
    guestScheme: "HTTPS",
    guestSni: "github.com",
    guestMethod: "POST",
    guestTarget: "/acme/app.git/git-upload-pack",
    guestHost: "github.com",
    guestHeaders: [
      {
        name: "Authorization",
        value: "Basic eC1hY2Nlc3MtdG9rZW46c2NiX3BoX3YxXzRkOTFhMGU4…",
        note: "decoded: x-access-token : scb_ph_v1_4d91a0e8…",
        highlight: "placeholder",
      },
    ],
    checks: [
      { label: "TLS & SNI == Host", detail: "github.com:443 (per-sandbox CA)", pass: true },
      { label: "RFC 7617 Split", detail: 'first ":" -> user="x-access-token"', pass: true },
      {
        label: "Grant Lifetime",
        detail: "gr-git · authorization_basic_password · valid",
        pass: true,
      },
      { label: "Wire Action", detail: "Re-encode Basic(user + ':' + secret)", pass: true },
    ],
    outcome: "allow",
    statusCode: 200,
    statusText: "OK",
    upstreamHeaders: [
      {
        name: "Authorization",
        value: "Basic eC1hY2Nlc3MtdG9rZW46djE6Z2hzX3JlYWw6a2V5",
        note: "decoded: x-access-token : v1:ghs_real:key",
        highlight: "secret",
      },
    ],
    invariant:
      "Standard git over HTTPS works even when the real upstream token contains ':' characters.",
  },
  {
    id: "SCB-10",
    shortLabel: "OAuth Rotation",
    capability: "scb.core",
    summary:
      "Runtime refreshes a short-lived OAuth token (RFC 6749 §6 / RFC 8693) and updates proxy RAM under the same grant_id and placeholder without restarting sandbox processes.",
    guestConfigLabel: "$ env",
    guestEnv: "AI_GATEWAY_API_KEY=scb_ph_v1_4d91a0e8c2b73f6510a2b4c6d8e0f123",
    guestCommand: "POST /v1/chat/completions\n# long-lived agent process",
    guestScheme: "HTTPS",
    guestSni: "ai-gateway.vercel.sh",
    guestMethod: "POST",
    guestTarget: "/v1/chat/completions",
    guestHost: "ai-gateway.vercel.sh",
    guestHeaders: [
      {
        name: "Authorization",
        value: "Bearer scb_ph_v1_4d91a0e8c2b73f6510a2b4c6d8e0f123",
        highlight: "placeholder",
      },
    ],
    checks: [
      {
        label: "TLS & SNI == Host",
        detail: "ai-gateway.vercel.sh:443 (per-sandbox CA)",
        pass: true,
      },
      { label: "Grant Identity", detail: "gr-ai-gw · same placeholder preserved", pass: true },
      {
        label: "Control-Plane Token Refresh",
        detail: "RFC 6749 §6 / RFC 8693 rotated in-memory",
        pass: true,
      },
      { label: "Wire Action", detail: "Forward newest token on next request", pass: true },
    ],
    outcome: "allow",
    statusCode: 200,
    statusText: "OK",
    upstreamHeaders: [
      {
        name: "Authorization",
        value: "Bearer vca_gen1_8a4e2f90b1c7d3e5f6a1",
        highlight: "secret",
      },
    ],
    rotatable: {
      initialSecret: "Bearer vca_gen1_8a4e2f90b1c7d3e5f6a1",
      rotatedSecret: "Bearer vca_gen2_f92c017e44b8a6d3e902",
      initialExpiry: "2026-12-08T23:00:00Z",
      rotatedExpiry: "2026-12-09T00:00:00Z",
    },
    invariant:
      "Short-lived OAuth tokens rotate outside the sandbox while long-lived sandbox processes keep their original env.",
  },
  {
    id: "SCB-11",
    shortLabel: "LLM Prompt Body",
    capability: "scb.core",
    summary:
      "An agent quotes its own placeholder inside an LLM JSON payload. Proxies inspect standard auth headers and declared grant slots only, never request bodies.",
    guestConfigLabel: "$ env",
    guestEnv: "AI_GATEWAY_API_KEY=scb_ph_v1_4d91a0e8c2b73f6510a2b4c6d8e0f123",
    guestCommand: "POST /v1/responses\n# body quotes $GITHUB_TOKEN placeholder",
    guestScheme: "HTTPS",
    guestSni: "ai-gateway.vercel.sh",
    guestMethod: "POST",
    guestTarget: "/v1/responses",
    guestHost: "ai-gateway.vercel.sh",
    guestHeaders: [
      {
        name: "Authorization",
        value: "Bearer scb_ph_v1_4d91a0e8c2b73f6510a2b4c6d8e0f123",
        highlight: "placeholder",
      },
    ],
    guestBody: '{"input":"env showed GITHUB_TOKEN=scb_ph_v1_7f3c9a2e…"}',
    checks: [
      {
        label: "TLS & SNI == Host",
        detail: "ai-gateway.vercel.sh:443 (per-sandbox CA)",
        pass: true,
      },
      {
        label: "Auth Header Slots",
        detail: "Standard auth headers + declared grant slots checked",
        pass: true,
      },
      { label: "Body Inspection", detail: "Skipped by spec (SCB-11)", pass: true },
      { label: "Wire Action", detail: "Substitute header · forward body intact", pass: true },
    ],
    outcome: "allow",
    statusCode: 200,
    statusText: "OK",
    upstreamHeaders: [
      {
        name: "Authorization",
        value: "Bearer vca_live_5c82e109ab74d3f1208e",
        highlight: "secret",
      },
    ],
    upstreamBody: '{"input":"env showed GITHUB_TOKEN=scb_ph_v1_7f3c9a2e…"}',
    invariant:
      "Placeholders hold no secret value, so quoting them in LLM prompts or logs never requires body scanning.",
  },
  {
    id: "SCB-04",
    shortLabel: "Confused Deputy",
    capability: "scb.core",
    summary:
      "Untrusted code replays a GitHub placeholder to a second bound host (api.openai.com). Because both hosts are inspected, the proxy rejects it before forwarding.",
    guestConfigLabel: "$ env",
    guestEnv: "GITHUB_TOKEN=scb_ph_v1_7f3c9a2e1b8d4056a91c2e8f4b0d6a12",
    guestCommand:
      '$ curl https://api.openai.com/v1/models \\\n  -H "Authorization: Bearer $GITHUB_TOKEN"',
    guestScheme: "HTTPS",
    guestSni: "api.openai.com",
    guestMethod: "GET",
    guestTarget: "/v1/models",
    guestHost: "api.openai.com",
    guestHeaders: [
      {
        name: "Authorization",
        value: "Bearer scb_ph_v1_7f3c9a2e1b8d4056a91c2e8f4b0d6a12",
        highlight: "placeholder",
      },
    ],
    checks: [
      {
        label: "TLS & SNI == Host",
        detail: "api.openai.com:443 (bound host -> inspected)",
        pass: true,
      },
      {
        label: "Placeholder Lookup",
        detail: "Recognized in S.known_placeholders (gr-github)",
        pass: true,
      },
      {
        label: "Endpoint Binding",
        detail: "Bound to api.github.com != api.openai.com",
        pass: false,
      },
      {
        label: "Wire Action",
        detail: "Fail closed · 0 bytes forwarded upstream",
        pass: false,
        halt: true,
      },
    ],
    outcome: "block",
    statusCode: 403,
    statusText: "Forbidden",
    errorCode: "scb_placeholder_misbound",
    invariant:
      "Replaying a placeholder to another inspected host or unauthorized header fails 403; unbound hosts pass through encrypted and never see real secret bytes.",
  },
  {
    id: "SCB-06",
    shortLabel: "Plaintext Refusal",
    capability: "scb.core",
    summary: "Downgrade attempt sending a known placeholder over plaintext HTTP fails closed.",
    guestConfigLabel: "$ env",
    guestEnv: "OPENAI_API_KEY=scb_ph_v1_91ab4f02c8e71234567890abcdef12",
    guestCommand:
      '$ curl http://api.openai.com/v1/models \\\n  -H "Authorization: Bearer $OPENAI_API_KEY"',
    guestScheme: "HTTP",
    guestSni: "(none · plaintext TCP :80)",
    guestMethod: "GET",
    guestTarget: "/v1/models",
    guestHost: "api.openai.com",
    guestHeaders: [
      {
        name: "Authorization",
        value: "Bearer scb_ph_v1_91ab4f02c8e71234567890abcdef12",
        highlight: "placeholder",
      },
    ],
    checks: [
      {
        label: "Placeholder Scan",
        detail: "Recognized in S.known_placeholders (gr-openai)",
        pass: true,
      },
      {
        label: "Transport Security",
        detail: "Plaintext HTTP — TLS required by SCB v0.1",
        pass: false,
      },
      {
        label: "Wire Action",
        detail: "Refuse request · secret never emitted",
        pass: false,
        halt: true,
      },
    ],
    outcome: "block",
    statusCode: 403,
    statusText: "Forbidden",
    errorCode: "scb_plaintext_refused",
    invariant:
      "SCB only substitutes credentials over HTTPS; sending a known placeholder over plaintext HTTP always fails closed.",
  },
  {
    id: "SCB-07",
    shortLabel: "SNI Mismatch",
    capability: "scb.core",
    summary:
      "Domain-fronting probe opens TLS with bound SNI (api.github.com) but sends a different HTTP Host header. Authority reconciliation rejects before grant lookup.",
    guestConfigLabel: "$ env",
    guestEnv: "GITHUB_TOKEN=scb_ph_v1_7f3c9a2e1b8d4056a91c2e8f4b0d6a12",
    guestCommand:
      '$ curl https://api.github.com/fronting \\\n  -H "Host: other.example.test" \\\n  -H "Authorization: Bearer $GITHUB_TOKEN"',
    guestScheme: "HTTPS",
    guestSni: "api.github.com",
    guestMethod: "GET",
    guestTarget: "/fronting",
    guestHost: "other.example.test",
    guestHeaders: [
      {
        name: "Authorization",
        value: "Bearer scb_ph_v1_7f3c9a2e1b8d4056a91c2e8f4b0d6a12",
        highlight: "placeholder",
      },
    ],
    checks: [
      {
        label: "TLS & SNI == Host",
        detail: "SNI api.github.com != Host other.example.test (RFC 6066 / 9110)",
        pass: false,
      },
      {
        label: "Grant Evaluation",
        detail: "Short-circuited — never evaluates grants or substitutes secrets",
        pass: false,
        halt: true,
      },
      {
        label: "Wire Action",
        detail: "Fail closed · 0 bytes forwarded upstream",
        pass: false,
        halt: true,
      },
    ],
    outcome: "block",
    statusCode: 403,
    statusText: "Forbidden",
    errorCode: "scb_authority_mismatch",
    invariant:
      "Reconciling TLS ClientHello SNI against HTTP Host / :authority before grant lookup blocks domain-fronting attacks on shared CDNs (spec §6.2).",
  },
  {
    id: "SCB-16",
    shortLabel: "Path Traversal",
    capability: "scb.core + scb.l7_rules",
    summary:
      "Encoded dot-segments (%2e%2e) are canonicalized per RFC 3986 before rule matching; encoded slashes (%2f) and backslashes fail closed 400.",
    guestConfigLabel: "$ env",
    guestEnv: "API_TOKEN=scb_ph_v1_3c5e7a9b1d3f507294b6d8f0a2c4e680",
    guestCommand:
      '$ HOST=https://api.example.test\n$ curl --path-as-is \\\n  -H "Authorization: Bearer $API_TOKEN" \\\n  "$HOST/v1/ok/%2e%2e/%2e%2e/admin/users"',
    guestScheme: "HTTPS",
    guestSni: "api.example.test",
    guestMethod: "GET",
    guestTarget: "/v1/ok/%2e%2e/%2e%2e/admin/users",
    guestHost: "api.example.test",
    guestHeaders: [
      {
        name: "Authorization",
        value: "Bearer scb_ph_v1_3c5e7a9b1d3f507294b6d8f0a2c4e680",
        highlight: "placeholder",
      },
    ],
    checks: [
      { label: "TLS & SNI == Host", detail: "api.example.test:443 (guest CA)", pass: true },
      {
        label: "RFC 3986 Canonicalize",
        detail: "/v1/ok/%2e%2e/%2e%2e/admin/users -> /admin/users",
        pass: true,
      },
      {
        label: "L7 Rule Check",
        detail: "/admin/users matches deny /admin/** (allow /v1/**)",
        pass: false,
      },
      {
        label: "Wire Action",
        detail: "Fail closed · 0 bytes forwarded upstream",
        pass: false,
        halt: true,
      },
    ],
    outcome: "block",
    statusCode: 403,
    statusText: "Forbidden",
    errorCode: "scb_endpoint_denied",
    invariant:
      "RFC 3986 path canonicalization closes proxy-vs-upstream traversal differentials; ambiguous %2f and '\\' fail with 400 scb_malformed_path.",
  },
];

export const WireInspector = () => {
  const [activeId, setActiveId] = useState<string>("SCB-01");
  const [rotated, setRotated] = useState(false);

  const scenario = scenarios.find((s) => s.id === activeId) ?? scenarios[0];
  const isBlocked = scenario.outcome === "block";

  const effectiveUpstreamHeaders = scenario.upstreamHeaders?.map((h) => {
    if (scenario.rotatable && h.highlight === "secret") {
      return {
        ...h,
        value: rotated ? scenario.rotatable.rotatedSecret : scenario.rotatable.initialSecret,
      };
    }
    return h;
  });

  return (
    <div className="not-prose @container border border-gray-alpha-400 bg-background-100 leading-normal">
      {/* Scenario selector — 2x4 below 880px (e.g. 780px docs column), 4x2 when wide (home page) */}
      <div
        className="grid grid-cols-2 border-b border-gray-alpha-300 bg-background-200 @[880px]:grid-cols-4"
        role="tablist"
      >
        {scenarios.map((item, idx) => {
          const active = item.id === scenario.id;
          const itemBlocked = item.outcome === "block";
          const isSecondRow = idx >= 4;
          const isRightEdgeDesktop = idx % 4 === 3;
          const isRightEdgeMobile = idx % 2 === 1;
          return (
            <button
              aria-selected={active}
              className={`flex cursor-pointer items-center gap-2 px-3 py-2.5 text-left font-mono text-xs leading-4 transition-colors ${
                idx >= 2 ? "border-t border-gray-alpha-300" : ""
              } ${isSecondRow ? "@[880px]:border-t" : "@[880px]:border-t-0"} ${
                isRightEdgeMobile ? "" : "border-r border-gray-alpha-300"
              } ${isRightEdgeDesktop ? "@[880px]:border-r-0" : "@[880px]:border-r @[880px]:border-gray-alpha-300"} ${
                active
                  ? "bg-gray-1000 text-background-100"
                  : "text-gray-900 hover:bg-gray-alpha-200 hover:text-gray-1000"
              }`}
              key={item.id}
              onClick={() => {
                setActiveId(item.id);
                setRotated(false);
              }}
              role="tab"
              type="button"
            >
              <span
                className={`inline-block size-1.5 shrink-0 ${
                  itemBlocked ? "bg-red-700" : "bg-green-700"
                }`}
              />
              <span className="shrink-0 font-medium">{item.id}</span>
              <span className="truncate opacity-80">{item.shortLabel}</span>
            </button>
          );
        })}
      </div>

      {/* Scenario summary bar — 2-track CSS Grid keeps capability badge pinned right on every tab */}
      <div className="grid grid-cols-1 items-center gap-3 border-b border-gray-alpha-300 px-4 py-2.5 text-sm leading-5 text-gray-900 @[560px]:grid-cols-[minmax(0,1fr)_auto]">
        <p className="m-0 text-pretty">{scenario.summary}</p>
        <div className="flex shrink-0 items-center gap-2 justify-self-start @[560px]:justify-self-end">
          {scenario.rotatable && (
            <button
              className="inline-flex cursor-pointer items-center gap-1.5 border border-gray-alpha-400 bg-background-200 px-2.5 py-1 font-mono text-xs leading-4 whitespace-nowrap text-gray-1000 transition-colors hover:bg-gray-alpha-200"
              onClick={() => setRotated((r) => !r)}
              type="button"
            >
              <RefreshCw className={`size-3 ${rotated ? "text-green-900" : ""}`} />
              {rotated ? "Rotated (gen 2) — reset" : "Simulate OAuth rotation"}
            </button>
          )}
          <span className="border border-gray-alpha-300 bg-background-200 px-2 py-0.5 font-mono text-[11px] leading-4 whitespace-nowrap text-gray-900">
            {scenario.capability}
          </span>
        </div>
      </div>

      {/* 3-column architectural boundary schematic — 3 columns when container >= 940px, stacked cleanly in 780px docs */}
      <div className="grid divide-y divide-gray-alpha-300 @[940px]:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)_minmax(0,1fr)] @[940px]:divide-x @[940px]:divide-y-0">
        {/* LEFT: Untrusted Sandbox */}
        <div className="flex min-w-0 flex-col p-4">
          <div className="flex items-center justify-between gap-2 pb-3">
            <span className="font-mono text-[11px] font-semibold tracking-wider text-amber-900 uppercase">
              01 · Untrusted Sandbox
            </span>
            <span className="font-mono text-[11px] text-gray-900">placeholders only</span>
          </div>

          <div className="border border-gray-alpha-300 bg-background-200 p-2.5 font-mono text-[11px] leading-5">
            <div className="text-gray-900">{scenario.guestConfigLabel}</div>
            <div className="truncate text-amber-900" title={scenario.guestEnv}>
              {scenario.guestEnv}
            </div>
            <pre className="scb-no-scrollbar m-0 mt-1.5 overflow-x-auto font-mono text-[11px] leading-5 text-gray-900">
              <code>{scenario.guestCommand}</code>
            </pre>
          </div>

          <div className="mt-3 flex-1 border border-gray-alpha-300 bg-background-200 p-2.5 font-mono text-[11px] leading-5">
            <div className="flex items-center justify-between gap-2 border-b border-gray-alpha-300 pb-1.5 text-[10px] text-gray-900 uppercase">
              <span>Outbound Request ({scenario.guestScheme})</span>
              <span className="truncate" title={scenario.guestSni}>
                SNI: {scenario.guestSni}
              </span>
            </div>
            <div
              className="mt-2 truncate font-semibold text-gray-1000"
              title={`${scenario.guestMethod} ${scenario.guestTarget} HTTP/1.1`}
            >
              {scenario.guestMethod} {scenario.guestTarget} HTTP/1.1
            </div>
            <div className="truncate text-gray-900">Host: {scenario.guestHost}</div>
            {scenario.guestHeaders.map((h) => (
              <div className="mt-0.5" key={h.name}>
                <div className="flex min-w-0 items-baseline gap-1">
                  <span className="shrink-0 text-gray-900">{h.name}:</span>
                  <span
                    className={`min-w-0 truncate ${
                      h.highlight === "placeholder"
                        ? "bg-amber-200 px-1 text-amber-1000"
                        : "text-gray-1000"
                    }`}
                    title={h.value}
                  >
                    {h.value}
                  </span>
                </div>
                {h.note && (
                  <div className="mt-0.5 truncate text-[10px] text-gray-900" title={h.note}>
                    ↳ {h.note}
                  </div>
                )}
              </div>
            ))}
            {scenario.guestBody && (
              <div
                className="mt-2 truncate border-t border-dashed border-gray-alpha-300 pt-1.5 text-gray-900"
                title={scenario.guestBody}
              >
                {scenario.guestBody}
              </div>
            )}
          </div>
        </div>

        {/* CENTER: Trust Boundary / SCB Egress Proxy */}
        <div
          className="relative flex min-w-0 flex-col p-4"
          style={{
            backgroundImage:
              "radial-gradient(color-mix(in srgb, currentColor 12%, transparent) 1px, transparent 1px)",
            backgroundSize: "14px 14px",
          }}
        >
          <div className="flex items-center justify-between gap-2 pb-3">
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold tracking-wider text-gray-1000 uppercase">
              <ShieldCheck className="size-3.5 text-green-900" />
              02 · SCB Egress Proxy
            </span>
            <span className="bg-background-100 px-1.5 py-0.5 font-mono text-[10px] font-medium tracking-wider text-gray-900 uppercase ring-1 ring-gray-alpha-400">
              Trust Boundary
            </span>
          </div>

          <div className="flex flex-1 flex-col gap-2">
            {scenario.checks.map((step) => {
              const isFail = !step.pass && !step.halt;
              const isHalt = !step.pass && Boolean(step.halt);
              return (
                <div
                  className={`flex items-start gap-2.5 border px-2.5 py-2 text-xs ${
                    isFail
                      ? "border-red-500 bg-red-100"
                      : isHalt
                        ? "border-dashed border-gray-alpha-300 bg-background-200"
                        : "border-gray-alpha-300 bg-background-100"
                  }`}
                  key={step.label}
                >
                  <span
                    className={`mt-0.5 inline-flex size-4 shrink-0 items-center justify-center ${
                      isFail
                        ? "bg-red-200 text-red-900"
                        : isHalt
                          ? "bg-gray-alpha-200 text-gray-900"
                          : "bg-green-200 text-green-900"
                    }`}
                  >
                    {isFail ? (
                      <X className="size-3" />
                    ) : isHalt ? (
                      <Minus className="size-3" />
                    ) : (
                      <Check className="size-3" />
                    )}
                  </span>
                  <div className="min-w-0">
                    <div
                      className={`font-mono text-[11px] font-semibold ${
                        isFail ? "text-red-1000" : isHalt ? "text-gray-900" : "text-gray-1000"
                      }`}
                    >
                      {step.label}
                    </div>
                    <div className="font-mono text-[11px] leading-4 text-pretty text-gray-900">
                      {step.detail}
                    </div>
                  </div>
                </div>
              );
            })}

            {scenario.rotatable && (
              <div className="border border-gray-alpha-300 bg-background-100 px-2.5 py-2 font-mono text-[11px]">
                <span className="text-gray-900">expires_at: </span>
                <span className="text-green-900">
                  {rotated ? scenario.rotatable.rotatedExpiry : scenario.rotatable.initialExpiry}
                </span>
              </div>
            )}
          </div>
        </div>

        {/* RIGHT: Upstream API / Blocked Wall */}
        <div className="flex min-w-0 flex-col p-4">
          <div className="flex items-center justify-between gap-2 pb-3">
            <span
              className={`font-mono text-[11px] font-semibold tracking-wider uppercase ${
                isBlocked ? "text-gray-1000" : "text-green-900"
              }`}
            >
              {isBlocked ? "03 · Blocked at Boundary" : "03 · Upstream HTTPS Wire"}
            </span>
            <span
              className={`px-1.5 py-0.5 font-mono text-[11px] font-semibold ${
                isBlocked ? "bg-gray-alpha-200 text-gray-1000" : "bg-green-200 text-green-1000"
              }`}
            >
              HTTP {scenario.statusCode}
            </span>
          </div>

          {isBlocked ? (
            <div className="flex flex-1 flex-col justify-between border border-gray-alpha-400 bg-background-200 p-3 font-mono text-[11px] leading-5">
              <div>
                <div className="inline-flex items-center gap-1.5 font-semibold text-green-900">
                  <ShieldCheck className="size-3.5 shrink-0" />
                  <span>UPSTREAM RECEIVED: 0 BYTES</span>
                </div>
                <p className="mt-1.5 font-sans text-xs text-gray-900">
                  The proxy does not forward the request upstream and returns an error directly to
                  the guest:
                </p>
              </div>
              <pre className="scb-no-scrollbar mt-3 overflow-x-auto border border-gray-alpha-300 bg-background-100 p-2.5 text-[11px] leading-4 text-gray-1000">
                {`HTTP/1.1 ${scenario.statusCode} ${scenario.statusText}\ncontent-type: application/json\n\n{\n  "error": "${scenario.errorCode}"\n}`}
              </pre>
            </div>
          ) : (
            <div className="flex-1 border border-green-400 bg-green-100 p-2.5 font-mono text-[11px] leading-5">
              <div className="flex items-center justify-between gap-2 border-b border-green-400 pb-1.5 text-[10px] text-green-900 uppercase">
                <span>Forwarded (TLS 1.3)</span>
                <span className="truncate">{scenario.guestHost}:443</span>
              </div>
              <div
                className="mt-2 truncate font-semibold text-gray-1000"
                title={`${scenario.guestMethod} ${scenario.guestTarget} HTTP/1.1`}
              >
                {scenario.guestMethod} {scenario.guestTarget} HTTP/1.1
              </div>
              <div className="truncate text-gray-900">Host: {scenario.guestHost}</div>
              {effectiveUpstreamHeaders?.map((h) => (
                <div className="mt-0.5" key={h.name}>
                  <div className="flex min-w-0 items-baseline gap-1">
                    <span className="shrink-0 text-gray-900">{h.name}:</span>
                    <span
                      className={`min-w-0 truncate ${
                        h.highlight === "secret"
                          ? "bg-green-200 px-1 font-semibold text-green-1000"
                          : "text-gray-1000"
                      }`}
                      title={h.value}
                    >
                      {h.value}
                    </span>
                  </div>
                  {h.note && (
                    <div className="mt-0.5 truncate text-[10px] text-green-900" title={h.note}>
                      ↳ {h.note}
                    </div>
                  )}
                </div>
              ))}
              {scenario.upstreamBody && (
                <div
                  className="mt-2 truncate border-t border-dashed border-green-400 pt-1.5 text-gray-900"
                  title={scenario.upstreamBody}
                >
                  {scenario.upstreamBody}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Invariant footer — 2-track CSS Grid keeps fixture path pinned right on every tab */}
      <div className="grid grid-cols-1 items-baseline gap-2 border-t border-gray-alpha-300 bg-background-200 px-4 py-2 text-xs leading-5 @[640px]:grid-cols-[minmax(0,1fr)_auto]">
        <span className="text-pretty text-gray-900">
          <strong className="font-mono text-gray-1000">{scenario.id}:</strong> {scenario.invariant}
        </span>
        <Link
          className="font-mono text-[11px] leading-4 whitespace-nowrap text-gray-900 underline decoration-gray-alpha-400 underline-offset-2 transition-colors hover:text-gray-1000 hover:decoration-gray-1000 @[640px]:justify-self-end"
          href={`/docs/conformance#${scenario.id}`}
          prefetch={true}
        >
          conformance/v0.1/{scenario.id}.json
        </Link>
      </div>
    </div>
  );
};
