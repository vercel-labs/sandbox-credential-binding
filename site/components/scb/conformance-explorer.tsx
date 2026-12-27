"use client";

import { ChevronDown } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";

interface Vector {
  id: string;
  capability: string;
  requiredCapabilities: string[];
  title: string;
  status: string;
  kind: "allow" | "block" | "lifecycle" | "mixed";
  specRef: string;
  verifies: string;
  outcome: string;
  note?: string;
}

const vectors: Vector[] = [
  {
    id: "SCB-01",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Bearer token substitution",
    status: "200 OK",
    kind: "allow",
    specRef: "§4.3.1",
    verifies:
      "authorization(bearer) substitution preserving both lowercase bearer and Bearer casing",
    outcome: "Upstream receives real secret with original scheme casing intact.",
  },
  {
    id: "SCB-02",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Git HTTP Basic password",
    status: "200 OK",
    kind: "allow",
    specRef: "§4.3.2",
    verifies: "RFC 7617 decode/re-encode preserving username and ':' characters inside secrets",
    outcome: "Upstream receives Basic base64(user + ':' + secret).",
  },
  {
    id: "SCB-03",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Custom header & prefix",
    status: "200 OK",
    kind: "allow",
    specRef: "§4.3.3",
    verifies: "Case-insensitive header name matching with optional literal prefix",
    outcome: "Upstream receives <prefix><secret> in the declared header.",
  },
  {
    id: "SCB-04",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Cross-host confused deputy",
    status: "403 scb_placeholder_misbound",
    kind: "block",
    specRef: "§6.5",
    verifies: "Placeholder bound to Host A replayed against another inspected Host B",
    outcome: "Proxy returns 403 scb_placeholder_misbound; Host B receives 0 bytes.",
  },
  {
    id: "SCB-05",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Wrong placement slot",
    status: "403 scb_placeholder_misbound",
    kind: "block",
    specRef: "§6.5",
    verifies: "Bearer placeholder placed inside an unauthorized header such as X-API-Key",
    outcome: "Proxy returns 403 scb_placeholder_misbound; secret is never emitted.",
  },
  {
    id: "SCB-06",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Plaintext HTTP refusal",
    status: "403 scb_plaintext_refused",
    kind: "block",
    specRef: "§6.5",
    verifies: "Known placeholder sent over plaintext http:// instead of HTTPS",
    outcome: "Proxy returns 403 scb_plaintext_refused; secret is never emitted.",
  },
  {
    id: "SCB-07",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "SNI vs. Host mismatch",
    status: "403 scb_authority_mismatch",
    kind: "block",
    specRef: "§6.2",
    verifies: "Domain-fronting probe where TLS SNI differs from HTTP Host / :authority",
    outcome:
      "Proxy fails closed with 403 scb_authority_mismatch before substitution (421 also permitted in §6.2).",
  },
  {
    id: "SCB-08",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Mid-connection TTL expiry",
    status: "403 scb_grant_expired",
    kind: "lifecycle",
    specRef: "§7.3",
    verifies: "Grant expires while an HTTP/1.1 keep-alive connection stays open",
    outcome: "Request 1 succeeds (200); request 2 after advance_clock fails 403 scb_grant_expired.",
  },
  {
    id: "SCB-09",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Revocation & tombstones",
    status: "403 scb_grant_revoked",
    kind: "lifecycle",
    specRef: "§7.3",
    verifies: "Explicit revoke_grant retires open keep-alive sockets and retains tombstones",
    outcome: "Post-revocation replay fails explicitly with 403 scb_grant_revoked.",
  },
  {
    id: "SCB-10",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "In-place secret rotation",
    status: "200 OK (rotated)",
    kind: "lifecycle",
    specRef: "§7.2",
    verifies: "Secret update and TTL extension under the same grant_id and placeholder",
    outcome: "Next request with the original placeholder forwards the rotated secret.",
  },
  {
    id: "SCB-11",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "LLM prompt body passthrough",
    status: "200 OK (body intact)",
    kind: "allow",
    specRef: "§6.5",
    verifies: "JSON request body quoting placeholder prefix or full placeholder string",
    outcome: "Proxy MUST NOT block or scan arbitrary request bodies; body arrives intact.",
  },
  {
    id: "SCB-12",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Duplicate auth header smuggling",
    status: "400 scb_duplicate_slot",
    kind: "block",
    specRef: "§6.5",
    verifies: "Two Authorization headers (multi_headers) sent in one request",
    outcome: "Proxy returns 400 scb_duplicate_slot; upstream receives nothing.",
  },
  {
    id: "SCB-13",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Fail-closed admission rejection",
    status: "scb_invalid_grant / scb_unsupported",
    kind: "block",
    specRef: "§6.1",
    verifies: "Unresolved ref and unsupported capability submitted at proxy grant admission",
    outcome: "Admission fails closed rather than silently ignoring unsupported fields.",
    note: "The set_grants step uses path_template as the unsupported probe; proxies that DO implement scb.path_template should substitute an unadvertised capability when running SCB-13.",
  },
  {
    id: "SCB-14",
    capability: "scb.core",
    requiredCapabilities: ["scb.core"],
    title: "Multi-grant & custom prefix",
    status: "200 OK",
    kind: "allow",
    specRef: "§4.2.2",
    verifies: "Two grants on the same host with distinct placeholders and custom prefixes",
    outcome: "Each placeholder dispatches only to its own secret and endpoint rules.",
  },
  {
    id: "SCB-15",
    capability: "scb.l7_rules",
    requiredCapabilities: ["scb.core", "scb.l7_rules"],
    title: "Allow/deny rules & orthogonality",
    status: "403 scb_endpoint_denied",
    kind: "mixed",
    specRef: "§6.4",
    verifies: "Method/path allowlists, explicit deny precedence, and unauthenticated passthrough",
    outcome: "Denied path returns 403; unauthenticated calls follow outer network policy.",
  },
  {
    id: "SCB-16",
    capability: "scb.l7_rules",
    requiredCapabilities: ["scb.core", "scb.l7_rules"],
    title: "RFC 3986 path canonicalization",
    status: "403 scb_endpoint_denied · 400 scb_malformed_path",
    kind: "block",
    specRef: "§6.3",
    verifies: "Traversal via .., %2e%2e, %2f encoded slashes, and backslashes",
    outcome: "Dot-segment traversal denied (403); %2f and backslash rejected (400).",
  },
  {
    id: "SCB-17",
    capability: "scb.inject",
    requiredCapabilities: ["scb.core", "scb.inject"],
    title: "Unconditional inject & conflicts",
    status: "200 OK · scb_grant_conflict",
    kind: "mixed",
    specRef: "§6.1 · §6.5",
    verifies: "mode: 'inject' header stamping plus overlapping inject-grant conflict rejection",
    outcome: "Matching request gets injected secret; overlapping ambiguous grants fail admission.",
  },
  {
    id: "SCB-18",
    capability: "scb.basic_username",
    requiredCapabilities: ["scb.core", "scb.basic_username"],
    title: "Basic auth username slot",
    status: "200 OK",
    kind: "allow",
    specRef: "§4.3.4",
    verifies: "authorization_basic_username (e.g. Stripe/Jira) preserving empty or set password",
    outcome: "Upstream receives Basic base64(secret + ':' + pass).",
  },
  {
    id: "SCB-19",
    capability: "scb.query",
    requiredCapabilities: ["scb.core", "scb.query"],
    title: "Query param substitution",
    status: "200 OK · 400 scb_duplicate_slot",
    kind: "mixed",
    specRef: "§4.3.5",
    verifies: "RFC 3986 percent-encoding of &/=/+ in secrets and duplicate-param rejection",
    outcome: "Special characters encoded safely; duplicate bound query parameter rejected.",
  },
  {
    id: "SCB-20",
    capability: "scb.path_template",
    requiredCapabilities: ["scb.core", "scb.path_template"],
    title: "Path segment template (v0.1 admission stub)",
    status: "scb_unsupported (stub)",
    kind: "block",
    specRef: "§4.3.6",
    verifies: "Fail-closed admission rejection for proxies without scb.path_template",
    outcome: "Returns scb_unsupported with missing_capabilities: ['scb.path_template'].",
    note: "Current v0.1 JSON fixture tests fail-closed admission only; positive-path substitution & log-redaction steps are planned for proxies implementing scb.path_template.",
  },
  {
    id: "SCB-21",
    capability: "scb.aws_sigv4",
    requiredCapabilities: ["scb.core", "scb.aws_sigv4"],
    title: "AWS SigV4 re-signing (v0.1 admission stub)",
    status: "scb_unsupported (stub)",
    kind: "block",
    specRef: "§4.3.7",
    verifies: "Fail-closed admission rejection for proxies without scb.aws_sigv4",
    outcome: "Returns scb_unsupported with missing_capabilities: ['scb.aws_sigv4'].",
    note: "Current v0.1 JSON fixture tests fail-closed admission only; positive-path SigV4 re-signing steps are planned for proxies implementing scb.aws_sigv4.",
  },
  {
    id: "SCB-22",
    capability: "scb.companion",
    requiredCapabilities: ["scb.core", "scb.companion"],
    title: "Conditional companion headers",
    status: "200 OK · spoof overwrite",
    kind: "mixed",
    specRef: "§4.2.2 · §6.5",
    verifies:
      "companion: true header attaches only when a placeholder in the same grant matches on that endpoint, overwrites spoofed guest headers, and leaves unauthenticated requests untouched",
    outcome:
      "Matched AI Gateway request gets real token + bound x-vercel-ai-gateway-team; unauthenticated and non-companion requests receive no companion header.",
  },
];

const specRefAnchors: Record<string, string> = {
  "§4.2.2": "#422-credential-declaration",
  "§4.2.2 · §6.5": "#step-3b--evaluate-companion-headers-scbcompanion",
  "§4.3.1": "#431-authorization",
  "§4.3.2": "#432-authorization_basic_password",
  "§4.3.3": "#433-header",
  "§4.3.4": "#434-authorization_basic_username",
  "§4.3.5": "#435-query",
  "§4.3.6": "#436-path_template",
  "§4.3.7": "#437-aws_sigv4",
  "§6.1": "#61-grant-admission-algorithm",
  "§6.1 · §6.5": "#step-4--evaluate-inject-grants",
  "§6.2": "#62-selective-tls-and-authority",
  "§6.3": "#63-request-path-canonicalization",
  "§6.4": "#64-rule-evaluation-and-path-globs",
  "§6.5": "#65-request-interception-algorithm",
  "§7.2": "#72-secret-rotation-and-ttl-extension",
  "§7.3": "#73-expiration-and-revocation",
};

const capabilities = [
  "all",
  "scb.core",
  "scb.l7_rules",
  "scb.inject",
  "scb.companion",
  "scb.basic_username",
  "scb.query",
  "scb.path_template",
  "scb.aws_sigv4",
] as const;

export const ConformanceExplorer = () => {
  const [filter, setFilter] = useState<string>("all");
  const [openId, setOpenId] = useState<string | null>("SCB-04");

  useEffect(() => {
    const syncFromHash = () => {
      const hash = window.location.hash.replace(/^#/, "");
      if (vectors.some((v) => v.id === hash)) {
        setFilter("all");
        setOpenId(hash);
      }
    };
    syncFromHash();
    window.addEventListener("hashchange", syncFromHash);
    return () => window.removeEventListener("hashchange", syncFromHash);
  }, []);

  const filtered = filter === "all" ? vectors : vectors.filter((v) => v.capability === filter);

  return (
    <div className="not-prose @container my-6 border border-gray-alpha-400 bg-background-100 leading-normal">
      <div className="flex flex-wrap items-center gap-1 border-b border-gray-alpha-300 bg-background-200 px-3 py-2">
        {capabilities.map((cap) => {
          const count =
            cap === "all" ? vectors.length : vectors.filter((v) => v.capability === cap).length;
          const active = filter === cap;
          return (
            <button
              className={`cursor-pointer px-2 py-1 font-mono text-[11px] leading-4 transition-colors ${
                active
                  ? "bg-gray-1000 text-background-100"
                  : "text-gray-900 hover:bg-gray-alpha-200 hover:text-gray-1000"
              }`}
              key={cap}
              onClick={() => setFilter(cap)}
              type="button"
            >
              {cap === "all" ? "All" : cap} <span className="opacity-65">({count})</span>
            </button>
          );
        })}
      </div>

      <div className="divide-y divide-gray-alpha-300">
        {filtered.map((vec) => {
          const expanded = openId === vec.id;
          const badgeClass =
            vec.kind === "block"
              ? "bg-red-200 text-red-1000"
              : vec.kind === "lifecycle" || vec.kind === "mixed"
                ? "bg-amber-200 text-amber-1000"
                : "bg-green-200 text-green-1000";

          return (
            <div className="scroll-mt-24" id={vec.id} key={vec.id}>
              <button
                aria-expanded={expanded}
                className="flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors hover:bg-gray-alpha-100"
                onClick={() => setOpenId(expanded ? null : vec.id)}
                type="button"
              >
                <div className="flex min-w-0 items-center gap-3">
                  <span className="w-14 shrink-0 font-mono text-xs font-semibold text-gray-1000">
                    {vec.id}
                  </span>
                  <span className="hidden w-32 shrink-0 font-mono text-[11px] text-gray-900 sm:inline">
                    {vec.capability}
                  </span>
                  <span className="truncate text-sm font-medium text-gray-1000">{vec.title}</span>
                </div>
                <div className="flex shrink-0 items-center gap-2.5">
                  <span
                    className={`hidden px-1.5 py-0.5 font-mono text-[11px] md:inline ${badgeClass}`}
                  >
                    {vec.status}
                  </span>
                  <ChevronDown
                    className={`size-4 text-gray-900 transition-transform ${
                      expanded ? "rotate-180" : ""
                    }`}
                  />
                </div>
              </button>
              {expanded && (
                <div className="border-t border-gray-alpha-200 bg-background-200 px-4 py-3 text-xs">
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <div className="font-mono text-[10px] tracking-wider text-gray-900 uppercase">
                        What it verifies
                      </div>
                      <p className="mt-1 mb-0 leading-5 text-gray-1000">{vec.verifies}</p>
                    </div>
                    <div>
                      <div className="font-mono text-[10px] tracking-wider text-gray-900 uppercase">
                        Expected outcome ({vec.status})
                      </div>
                      <p className="mt-1 mb-0 leading-5 text-gray-1000">{vec.outcome}</p>
                    </div>
                  </div>
                  {vec.note && (
                    <p className="mt-2.5 mb-0 border-l-2 border-amber-500/60 pl-2.5 text-xs leading-5 text-gray-900">
                      {vec.note}
                    </p>
                  )}
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-gray-alpha-300 pt-2 font-mono text-[11px] text-gray-900">
                    <span>
                      required_capabilities: [
                      {vec.requiredCapabilities.map((c) => `"${c}"`).join(", ")}]
                    </span>
                    <span className="flex items-center gap-3">
                      <span>fixture: conformance/v0.1/{vec.id}.json</span>
                      <Link
                        className="text-gray-1000 underline underline-offset-4 hover:opacity-80"
                        href={`/docs/spec-v0.1${specRefAnchors[vec.specRef] ?? ""}`}
                      >
                        Spec {vec.specRef} →
                      </Link>
                    </span>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
