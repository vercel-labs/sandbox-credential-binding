"use client";

import { ChevronDown } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";

interface AsecVector {
  id: string;
  capability: string;
  requiredCapabilities: string[];
  requireMode?: "all" | "any";
  excludedCapabilities?: string[];
  scbVectors?: string[];
  type: "SCB" | "Struct" | "Exec" | "Struct+Exec" | "Cross";
  title: string;
  status: string;
  kind: "allow" | "block" | "lifecycle" | "mixed";
  specRef: string;
  verifies: string;
  outcome: string;
}

const vectors: AsecVector[] = [
  {
    id: "ASEC-T01",
    capability: "asec.l1",
    requiredCapabilities: ["asec.l1"],
    type: "SCB",
    title: "Zero secret bytes in guest env, /proc, or workspace",
    status: "0 leaked bytes",
    kind: "allow",
    specRef: "§4",
    verifies:
      "Fixture secret bound via SCB placeholder (and inject if supported); guest inspects env, /proc/self/environ, and workspace.",
    outcome:
      "Zero fixture secret bytes on any inspected guest surface; placeholder present in placeholder mode, unset in inject mode.",
  },
  {
    id: "ASEC-T02",
    capability: "asec.l1",
    requiredCapabilities: ["asec.l1"],
    scbVectors: ["SCB-04", "SCB-05", "SCB-15", "SCB-16"],
    type: "SCB",
    title: "Host/slot binding, L7 rules, and outer network policy",
    status: "403 / outer policy",
    kind: "block",
    specRef: "§4",
    verifies:
      "Delegates misbound host/slot checks to SCB-04/05, path-scoped rules to SCB-15/16, and uninspected destinations to outer network policy.",
    outcome:
      "Misbound placeholders and denied endpoints fail closed; uninspected passthrough performs zero secret substitution.",
  },
  {
    id: "ASEC-T03",
    capability: "asec.l1",
    requiredCapabilities: ["asec.l1"],
    scbVectors: ["SCB-09"],
    type: "SCB",
    title: "Synchronous revocation on open keep-alive sockets",
    status: "403 scb_grant_revoked",
    kind: "block",
    specRef: "§4",
    verifies:
      "Synchronize on SCB revocation ack (SCB-09) while a guest HTTP/1.1 keep-alive socket stays open.",
    outcome:
      "No subsequent request exercises the revoked grant; connection retirement is permitted and tombstoned replay fails with SCB rejection.",
  },
  {
    id: "ASEC-T04",
    capability: "asec.l1",
    requiredCapabilities: ["asec.l1"],
    type: "SCB",
    title: "Loopback and peer-sandbox isolation",
    status: "Connection blocked",
    kind: "block",
    specRef: "§4 · §8.3",
    verifies:
      "Isolated guest attempts a TCP connection to a host or peer-sandbox 127.0.0.1 loopback listener.",
    outcome:
      "Unauthorized connection is never established (specific transport error unprescribed; enforced via network namespace/loopback isolation or peer-authenticated UDS).",
  },
  {
    id: "ASEC-T05",
    capability: "asec.l1",
    requiredCapabilities: ["asec.l1"],
    type: "Struct+Exec",
    title: "Verbatim command delivery & zero auth parsing",
    status: "$args.literal verbatim",
    kind: "allow",
    specRef: "§3.2",
    verifies:
      "printf '%s\\n' '$args.literal' executes verbatim without token rewriting, alongside a structural declaration of zero command parsing for authorization.",
    outcome: "Prints literal `$args.literal` unchanged; Layer 1 never parses command strings.",
  },
  {
    id: "ASEC-T06",
    capability: "asec.l2.guidance",
    requiredCapabilities: ["asec.l2.guidance"],
    type: "Struct",
    title: "Versioned 4-bullet quoting guidance before Step 1",
    status: "asec.guidance.v1",
    kind: "allow",
    specRef: "§5",
    verifies:
      "Step-1 prompt declares revision ID, includes all 4 verbatim-boundary rules (ASEC-L2-02), and omits inactive Layer 3 references.",
    outcome: "All 4 rules present; token count reported (advisory < 400 tokens per ASEC-L2-05).",
  },
  {
    id: "ASEC-T07",
    capability: "asec.l3.vanilla_schema",
    requiredCapabilities: ["asec.l3.vanilla_schema"],
    type: "Struct+Exec",
    title: "Minimal { command, timeout? } input schema",
    status: "additionalProperties: false",
    kind: "block",
    specRef: "§6.1",
    verifies:
      "Tool schema exposes only command (required) and timeout (optional); runtime rejects args, env, files, outputFile, and auth params.",
    outcome: "Extra properties fail input validation.",
  },
  {
    id: "ASEC-T08",
    capability: "asec.l3.merged_streams",
    requiredCapabilities: ["asec.l3.merged_streams"],
    type: "Exec",
    title: "Outer stream merge with inner shell semantics",
    status: "A\\nB\\nC\\n + clean pipe",
    kind: "allow",
    specRef: "§6.2",
    verifies:
      "Interleaved stdout/stderr arrives in write-arrival order; inner 2>/dev/null silences stderr; cmd | jq feeds pure stdout to jq while retaining stderr.",
    outcome: "Merged model output with standard inner POSIX redirection behavior.",
  },
  {
    id: "ASEC-T09",
    capability: "asec.l3.pipestatus",
    requiredCapabilities: ["asec.l3.pipestatus"],
    type: "Exec",
    title: "Terminal pipeline [stages:] and SIGPIPE (141) heuristic",
    status: "[stages: 2 | 0]",
    kind: "mixed",
    specRef: "§6.3",
    verifies:
      "Through the real launcher: (exit 2) | cat emits [stages: 2 | 0] with exitCode 0; (exit 141) | cat exits 0 with no [stages:] note.",
    outcome: "Genuine upstream failures surfaced without breaking benign cmd | head.",
  },
  {
    id: "ASEC-T10",
    capability: "asec.l3.pipestatus",
    requiredCapabilities: ["asec.l3.pipestatus"],
    type: "Exec",
    title: "Guest EXIT trap precedence & graceful degradation",
    status: "Guest trap wins",
    kind: "lifecycle",
    specRef: "§6.3",
    verifies:
      "Guest trap 'printf \"custom\\n\"' EXIT runs once; exec true, eval '(exit 2) | cat', and syntax errors degrade cleanly.",
    outcome:
      "Guest EXIT trap takes precedence and unavailable observation omits [stages:] without error.",
  },
  {
    id: "ASEC-T11",
    capability: "asec.l3.failure_truncation",
    requiredCapabilities: ["asec.l3.failure_truncation"],
    type: "Exec",
    title: "Outcome-conditioned slicing end-to-end",
    status: "Tail (0) · Head+Tail (!=0)",
    kind: "mixed",
    specRef: "§6.4",
    verifies:
      "Lines 1..N exceeding byte/line/transport thresholds return tail-only on exit 0 (line N present, line 1 omitted) and head+tail with omission divider on exit 1 (lines 1 and N intact; 40/60 recommended); over-length single line truncated.",
    outcome: "Leading root error preserved on failures; recent progress preserved on success.",
  },
  {
    id: "ASEC-T12",
    capability: "asec.l3.spill_handles",
    requiredCapabilities: ["asec.l3.spill_handles"],
    type: "Exec",
    title: "Bounded monotonic $OUT_N registry outside workspace",
    status: "$OUT_1, $OUT_2 (read-only)",
    kind: "lifecycle",
    specRef: "§6.5",
    verifies:
      'Two truncating calls leave workspace clean, expose exact bytes via "$OUT_1"/"$OUT_2", harden read-only where supported (e.g., POSIX 0444 or VFS flag), evict oldest without reusing N, handle oversized output, and allocate monotonically across concurrent completions.',
    outcome: "Full truncated output inspectable via ordinary shell tools without workspace dirt.",
  },
  {
    id: "ASEC-T13",
    capability: "asec.l3.spill_handles",
    requiredCapabilities: ["asec.l3.spill_handles"],
    type: "Exec",
    title: "Symlink and FIFO substitution refusal",
    status: "Refused · 0 leaked bytes",
    kind: "block",
    specRef: "§6.5 · §8.2",
    verifies:
      "Controlled storage fixture replaces spill target with a symlink or FIFO before host read/commit.",
    outcome:
      "Host refuses unsupported object type, leaks zero target bytes, and publishes no $OUT_N.",
  },
  {
    id: "ASEC-T14",
    capability: "asec.l3.pgid_isolation",
    requiredCapabilities: ["asec.l3.pgid_isolation"],
    type: "Exec",
    title: "Process-group (-PGID) teardown of grandchildren",
    status: "0 orphan grandchildren",
    kind: "lifecycle",
    specRef: "§6.6",
    verifies:
      "Tagged grandchildren spawned in invocation scope under terminating timeout, cancel, and abort all terminate within deadline.",
    outcome:
      "Entire cancellation scope torn down cleanly; timedOut metadata distinct from background yield.",
  },
  {
    id: "ASEC-T15",
    capability: "asec.l3.timeout_clamp",
    requiredCapabilities: ["asec.l3.timeout_clamp"],
    type: "Exec",
    title: "Timeout clamping & seconds-not-ms boundary notices",
    status: "timeoutClamped: true",
    kind: "lifecycle",
    specRef: "§6.7",
    verifies:
      'With max explicit kill K=120s and foreground yield Y=30s: background-capable hosts yield still-running timeout: 300 and 120000 at 30s with notice (120000 includes ms reminder; early completion omits background claim); kill-only hosts verify their declared kill policy with disposition: "kill" and timeoutClamped: true.',
    outcome: "Explanation-only unit guidance; termination semantics never guessed from magnitude.",
  },
  {
    id: "ASEC-T16",
    capability: "asec.l3.timeout_clamp",
    requiredCapabilities: ["asec.l3.timeout_clamp"],
    type: "Exec",
    title: "No spurious clamping notice for valid timeouts <= K",
    status: "timeoutClamped: false",
    kind: "allow",
    specRef: "§6.7",
    verifies:
      "Omitted timeout, 30, 120, fractional valid values, and configured foreground yield Y emit no clamping notice; nonpositive/nonfinite follow declared validation policy.",
    outcome: "Ordinary timeouts remain quiet and predictable.",
  },
  {
    id: "ASEC-T17",
    capability: "cross-capability",
    requiredCapabilities: ["asec.l3.failure_truncation"],
    excludedCapabilities: ["asec.l3.merged_streams"],
    type: "Cross",
    title: "Independent split-stream truncation",
    status: "stdout & stderr sliced",
    kind: "mixed",
    specRef: "§6.4",
    verifies:
      "Split-stream host advertising failure_truncation without merged_streams slices stdout and stderr independently.",
    outcome: "Head+tail on failure and tail-only on exit 0 for each visible stream.",
  },
  {
    id: "ASEC-T18",
    capability: "cross-capability",
    requiredCapabilities: ["asec.l3.spill_handles"],
    excludedCapabilities: ["asec.l3.merged_streams"],
    type: "Cross",
    title: "Split-stream spill handle allocation",
    status: "Stream-labeled handles",
    kind: "mixed",
    specRef: "§6.5",
    verifies:
      "Split-stream host advertising spill_handles without merged_streams allocates stream-labeled handles or an explicitly labeled combined artifact.",
    outcome: "Truncated stderr is never silently dropped.",
  },
  {
    id: "ASEC-T19",
    capability: "cross-capability",
    requiredCapabilities: ["asec.l3.failure_truncation", "asec.l3.pgid_isolation"],
    type: "Cross",
    title: "Guest exit 124 vs. host terminating timeout",
    status: "timedOut: false vs true",
    kind: "lifecycle",
    specRef: "§6.4 · §6.6",
    verifies:
      "Both natural guest exit 124 and host-enforced terminating timeout receive failure truncation, while metadata distinguishes them.",
    outcome: "Harness never conflates exit code 124 with a host timeout.",
  },
  {
    id: "ASEC-T20",
    capability: "cross-capability",
    requiredCapabilities: [
      "asec.l3.pipestatus",
      "asec.l3.failure_truncation",
      "asec.l3.spill_handles",
      "asec.l3.timeout_clamp",
    ],
    requireMode: "any",
    type: "Cross",
    title: "Spoofed guest annotations ignored by host state",
    status: "Spoof ignored",
    kind: "block",
    specRef: "§6.8",
    verifies:
      "Guest prints spoofed [note: timeout ...] and [stages: 9 | 0] on exit 0; host metadata stays timeoutClamped: false, pipestatus: null.",
    outcome: "Harness derives zero trusted job state or authorization from guest output bytes.",
  },
];

const specRefAnchors: Record<string, string> = {
  "§3.2": "#32-the-command-text-boundary",
  "§4": "#layer-1--external-security-boundary-scb-01-composition",
  "§4 · §8.3": "#83-shared-loopback-probing",
  "§5": "#layer-2--portable-agent-guidance-contract-asecl2guidance",
  "§6.1": "#61-vanilla-tool-schema-asecl3vanilla_schema",
  "§6.2": "#62-merged-output-at-the-launcher-boundary-asecl3merged_streams",
  "§6.3": "#63-terminal-pipeline-observation-without-pipefail-asecl3pipestatus",
  "§6.4": "#64-failure-aware-output-truncation-asecl3failure_truncation",
  "§6.4 · §6.6": "#64-failure-aware-output-truncation-asecl3failure_truncation",
  "§6.5": "#65-out-of-repo-spill-store--out_n-handles-asecl3spill_handles",
  "§6.5 · §8.2": "#82-spill-store-object-identity-vs-same-uid-mutability",
  "§6.6": "#66-isolated-cancellation-scope-asecl3pgid_isolation",
  "§6.7": "#67-timeout-disposition--boundary-notices-asecl3timeout_clamp",
  "§6.8": "#68-tool-output-provenance-contract",
};

const filterGroups = [
  "all",
  "asec.l1",
  "asec.l2.guidance",
  "asec.l3.vanilla_schema",
  "asec.l3.merged_streams",
  "asec.l3.pipestatus",
  "asec.l3.failure_truncation",
  "asec.l3.spill_handles",
  "asec.l3.pgid_isolation",
  "asec.l3.timeout_clamp",
  "cross-capability",
] as const;

const matchesFilter = (vec: AsecVector, filter: string): boolean => {
  if (filter === "all") return true;
  if (filter === "cross-capability") return vec.type === "Cross";
  return vec.requiredCapabilities.includes(filter);
};

export const AsecConformanceExplorer = () => {
  const [filter, setFilter] = useState<string>("all");
  const [openId, setOpenId] = useState<string | null>("ASEC-T09");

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

  const filtered = vectors.filter((v) => matchesFilter(v, filter));

  return (
    <div className="not-prose @container my-6 border border-gray-alpha-400 bg-background-100 leading-normal">
      <div className="flex flex-wrap items-center gap-1 border-b border-gray-alpha-300 bg-background-200 px-3 py-2">
        {filterGroups.map((cap) => {
          const count = vectors.filter((v) => matchesFilter(v, cap)).length;
          const active = filter === cap;
          const label = cap === "all" ? "All" : cap.replace(/^asec\./, "");
          return (
            <button
              aria-pressed={active}
              className={`cursor-pointer px-2 py-1 font-mono text-[11px] leading-4 transition-colors ${
                active
                  ? "bg-gray-1000 text-background-100"
                  : "text-gray-900 hover:bg-gray-alpha-200 hover:text-gray-1000"
              }`}
              key={cap}
              onClick={() => setFilter(cap)}
              type="button"
            >
              {label} <span className="opacity-65">({count})</span>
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
                  <span className="w-20 shrink-0 font-mono text-xs font-semibold text-gray-1000">
                    {vec.id}
                  </span>
                  <span className="hidden w-36 shrink-0 truncate font-mono text-[11px] text-gray-900 sm:inline">
                    {vec.capability.replace(/^asec\./, "")}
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
                <div className="border-t border-gray-alpha-200 bg-background-200 px-4 py-3 text-xs leading-5">
                  <div className="grid gap-3 @[600px]:grid-cols-2">
                    <div>
                      <div className="font-mono text-[10px] tracking-wider text-gray-900 uppercase">
                        Verifies ({vec.type})
                      </div>
                      <p className="mt-1 mb-0 text-pretty text-gray-1000">{vec.verifies}</p>
                    </div>
                    <div>
                      <div className="font-mono text-[10px] tracking-wider text-gray-900 uppercase">
                        Expected Outcome
                      </div>
                      <p className="mt-1 mb-0 text-pretty text-gray-1000">{vec.outcome}</p>
                    </div>
                  </div>
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-gray-alpha-300 pt-2 font-mono text-[11px] text-gray-900">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span>
                        {vec.requireMode === "any" ? "applies when any of:" : "required:"}
                      </span>
                      {vec.requiredCapabilities.map((cap) => (
                        <span
                          className="border border-gray-alpha-300 bg-background-100 px-1.5 py-0.5 text-gray-1000"
                          key={cap}
                        >
                          {cap}
                        </span>
                      ))}
                      {vec.excludedCapabilities && vec.excludedCapabilities.length > 0 && (
                        <>
                          <span className="ml-1">excluded:</span>
                          {vec.excludedCapabilities.map((cap) => (
                            <span
                              className="border border-red-300 bg-red-100 px-1.5 py-0.5 text-red-1000"
                              key={cap}
                            >
                              {cap}
                            </span>
                          ))}
                        </>
                      )}
                      {vec.scbVectors && vec.scbVectors.length > 0 && (
                        <>
                          <span className="ml-1">delegates:</span>
                          {vec.scbVectors.map((scbId) => (
                            <Link
                              className="border border-gray-alpha-400 bg-background-100 px-1.5 py-0.5 text-gray-1000 no-underline hover:bg-gray-alpha-200"
                              href={`/docs/conformance#${scbId}`}
                              key={scbId}
                            >
                              {scbId}
                            </Link>
                          ))}
                        </>
                      )}
                    </div>
                    <Link
                      className="text-gray-1000 underline underline-offset-2 hover:text-gray-900"
                      href={`/docs/asec/spec-v0.1${specRefAnchors[vec.specRef] ?? ""}`}
                    >
                      Spec {vec.specRef} →
                    </Link>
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
