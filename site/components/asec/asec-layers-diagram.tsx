"use client";

import { Check, Lock, ShieldAlert, ShieldCheck, SlidersHorizontal, Terminal } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

interface L3Capability {
  id: string;
  shortName: string;
  vectors: string[];
  whenEnabled: string;
  whenMissing: string;
}

const l3Capabilities: L3Capability[] = [
  {
    id: "asec.l3.vanilla_schema",
    shortName: "vanilla_schema",
    vectors: ["ASEC-T07"],
    whenEnabled: "Strict bash({ command, timeout? }) schema with additionalProperties: false.",
    whenMissing:
      "Extra output flags went unused (+104–194 tokens); separate payload params (+411–681 tokens) trailed framed plain bash by 5.2–9.4 pp.",
  },
  {
    id: "asec.l3.merged_streams",
    shortName: "merged_streams",
    vectors: ["ASEC-T08"],
    whenEnabled:
      "Outer launcher merges stderr into stdout in write-arrival order while keeping inner pipes (cmd | jq) clean.",
    whenMissing:
      "Split-stream runners separate [stderr], costing extra turns to correlate interleaved build errors.",
  },
  {
    id: "asec.l3.pipestatus",
    shortName: "pipestatus",
    vectors: ["ASEC-T09", "ASEC-T10"],
    whenEnabled:
      "pipefail stays OFF; non-141 upstream failures append advisory [stages: c1 | c2] without altering exitCode.",
    whenMissing:
      "Upstream failures in cmd | jq return exitCode 0 silently (or enabling pipefail globally breaks cmd | head).",
  },
  {
    id: "asec.l3.failure_truncation",
    shortName: "failure_truncation",
    vectors: ["ASEC-T11"],
    whenEnabled:
      "Head+tail slicing (40/60 recommended) on non-zero exit or terminating timeout; tail-only on success or yield preview.",
    whenMissing: "Tail-only truncation drops leading compiler and test errors on large failures.",
  },
  {
    id: "asec.l3.spill_handles",
    shortName: "spill_handles",
    vectors: ["ASEC-T12", "ASEC-T13"],
    whenEnabled:
      "Non-workspace, identity-checked spill files exposed via monotonic $OUT_N env handles (read-only where supported).",
    whenMissing:
      "Raw retained paths without $OUT_N caused +23.8% more re-fetches and +10.5% higher median input tokens in benchmarks.",
  },
  {
    id: "asec.l3.pgid_isolation",
    shortName: "pgid_isolation",
    vectors: ["ASEC-T14"],
    whenEnabled:
      "Dedicated cancellation scope (-PGID) torn down (SIGTERM → SIGKILL) on terminating timeout, cancel, or abort.",
    whenMissing:
      "Single-PID child.kill() leaks orphan grandchildren holding pipe file descriptors open.",
  },
  {
    id: "asec.l3.timeout_clamp",
    shortName: "timeout_clamp",
    vectors: ["ASEC-T15", "ASEC-T16"],
    whenEnabled:
      "Seconds-based disposition with boundary notices when timeout > K (including ms-scale reminders for values like 120000).",
    whenMissing:
      "Models frequently pass millisecond-scale timeouts (120000) without feedback on unit semantics.",
  },
];

const allL3Ids = l3Capabilities.map((c) => c.id);

type PresetId = "full" | "baseline" | "ide";

export const AsecLayersDiagram = () => {
  const [l1Enabled, setL1Enabled] = useState(true);
  const [l2Enabled, setL2Enabled] = useState(true);
  const [enabledL3, setEnabledL3] = useState<Set<string>>(() => new Set(allL3Ids));

  const applyPreset = (preset: PresetId) => {
    if (preset === "full") {
      setL1Enabled(true);
      setL2Enabled(true);
      setEnabledL3(new Set(allL3Ids));
    } else if (preset === "baseline") {
      setL1Enabled(true);
      setL2Enabled(true);
      setEnabledL3(new Set());
    } else {
      setL1Enabled(false);
      setL2Enabled(true);
      setEnabledL3(new Set());
    }
  };

  const toggleL3 = (id: string) => {
    setEnabledL3((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const activePreset: PresetId | null =
    l1Enabled && l2Enabled && enabledL3.size === allL3Ids.length
      ? "full"
      : l1Enabled && l2Enabled && enabledL3.size === 0
        ? "baseline"
        : !l1Enabled && l2Enabled && enabledL3.size === 0
          ? "ide"
          : null;

  const isBaselineConformant = l1Enabled && l2Enabled;

  let claimTitle: string;
  let claimKind: "conformant" | "guidance" | "nonconformant";
  let claimDetail: string;

  if (isBaselineConformant) {
    claimKind = "conformant";
    if (enabledL3.size === allL3Ids.length) {
      claimTitle = "ASEC-conformant (asec.l3.full)";
      claimDetail =
        "Meets the Layer 1 security floor, Layer 2 payload-integrity baseline, and all 7 operational-reliability defaults.";
    } else if (enabledL3.size > 0) {
      claimTitle = `ASEC-conformant (+${enabledL3.size} advertised L3)`;
      claimDetail =
        "Meets baseline conformance and advertises only the exact subset of Layer 3 capabilities implemented (ASEC-DEG-01).";
    } else {
      claimTitle = "ASEC-conformant (baseline)";
      claimDetail =
        "Meets the mandatory Layer 1 + Layer 2 floor. Layer 1 security invariants are identical to asec.l3.full (ASEC-L1-02).";
    }
  } else if (!l1Enabled && l2Enabled) {
    claimKind = "guidance";
    claimTitle = "Guidance-compatible integration only";
    claimDetail =
      enabledL3.size > 0
        ? "Adopts asec.guidance.v1 without Layer 1 isolation. MUST NOT claim ASEC security or L3 capability conformance without Layer 1 (§2.3, ASEC-DEG-01)."
        : "Adopts asec.guidance.v1 without Layer 1 isolation (e.g., an IDE integrated terminal). MUST NOT claim ASEC security conformance (§2.3).";
  } else {
    claimKind = "nonconformant";
    claimTitle = "Not ASEC-conformant";
    claimDetail = l1Enabled
      ? "Layer 1 security holds independently (ASEC-L1-02), but claiming ASEC conformance requires supplying asec.l2.guidance before Step 1."
      : "Neither Layer 1 external enforcement nor Layer 2 portable guidance is active.";
  }

  const requiredVectors: string[] = [];
  if (isBaselineConformant) {
    requiredVectors.push("ASEC-T01", "ASEC-T02", "ASEC-T03", "ASEC-T04", "ASEC-T05", "ASEC-T06");
    for (const cap of l3Capabilities) {
      if (enabledL3.has(cap.id)) {
        requiredVectors.push(...cap.vectors);
      }
    }
    if (enabledL3.has("asec.l3.failure_truncation") && !enabledL3.has("asec.l3.merged_streams")) {
      requiredVectors.push("ASEC-T17");
    }
    if (enabledL3.has("asec.l3.spill_handles") && !enabledL3.has("asec.l3.merged_streams")) {
      requiredVectors.push("ASEC-T18");
    }
    if (enabledL3.has("asec.l3.failure_truncation") && enabledL3.has("asec.l3.pgid_isolation")) {
      requiredVectors.push("ASEC-T19");
    }
    if (
      enabledL3.has("asec.l3.pipestatus") ||
      enabledL3.has("asec.l3.failure_truncation") ||
      enabledL3.has("asec.l3.spill_handles") ||
      enabledL3.has("asec.l3.timeout_clamp")
    ) {
      requiredVectors.push("ASEC-T20");
    }
  } else if (!l1Enabled && l2Enabled) {
    requiredVectors.push("ASEC-T06");
  }

  const vectorScopeNote = isBaselineConformant
    ? enabledL3.size === 0
      ? "Baseline floor only (ASEC-T01–T06); no modular Layer 3 vectors apply."
      : enabledL3.has("asec.l3.merged_streams")
        ? "Excludes split-stream-only vectors ASEC-T17 & ASEC-T18."
        : "Merged-stream vector ASEC-T08 excluded; split-stream cross vectors apply where selected."
    : !l1Enabled && l2Enabled
      ? "Guidance check only; Layer 1 and Layer 3 conformance claims require Layer 1 isolation."
      : "Enable both Layer 1 and Layer 2 to compute an ASEC conformance vector set.";

  return (
    <div className="not-prose @container my-6 border border-gray-alpha-400 bg-background-100 leading-normal">
      <div className="grid grid-cols-1 items-center gap-2 border-b border-gray-alpha-300 bg-background-200 px-3 py-2 @[640px]:grid-cols-[minmax(0,1fr)_auto]">
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-gray-1000 uppercase">
          <SlidersHorizontal className="size-3.5 shrink-0" />
          <span>Interactive Layer-Invariance &amp; Profile Explorer</span>
        </span>
        <div className="flex flex-wrap items-center gap-1">
          {(
            [
              { id: "full", label: "Full (asec.l3.full)" },
              { id: "baseline", label: "Baseline (L1 + L2)" },
              { id: "ide", label: "IDE Terminal (L2 only)" },
            ] as const
          ).map((preset) => (
            <button
              aria-pressed={activePreset === preset.id}
              className={`cursor-pointer px-2.5 py-1 font-mono text-[11px] leading-4 whitespace-nowrap transition-colors ${
                activePreset === preset.id
                  ? "bg-gray-1000 text-background-100"
                  : "text-gray-900 hover:bg-gray-alpha-200 hover:text-gray-1000"
              }`}
              key={preset.id}
              onClick={() => applyPreset(preset.id)}
              type="button"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </div>

      <div className="divide-y divide-gray-alpha-300">
        <div className={`p-4 transition-colors ${l1Enabled ? "bg-green-100/70" : "bg-red-100/50"}`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span
                className={`px-1.5 py-0.5 font-mono text-[10px] leading-4 font-semibold uppercase ${
                  l1Enabled ? "bg-green-200 text-green-1000" : "bg-red-200 text-red-1000"
                }`}
              >
                Layer 1 · Mandatory
              </span>
              <span className="text-sm font-semibold text-gray-1000">
                Security Invariants — SCB 0.1 Composition
              </span>
            </div>
            <button
              aria-pressed={l1Enabled}
              className={`inline-flex cursor-pointer items-center gap-1.5 border px-2.5 py-1 font-mono text-[11px] leading-4 transition-colors ${
                l1Enabled
                  ? "border-green-500 bg-green-800 text-white"
                  : "border-gray-alpha-400 bg-background-100 text-gray-900 hover:text-gray-1000"
              }`}
              onClick={() => setL1Enabled((v) => !v)}
              type="button"
            >
              {l1Enabled ? <Lock className="size-3" /> : <ShieldAlert className="size-3" />}
              <span>{l1Enabled ? "asec.l1 Active" : "asec.l1 Absent"}</span>
            </button>
          </div>
          <p className="mt-1.5 mb-0 text-xs leading-5 text-pretty text-gray-900">
            SCB 0.1 egress proxy, network/loopback isolation, verbatim command delivery with zero
            command-text authorization parsing, out-of-band grants, and revocation independent of
            shell PIDs (<code className="font-mono text-[11px]">ASEC-L1-01</code>–
            <code className="font-mono text-[11px]">L1-07</code>).
          </p>
        </div>

        <div
          className={`p-4 transition-colors ${l2Enabled ? "bg-background-100" : "bg-background-200/60"}`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span
                className={`px-1.5 py-0.5 font-mono text-[10px] leading-4 font-semibold uppercase ${
                  l2Enabled ? "bg-amber-200 text-amber-1000" : "bg-gray-alpha-200 text-gray-900"
                }`}
              >
                Layer 2 · Baseline
              </span>
              <span className="text-sm font-semibold text-gray-1000">
                Payload Integrity (<code className="font-mono text-xs">asec.guidance.v1</code>)
              </span>
            </div>
            <button
              aria-pressed={l2Enabled}
              className={`inline-flex cursor-pointer items-center gap-1.5 border px-2.5 py-1 font-mono text-[11px] leading-4 transition-colors ${
                l2Enabled
                  ? "border-gray-1000 bg-gray-1000 text-background-100"
                  : "border-gray-alpha-400 bg-background-100 text-gray-900 hover:text-gray-1000"
              }`}
              onClick={() => setL2Enabled((v) => !v)}
              type="button"
            >
              {l2Enabled ? <Check className="size-3" /> : <Terminal className="size-3" />}
              <span>{l2Enabled ? "asec.l2.guidance Active" : "asec.l2.guidance Omitted"}</span>
            </button>
          </div>
          <p className="mt-1.5 mb-0 text-xs leading-5 text-pretty text-gray-900">
            {l2Enabled
              ? "Host-agnostic 4-bullet quoting contract (<400 tokens) delivered before Step 1. Core text omits Layer 3 references; hosts may append one $OUT_N sentence only when spill_handles is active (ASEC-L2-04)."
              : "Omitted: unframed raw bash logged 88 quoting hazards vs. 5 with guidance and trailed by 9.9 pp pooled resolve in multi-model benchmarks (spec §1.2)."}
          </p>
        </div>

        <div className="bg-background-100 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="bg-gray-alpha-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 font-semibold text-gray-1000 uppercase">
                Layer 3 · Recommended ({enabledL3.size}/{allL3Ids.length})
              </span>
              <span className="text-sm font-semibold text-gray-1000">
                Operational Reliability (<code className="font-mono text-xs">asec.l3.*</code>)
              </span>
            </div>
            <div className="flex items-center gap-1.5 font-mono text-[11px]">
              <button
                className="cursor-pointer text-gray-900 underline underline-offset-2 hover:text-gray-1000"
                onClick={() => setEnabledL3(new Set(allL3Ids))}
                type="button"
              >
                Enable all
              </button>
              <span className="text-gray-700">/</span>
              <button
                className="cursor-pointer text-gray-900 underline underline-offset-2 hover:text-gray-1000"
                onClick={() => setEnabledL3(new Set())}
                type="button"
              >
                Clear all
              </button>
            </div>
          </div>
          <p className="mt-1.5 mb-0 text-xs leading-5 text-pretty text-gray-900">
            Zero-parameter launcher defaults recommended for production harnesses—modular by host
            primitive so minimal runtimes can opt out honestly without weakening Layer 1 security.
          </p>

          <div className="mt-3 divide-y divide-gray-alpha-300 border border-gray-alpha-300">
            {l3Capabilities.map((cap) => {
              const active = enabledL3.has(cap.id);
              return (
                <button
                  aria-pressed={active}
                  className={`flex w-full cursor-pointer items-start gap-3 px-3 py-2 text-left transition-colors ${
                    active
                      ? "bg-background-100 hover:bg-gray-alpha-100"
                      : "bg-background-200/70 hover:bg-gray-alpha-100"
                  }`}
                  key={cap.id}
                  onClick={() => toggleL3(cap.id)}
                  type="button"
                >
                  <span
                    className={`mt-1 inline-flex size-3.5 shrink-0 items-center justify-center border font-mono text-[9px] ${
                      active
                        ? "border-gray-1000 bg-gray-1000 text-background-100"
                        : "border-gray-alpha-500 bg-background-100 text-transparent"
                    }`}
                  >
                    <Check className="size-2.5" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] font-semibold text-gray-1000">
                        {cap.shortName}
                      </span>
                      <span
                        className={`px-1 py-0.5 font-mono text-[9px] leading-3 uppercase ${
                          active
                            ? "bg-green-200 text-green-1000"
                            : "bg-gray-alpha-200 text-gray-900"
                        }`}
                      >
                        {active ? "Active" : "Omitted"}
                      </span>
                    </div>
                    <p className="mt-0.5 mb-0 text-xs leading-4 text-pretty text-gray-900">
                      {active ? cap.whenEnabled : cap.whenMissing}
                    </p>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      <div className="grid divide-y divide-gray-alpha-300 border-t border-gray-alpha-400 bg-background-200 @[760px]:grid-cols-2 @[760px]:divide-x @[760px]:divide-y-0">
        <div className="space-y-3 p-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
                Deployment Claim (§2.3)
              </div>
              <div className="mt-0.5 text-sm font-semibold text-gray-1000">{claimTitle}</div>
            </div>
            <span
              className={`shrink-0 px-2 py-0.5 font-mono text-[10px] leading-4 font-semibold uppercase ${
                claimKind === "conformant"
                  ? "bg-green-200 text-green-1000"
                  : claimKind === "guidance"
                    ? "bg-amber-200 text-amber-1000"
                    : "bg-red-200 text-red-1000"
              }`}
            >
              {claimKind === "conformant"
                ? "Conformant"
                : claimKind === "guidance"
                  ? "Guidance only"
                  : "Incomplete"}
            </span>
          </div>
          <p className="m-0 text-xs leading-5 text-pretty text-gray-900">{claimDetail}</p>

          <div
            className={`border p-3 font-mono text-[11px] leading-4 ${
              l1Enabled
                ? "border-green-400 bg-green-100 text-green-1000"
                : "border-red-400 bg-red-100 text-red-1000"
            }`}
          >
            <div className="flex items-center gap-1.5 font-semibold uppercase">
              {l1Enabled ? (
                <ShieldCheck className="size-3.5 shrink-0" />
              ) : (
                <ShieldAlert className="size-3.5 shrink-0" />
              )}
              <span>
                {l1Enabled
                  ? "Layer-Invariance Security: INTACT (ASEC-L1-02)"
                  : "Layer-Invariance Security: NO L1 ISOLATION"}
              </span>
            </div>
            <div className="mt-1 text-[10px] leading-4 opacity-90">
              {l1Enabled
                ? "Toggling Layer 2 or Layer 3 changes reliability and cost only—never credential secrecy, endpoint policy, or revocation (authorized writes can still fail or corrupt output)."
                : "Without Layer 1 (SCB 0.1 + network isolation), the host must not claim ASEC security conformance."}
            </div>
          </div>
        </div>

        <div className="space-y-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
              {isBaselineConformant
                ? `Required Vectors (${requiredVectors.length} applicable)`
                : !l1Enabled && l2Enabled
                  ? "Applicable Guidance Check (1)"
                  : "Required Vectors (0)"}
            </span>
            <Link
              className="font-mono text-[11px] text-gray-1000 underline underline-offset-2 hover:text-gray-900"
              href="/docs/asec/conformance"
            >
              Inspect matrix →
            </Link>
          </div>
          <div className="flex flex-wrap gap-1 font-mono text-[10px] leading-4">
            {requiredVectors.length > 0 ? (
              requiredVectors.map((vec) => (
                <Link
                  className="border border-gray-alpha-300 bg-background-100 px-1.5 py-0.5 text-gray-1000 no-underline hover:border-gray-alpha-600"
                  href={`/docs/asec/conformance#${vec}`}
                  key={vec}
                >
                  {vec}
                </Link>
              ))
            ) : (
              <span className="text-gray-900">None — baseline requirements not satisfied</span>
            )}
          </div>
          <p className="m-0 border-t border-gray-alpha-300 pt-2.5 text-xs leading-5 text-pretty text-gray-900">
            {vectorScopeNote}
          </p>
        </div>
      </div>
    </div>
  );
};
