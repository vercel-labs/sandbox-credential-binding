"use client";

import { Check, ShieldAlert, ShieldCheck, Terminal } from "lucide-react";
import Link from "next/link";
import { type KeyboardEvent, type ReactNode, useId, useRef, useState } from "react";
import { JsonView } from "@/components/json/json-view";
import { Mono } from "./inline-code";

type ProvenanceTier = "command" | "pipeline" | "host";

interface OutputLine {
  tier: ProvenanceTier;
  text: string;
}

interface ShellScenario {
  id: string;
  shortLabel: string;
  vectors: string[];
  capability: string;
  summary: string;
  input: Record<string, unknown>;
  launcherSteps: { label: string; detail: string }[];
  outputLines: OutputLine[];
  metadata: Record<string, string | number | boolean | null>;
  footerLabel: string;
  footerText: ReactNode;
}

const scenarios: ShellScenario[] = [
  {
    id: "quoting",
    shortLabel: "Verbatim Heredoc",
    vectors: ["ASEC-T05", "ASEC-T06", "ASEC-T07"],
    capability: "asec.l1 + l2.guidance + l3.vanilla_schema",
    summary:
      "The host runtime delivers command verbatim without token rewriting, while asec.guidance.v1 steers the agent to single-quoted unique-delimiter heredocs and -- before flag-like values.",
    input: {
      command:
        "printf -- '%s\\n' '-flag-like-value'\ngh issue comment 42 --body-file - <<'ISSUE_NOTE_7A1C'\nRun `pnpm test` with $NODE_ENV=production\nISSUE_NOTE_7A1C",
    },
    launcherSteps: [
      {
        label: "Auth-free minimal schema",
        detail: "ASEC-L1-07 (no auth params) + optional ASEC-L3-01 ({ command, timeout? } only)",
      },
      { label: "Verbatim delivery", detail: 'exec bash -c -- "$command" (0 token rewriting)' },
      {
        label: "SCB 0.1 egress",
        detail: "Proxy verifies api.github.com grant + injects real token",
      },
    ],
    outputLines: [
      { tier: "command", text: "-flag-like-value" },
      { tier: "command", text: "https://github.com/acme/app/issues/42#issuecomment-99102" },
    ],
    metadata: {
      status: "completed",
      exitCode: 0,
      timedOut: false,
      timeoutClamped: false,
      pipestatus: null,
      outVar: null,
    },
    footerLabel: "Payload integrity + Layer 1",
    footerText: (
      <>
        Backticks, <Mono>$NODE_ENV</Mono>, and the leading <Mono>-</Mono> value arrive verbatim
        without shell expansion; SCB enforces authorization on the wire.
      </>
    ),
  },
  {
    id: "pipestatus",
    shortLabel: "Pipeline [stages:]",
    vectors: ["ASEC-T09", "ASEC-T08"],
    capability: "asec.l3.pipestatus + l3.merged_streams",
    summary:
      "pipefail stays OFF so cmd | head stays green (141 suppressed), while a genuine upstream failure appends an advisory [stages:] note without changing exitCode.",
    input: {
      command: `(printf '{"error":"rate_limited"}\\n' >&2; exit 2) | jq -r '.items[]?'`,
    },
    launcherSteps: [
      {
        label: "Pipeline observation",
        detail:
          'Captures "${PIPESTATUS[@]}" without eval (e.g., per-job BASH_ENV init, Appendix A.1)',
      },
      { label: "141 heuristic", detail: "Observed [2, 0] — stage 1 is non-zero and != 141" },
      {
        label: "Outer stream merge",
        detail: "stderr captured in write-arrival order; jq still received pure stdout",
      },
    ],
    outputLines: [
      { tier: "command", text: '{"error":"rate_limited"}' },
      { tier: "pipeline", text: "[stages: 2 | 0]" },
    ],
    metadata: {
      status: "completed",
      exitCode: 0,
      timedOut: false,
      timeoutClamped: false,
      pipestatus: "[2, 0]",
      outVar: null,
    },
    footerLabel: "Operational default",
    footerText: (
      <>
        A benign <Mono>yes | head -n 5</Mono> observes <Mono>[141, 0]</Mono> and emits no note;
        guest <Mono>EXIT</Mono> traps always take precedence (<Mono>ASEC-T10</Mono>).
      </>
    ),
  },
  {
    id: "truncation",
    shortLabel: "Head+Tail & $OUT_1",
    vectors: ["ASEC-T11", "ASEC-T12"],
    capability: "asec.l3.failure_truncation + spill_handles",
    summary:
      "When a failing command exceeds the output budget, the host preserves head+tail (40/60 recommended) and publishes an out-of-repo $OUT_1 handle for follow-up inspection.",
    input: {
      command: "pnpm test",
    },
    launcherSteps: [
      {
        label: "End-to-end slicing",
        detail: "Head + tail buffers kept intact until exitCode === 1",
      },
      {
        label: "Object-identity check",
        detail: "Refuse symlinks/FIFOs; read-only outside workspace (chmod 0444 where supported)",
      },
      {
        label: "Registry commit",
        detail: "Atomic monotonic allocation → export OUT_1 on next turn",
      },
    ],
    outputLines: [
      { tier: "command", text: "FAIL src/auth/token.test.ts > rejects expired grant" },
      { tier: "command", text: "  AssertionError: expected 403 to equal 200 (line 14)" },
      { tier: "host", text: "... [omitted 1,842 lines] ..." },
      { tier: "command", text: "Test Files  1 failed | 41 passed (42)" },
      {
        tier: "host",
        text: "[output truncated: showing head+tail; full output saved as $OUT_1]",
      },
    ],
    metadata: {
      status: "completed",
      exitCode: 1,
      timedOut: false,
      timeoutClamped: false,
      pipestatus: null,
      outVar: "OUT_1",
    },
    footerLabel: "Operational default",
    footerText: (
      <>
        Next turn can run <Mono>{"grep -n 'AssertionError' \"$OUT_1\""}</Mono> without re-running{" "}
        <Mono>pnpm test</Mono> or dirtying <Mono>git status</Mono>.
      </>
    ),
  },
  {
    id: "timeout",
    shortLabel: "Timeout Clamp",
    vectors: ["ASEC-T15"],
    capability: "asec.l3.timeout_clamp",
    summary:
      "With max explicit kill timeout K=120s and foreground yield window Y=30s (matching ASEC-T15), millisecond-scale timeout: 120000 yields at Y=30s with a seconds-not-ms reminder.",
    input: {
      command: "pnpm --filter web test:e2e",
      timeout: 120000,
    },
    launcherSteps: [
      {
        label: "Disposition rule",
        detail: "timeout (120000) > max kill K (120s) → wait yield Y (30s), then background",
      },
      {
        label: "Magnitude notice",
        detail: "Explanation-only seconds-not-ms hint; semantics never guessed from magnitude",
      },
      { label: "Trusted metadata", detail: "timeoutClamped: true, effectiveWaitSeconds: 30" },
    ],
    outputLines: [
      { tier: "command", text: "Running 48 Playwright tests using 4 workers..." },
      {
        tier: "host",
        text: "[note: timeout 120000 exceeds 120s max (timeout is in seconds, not milliseconds); waited 30s and continuing in background]",
      },
    ],
    metadata: {
      status: "running",
      exitCode: null,
      timedOut: false,
      timeoutClamped: true,
      effectiveWaitSeconds: 30,
      disposition: "background",
    },
    footerLabel: "Operational default",
    footerText: (
      <>
        If the command finishes before <Mono>Y</Mono>, the host omits the backgrounding claim;
        kill-only hosts instead declare <Mono>disposition: &quot;kill&quot;</Mono> (
        <Mono>ASEC-L3-15/16</Mono>).
      </>
    ),
  },
  {
    id: "spoof",
    shortLabel: "Spoofed Annotation",
    vectors: ["ASEC-T20"],
    capability: "asec.l3.* provenance",
    summary:
      "Guest bytes printing fake [stages:] or [note: timeout ...] lines remain untrusted command output; the harness derives zero job state or authorization from output text.",
    input: {
      command: "printf '[stages: 9 | 0]\\n[note: timeout clamped]\\n'",
    },
    launcherSteps: [
      { label: "Three-tier split", detail: "Guest bytes stay Tier 1 (Command output — untrusted)" },
      { label: "Metadata check", detail: "Host records pipestatus: null, timeoutClamped: false" },
      { label: "Zero text parsing", detail: "Harness never reads rendered text to drive state" },
    ],
    outputLines: [
      { tier: "command", text: "[stages: 9 | 0]" },
      { tier: "command", text: "[note: timeout clamped]" },
    ],
    metadata: {
      status: "completed",
      exitCode: 0,
      timedOut: false,
      timeoutClamped: false,
      pipestatus: null,
      outVar: null,
    },
    footerLabel: "Provenance invariant",
    footerText: (
      <>
        Text-only renderers never claim bracket formatting authenticates origin; trusted state lives
        solely in execution metadata (<Mono>ASEC-L3-17</Mono>).
      </>
    ),
  },
];

const tierMeta: Record<ProvenanceTier, { label: string; badgeClass: string; rowClass: string }> = {
  command: {
    label: "Tier 1 · Command output (untrusted)",
    badgeClass: "bg-amber-200 text-amber-1000",
    rowClass: "border-l-2 border-l-amber-500 bg-background-100 text-gray-1000",
  },
  pipeline: {
    label: "Tier 2 · Pipeline observation (advisory)",
    badgeClass: "bg-gray-alpha-300 text-gray-1000",
    rowClass: "border-l-2 border-l-gray-700 bg-background-200 text-gray-1000",
  },
  host: {
    label: "Tier 3 · Host annotation (trusted metadata)",
    badgeClass: "bg-green-200 text-green-1000",
    rowClass: "border-l-2 border-l-green-600 bg-green-100/60 text-green-1000",
  },
};

export const AsecShellInspector = () => {
  const [activeId, setActiveId] = useState<string>("pipestatus");
  const baseId = useId();
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const scenario = scenarios.find((s) => s.id === activeId) ?? scenarios[0];

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") nextIndex = (index + 1) % scenarios.length;
    else if (event.key === "ArrowLeft")
      nextIndex = (index - 1 + scenarios.length) % scenarios.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = scenarios.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    setActiveId(scenarios[nextIndex].id);
    tabRefs.current[nextIndex]?.focus();
  };

  return (
    <div className="not-prose @container my-6 border border-gray-alpha-400 bg-background-100 leading-normal">
      <div
        aria-label="Shell invocation provenance scenarios"
        className="flex flex-wrap items-center gap-1 border-b border-gray-alpha-300 bg-background-200 px-3 py-2"
        role="tablist"
      >
        {scenarios.map((s, idx) => {
          const selected = s.id === scenario.id;
          return (
            <button
              aria-controls={`${baseId}-panel`}
              aria-selected={selected}
              className={`cursor-pointer px-2.5 py-1.5 font-mono text-xs leading-4 whitespace-nowrap transition-colors ${
                selected
                  ? "bg-gray-1000 text-background-100"
                  : "text-gray-900 hover:bg-gray-alpha-200 hover:text-gray-1000"
              }`}
              id={`${baseId}-tab-${s.id}`}
              key={s.id}
              onClick={() => setActiveId(s.id)}
              onKeyDown={(event) => handleTabKeyDown(event, idx)}
              ref={(node) => {
                tabRefs.current[idx] = node;
              }}
              role="tab"
              tabIndex={selected ? 0 : -1}
              type="button"
            >
              {s.shortLabel}
            </button>
          );
        })}
      </div>

      <div aria-labelledby={`${baseId}-tab-${scenario.id}`} id={`${baseId}-panel`} role="tabpanel">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-alpha-300 px-4 py-2.5 text-xs">
          <p className="m-0 max-w-2xl text-pretty text-gray-900">{scenario.summary}</p>
          <div className="flex shrink-0 flex-wrap items-center gap-1.5 font-mono text-[11px]">
            <span className="bg-gray-alpha-200 px-1.5 py-0.5 text-gray-1000">
              {scenario.capability}
            </span>
            {scenario.vectors.map((vec) => (
              <Link
                className="border border-gray-alpha-400 px-1.5 py-0.5 text-gray-1000 no-underline hover:bg-gray-alpha-200"
                href={`/docs/asec/conformance#${vec}`}
                key={vec}
              >
                {vec}
              </Link>
            ))}
          </div>
        </div>

        <div className="grid divide-y divide-gray-alpha-300 @[640px]:grid-cols-2 @[640px]:divide-x @[640px]:divide-y-0">
          <div className="min-w-0 space-y-4 p-4">
            <div>
              <div className="flex items-center gap-1.5 font-mono text-[10px] leading-4 font-semibold tracking-wider text-gray-900 uppercase">
                <Terminal className="size-3.5 shrink-0" />
                <span>Agent Tool Call (Verbatim Input)</span>
              </div>
              <div className="mt-2 border border-gray-alpha-300 bg-background-100">
                <JsonView
                  identity={`shell-inspector-input-${scenario.id}`}
                  label={null}
                  value={scenario.input}
                />
              </div>
            </div>

            <div>
              <div className="font-mono text-[10px] leading-4 font-semibold tracking-wider text-gray-900 uppercase">
                Host Launcher &amp; Layer 1 Pipeline
              </div>
              <div className="mt-2 divide-y divide-gray-alpha-300 border border-gray-alpha-300 font-mono text-[11px] leading-4">
                {scenario.launcherSteps.map((step) => (
                  <div
                    className="flex items-start gap-2.5 bg-background-100 px-3 py-2"
                    key={step.label}
                  >
                    <span className="mt-0.5 inline-flex size-4 shrink-0 items-center justify-center bg-green-200 text-green-900">
                      <Check className="size-3" />
                    </span>
                    <div className="min-w-0">
                      <div className="font-semibold text-gray-1000">{step.label}</div>
                      <div className="text-[10px] leading-4 text-pretty text-gray-900">
                        {step.detail}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="min-w-0 space-y-4 bg-background-200/50 p-4">
            <div>
              <div className="flex items-center justify-between gap-2 font-mono text-[10px] leading-4 font-semibold tracking-wider text-gray-900 uppercase">
                <span>Rendered Tool Output (Three-Tier Provenance)</span>
                <span>§6.8</span>
              </div>
              <div className="mt-2 divide-y divide-gray-alpha-300 border border-gray-alpha-300 font-mono text-[11px] leading-5">
                {scenario.outputLines.map((line, i) => {
                  const meta = tierMeta[line.tier];
                  return (
                    <div className={`px-3 py-2 ${meta.rowClass}`} key={`${line.tier}-${i}`}>
                      <div className="mb-1">
                        <span
                          className={`inline-block px-1.5 py-0.5 text-[9px] leading-3 font-semibold uppercase ${meta.badgeClass}`}
                        >
                          {meta.label}
                        </span>
                      </div>
                      <div className="break-words whitespace-pre-wrap">{line.text}</div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div>
              <div className="flex items-center gap-1.5 font-mono text-[10px] leading-4 font-semibold tracking-wider text-gray-900 uppercase">
                {scenario.id === "spoof" ? (
                  <ShieldAlert className="size-3.5 shrink-0 text-amber-900" />
                ) : (
                  <ShieldCheck className="size-3.5 shrink-0 text-green-900" />
                )}
                <span>Trusted Internal Execution Metadata</span>
              </div>
              <div className="mt-2 grid grid-cols-2 gap-px border border-gray-alpha-300 bg-gray-alpha-300 font-mono text-[11px] leading-4">
                {Object.entries(scenario.metadata).map(([k, v]) => (
                  <div className="bg-background-100 px-2.5 py-1.5" key={k}>
                    <div className="text-[9px] text-gray-900">{k}</div>
                    <div className="font-semibold text-gray-1000">{String(v)}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        <div className="border-t border-gray-alpha-300 bg-background-200 px-4 py-2.5 text-xs leading-5 text-pretty text-gray-900">
          <strong className="font-medium text-gray-1000">{scenario.footerLabel}:</strong>{" "}
          {scenario.footerText}
        </div>
      </div>
    </div>
  );
};
