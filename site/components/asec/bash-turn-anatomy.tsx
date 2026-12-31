"use client";

import { ArrowRight, BookOpen, Check, Globe, ShieldCheck, Terminal, Wrench } from "lucide-react";
import { type KeyboardEvent, type ReactNode, useId, useRef, useState } from "react";
import { JsonView } from "@/components/json/json-view";
import { Mono } from "./inline-code";

type StationArtifact =
  | { kind: "list"; title: string; items: readonly { id: string; text: ReactNode }[] }
  | { kind: "json"; title: string; value: unknown }
  | { kind: "code"; title: string; code: string; tone: "neutral" | "green" }
  | { kind: "result"; title: string; output: string; metadata: Record<string, unknown> };

interface TurnStation {
  id: string;
  step: string;
  label: string;
  direction: string;
  owner: string;
  headline: string;
  summary: ReactNode;
  artifact: StationArtifact;
  jobOwned: ReactNode;
  ifOmitted: ReactNode;
  securityImpact: ReactNode;
}

const stations: TurnStation[] = [
  {
    id: "prompt",
    step: "01",
    label: "Prompt Guidance",
    direction: "4 quoting rules",
    owner: "Supplied before Step 1",
    headline: "Use four verbatim-boundary rules instead of wrapper payload fields",
    summary: (
      <>
        Rather than adding JSON payload fields (<Mono>args</Mono>, <Mono>env</Mono>,{" "}
        <Mono>files</Mono>) that models bypass for quick one-liners, supply four concise quoting
        rules before Step 1: single-quoted unique-delimiter heredocs, single-quoted inline scripts,{" "}
        <Mono>--</Mono> before flag-like values, and <Mono>printf</Mono> instead of{" "}
        <Mono>echo</Mono>.
      </>
    ),
    artifact: {
      kind: "list",
      title: "Supplied once before Step 1 (~312 tokens)",
      items: [
        {
          id: "no-expand",
          text: (
            <>
              Never put backticks, <Mono>$VAR</Mono>, or <Mono>$(...)</Mono> inside{" "}
              <Mono>{'"..."'}</Mono> or <Mono>{"<<EOF"}</Mono>.
            </>
          ),
        },
        {
          id: "heredoc",
          text: (
            <>
              Pass multiline text via <Mono>{"<<'UNIQUE_EOF'"}</Mono> into{" "}
              <Mono>--body-file -</Mono>.
            </>
          ),
        },
        {
          id: "inline",
          text: (
            <>
              Run inline scripts via <Mono>{"python3 - <<'PY'"}</Mono> or single-quoted{" "}
              <Mono>{"jq '...'"}</Mono>.
            </>
          ),
        },
        {
          id: "dashdash",
          text: (
            <>
              Put <Mono>--</Mono> before values starting with <Mono>-</Mono> (use{" "}
              <Mono>printf</Mono>, not <Mono>echo</Mono>).
            </>
          ),
        },
      ],
    },
    jobOwned: "Prevents silent shell expansion and quoting corruption across every CLI.",
    ifOmitted: (
      <>
        Unframed shells silently expand <Mono>$VAR</Mono> and backticks with <Mono>exitCode 0</Mono>
        .
      </>
    ),
    securityImpact: "None — quoting mistakes stay inside already-approved authority.",
  },
  {
    id: "tool",
    step: "02",
    label: "Tool Interface",
    direction: "command, timeout?",
    owner: "Verbatim shell input",
    headline: "Minimal shell schema delivered byte-for-byte verbatim",
    summary: (
      <>
        No command parser, no regex allowlist, no per-call <Mono>scopes</Mono> parameter, and no{" "}
        <Mono>$args</Mono> token preprocessor. The model writes ordinary Unix pipelines with{" "}
        <Mono>git</Mono>, <Mono>gh</Mono>, <Mono>jq</Mono>, and <Mono>grep</Mono>, and the host
        passes <Mono>command</Mono> untouched to Bash.
      </>
    ),
    artifact: {
      kind: "json",
      title: "Exact tool call from the model",
      value: {
        tool: "bash",
        input: {
          command: "gh pr comment 42 -F - <<'EOF_9F2A'\nTested `pnpm test` ($PRICE).\nEOF_9F2A",
        },
      },
    },
    jobOwned: "Keeps the tool schema small and composable with any CLI or pipe.",
    ifOmitted: (
      <>
        Adding <Mono>scopes</Mono> or payload fields adds schema tokens and invites over-scoping.
      </>
    ),
    securityImpact: "Auth parameters are absent by design; command text is never trusted.",
  },
  {
    id: "launcher",
    step: "03",
    label: "Host Launcher",
    direction: "Launcher defaults",
    owner: "Optional zero-parameter runtime",
    headline: "Handle common Unix failure modes at the launcher boundary",
    summary: (
      <>
        Instead of exposing optional flags like <Mono>mergeStderr</Mono> or <Mono>outputFile</Mono>,
        the launcher merges output in write-arrival order, keeps <Mono>pipefail</Mono> off while
        surfacing <Mono>[stages:]</Mono> on real upstream errors, preserves leading lines on
        failures, saves long output to <Mono>$OUT_N</Mono>, kills process groups (<Mono>-PGID</Mono>
        ), and clarifies timeout units.
      </>
    ),
    artifact: {
      kind: "list",
      title: "Automatic defaults around the guest shell",
      items: [
        {
          id: "merge",
          text: (
            <>
              <Mono>stdout</Mono> + <Mono>stderr</Mono> merged (inner <Mono>cmd | jq</Mono> keeps
              pure <Mono>stdout</Mono>).
            </>
          ),
        },
        {
          id: "pipe",
          text: (
            <>
              <Mono>pipefail</Mono> off (<Mono>cmd | head</Mono> stays green) with advisory{" "}
              <Mono>[stages: c1 | c2]</Mono>.
            </>
          ),
        },
        {
          id: "spill",
          text: (
            <>
              <Mono>exit != 0</Mono> keeps head+tail; full log saved as read-only{" "}
              <Mono>$OUT_1</Mono>.
            </>
          ),
        },
        {
          id: "pgid",
          text: (
            <>
              Terminating timeouts tear down the full <Mono>-PGID</Mono> process group.
            </>
          ),
        },
      ],
    },
    jobOwned: "Cuts down retries, blind truncation, and orphan background processes.",
    ifOmitted: "More retries and higher token spend — no effect on security.",
    securityImpact: "None — every launcher default is optional and decoupled from auth.",
  },
  {
    id: "edge",
    step: "04",
    label: "Network Edge",
    direction: "SCB egress proxy",
    owner: "Out-of-band approval + proxy",
    headline: "Credentials and policy stay outside the sandbox",
    summary: (
      <>
        Inside the sandbox, <Mono>GH_TOKEN</Mono> holds only an opaque per-sandbox placeholder. When{" "}
        <Mono>gh</Mono> dials <Mono>api.github.com</Mono>, the external SCB proxy verifies the host,
        auth header slot, L7 endpoint rules, and grant TTL, then swaps in the real token on the
        wire. Revocation cuts off open connections immediately.
      </>
    ),
    artifact: {
      kind: "code",
      title: "What crosses the wire vs. what lives in the sandbox",
      tone: "green",
      code: `Inside sandbox:
  GH_TOKEN=scb_ph_v1_7f3c9a2e1b8d4056...

Proxy check:
  POST /repos/acme/app/issues/42/comments -> allowed

Upstream wire:
  Authorization: Bearer ghp_live_...

If revoked (even on open keep-alive sockets):
  403 scb_grant_revoked`,
    },
    jobOwned: "Enforces credential secrecy, endpoint policy, and synchronous revocation.",
    ifOmitted: "Not ASEC-conformant — sandbox code holds raw credentials.",
    securityImpact: "Mandatory floor: holds even if the shell command is adversarial.",
  },
  {
    id: "result",
    step: "05",
    label: "Back to Model",
    direction: "Output + metadata",
    owner: "Three-tier provenance",
    headline: "Return diagnostics without deriving host state from guest text",
    summary: (
      <>
        The model receives merged output, any advisory <Mono>[stages:]</Mono> hint, and host
        annotations (<Mono>$OUT_1</Mono>, timeout notices) sourced strictly from internal execution
        metadata rather than parsing guest <Mono>stdout</Mono>. Even if a command prints fake
        bracketed notes, host state is unchanged.
      </>
    ),
    artifact: {
      kind: "result",
      title: "Returned to the model for the next turn",
      output: "https://github.com/acme/app/pull/42#c-99",
      metadata: {
        status: "completed",
        exitCode: 0,
        timedOut: false,
        outVar: null,
      },
    },
    jobOwned: "Provides actionable next-step clues without spoofable control channels.",
    ifOmitted: (
      <>
        Spoofed output could mislead harnesses that scrape <Mono>stdout</Mono> text.
      </>
    ),
    securityImpact: "Guest output remains untrusted evidence; host never acts on text alone.",
  },
];

const stationIcons = {
  prompt: BookOpen,
  tool: Terminal,
  launcher: Wrench,
  edge: ShieldCheck,
  result: Globe,
} as const;

export const BashTurnAnatomy = () => {
  const [activeId, setActiveId] = useState<string>("edge");
  const baseId = useId();
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const active = stations.find((s) => s.id === activeId) ?? stations[0];

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") nextIndex = (index + 1) % stations.length;
    else if (event.key === "ArrowLeft") nextIndex = (index - 1 + stations.length) % stations.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = stations.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    setActiveId(stations[nextIndex].id);
    tabRefs.current[nextIndex]?.focus();
  };

  return (
    <div className="not-prose @container my-8 border border-gray-alpha-400 bg-background-100 leading-normal">
      {/* Top header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-alpha-300 bg-background-200 px-4 py-2.5">
        <span className="font-mono text-[11px] leading-4 font-semibold tracking-wider text-gray-1000 uppercase">
          Anatomy of One Plain <code className="normal-case">bash</code> Turn
        </span>
        <span className="font-mono text-[11px] leading-4 text-gray-900">
          Click any stop to see what job lives there
        </span>
      </div>

      {/* 5-station horizontal journey strip */}
      <div
        aria-label="Boundaries in a single bash turn"
        className="grid grid-cols-1 divide-y divide-gray-alpha-300 border-b border-gray-alpha-300 @[540px]:grid-cols-5 @[540px]:divide-x @[540px]:divide-y-0"
        role="tablist"
      >
        {stations.map((station, idx) => {
          const selected = station.id === active.id;
          const Icon = stationIcons[station.id as keyof typeof stationIcons];
          const isEdge = station.id === "edge";

          return (
            <button
              aria-controls={`${baseId}-panel`}
              aria-selected={selected}
              className={`group relative flex cursor-pointer flex-col items-start justify-start gap-1 p-3 text-left transition-colors ${
                selected
                  ? isEdge
                    ? "bg-green-900 text-white"
                    : "bg-gray-1000 text-background-100"
                  : isEdge
                    ? "bg-green-100/60 text-gray-1000 hover:bg-green-100"
                    : "bg-background-100 text-gray-1000 hover:bg-background-200"
              }`}
              id={`${baseId}-tab-${station.id}`}
              key={station.id}
              onClick={() => setActiveId(station.id)}
              onKeyDown={(event) => handleTabKeyDown(event, idx)}
              ref={(node) => {
                tabRefs.current[idx] = node;
              }}
              role="tab"
              tabIndex={selected ? 0 : -1}
              type="button"
            >
              <div className="flex w-full items-center justify-between gap-1 font-mono text-[10px] leading-4">
                <span className="inline-flex items-center gap-1 font-semibold tracking-wider uppercase opacity-80">
                  <Icon className="size-3 shrink-0" />
                  <span>{station.step}</span>
                </span>
                {idx < stations.length - 1 && (
                  <ArrowRight className="hidden size-3 opacity-45 @[540px]:block" />
                )}
              </div>
              <div className="text-xs leading-4 font-semibold">{station.label}</div>
              <div
                className={`font-mono text-[10px] leading-3.5 whitespace-nowrap ${
                  selected ? "opacity-80" : isEdge ? "text-green-900" : "text-gray-900"
                }`}
              >
                {station.direction}
              </div>
            </button>
          );
        })}
      </div>

      {/* Focused station detail */}
      <div
        aria-labelledby={`${baseId}-tab-${active.id}`}
        className="grid divide-y divide-gray-alpha-300 @[600px]:grid-cols-[minmax(0,0.92fr)_minmax(0,1.15fr)] @[600px]:divide-x @[600px]:divide-y-0"
        id={`${baseId}-panel`}
        role="tabpanel"
      >
        {/* Left: Plain-English explanation */}
        <div className="flex min-w-0 flex-col justify-between p-5">
          <div>
            <div className="flex items-center gap-2 font-mono text-[11px] leading-4">
              <span className="bg-gray-alpha-200 px-1.5 py-0.5 font-semibold text-gray-1000">
                {active.step}
              </span>
              <span className="truncate text-gray-900">{active.owner}</span>
            </div>
            <h3 className="mt-3 text-base leading-6 font-semibold tracking-[-0.015em] text-gray-1000">
              {active.headline}
            </h3>
            <p className="mt-2 mb-0 text-sm leading-6 text-pretty text-gray-900">
              {active.summary}
            </p>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-2 border-t border-gray-alpha-300 pt-3.5 text-xs leading-5">
            <div className="flex items-start gap-2">
              <span className="flex h-5 shrink-0 items-center">
                <Check className="size-3.5 text-green-800" />
              </span>
              <span className="text-pretty text-gray-1000">
                <strong className="font-medium">Job owned:</strong> {active.jobOwned}
              </span>
            </div>
            <div className="flex items-start gap-2">
              <span className="flex h-5 w-3.5 shrink-0 items-center justify-center text-gray-800">
                ·
              </span>
              <span className="text-pretty text-gray-900">
                <strong className="font-medium text-gray-1000">If omitted:</strong>{" "}
                {active.ifOmitted}
              </span>
            </div>
          </div>
        </div>

        {/* Right: Concrete artifact & security invariance bar */}
        <div className="flex min-w-0 flex-col justify-between bg-background-200/40 p-5">
          <div className="min-w-0">
            {active.artifact.kind === "json" ? (
              <JsonView
                identity={`bash-turn-${active.id}`}
                label={active.artifact.title}
                value={active.artifact.value}
              />
            ) : active.artifact.kind === "list" ? (
              <div className="border border-gray-alpha-300 bg-background-100">
                <div className="border-b border-gray-alpha-300 bg-background-200 px-3 py-1.5 text-[11px] leading-4 text-gray-900">
                  {active.artifact.title}
                </div>
                <ul className="m-0 divide-y divide-gray-alpha-300 p-0 text-xs leading-5 text-gray-1000">
                  {active.artifact.items.map((item) => (
                    <li className="flex items-start gap-2 px-3 py-2" key={item.id}>
                      <span
                        aria-hidden="true"
                        className="flex h-5 shrink-0 items-center text-gray-800"
                      >
                        ·
                      </span>
                      <span className="text-pretty">{item.text}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : active.artifact.kind === "code" ? (
              <div
                className={`border ${
                  active.artifact.tone === "green"
                    ? "border-green-400 bg-green-100/50"
                    : "border-gray-alpha-300 bg-background-100"
                }`}
              >
                <div
                  className={`border-b px-3 py-1.5 text-[11px] leading-4 ${
                    active.artifact.tone === "green"
                      ? "border-green-400/70 bg-green-100/70 text-green-1000"
                      : "border-gray-alpha-300 bg-background-200 text-gray-900"
                  }`}
                >
                  {active.artifact.title}
                </div>
                <pre className="scb-no-scrollbar m-0 overflow-x-auto p-3.5 font-mono text-[11px] leading-5 whitespace-pre text-gray-1000">
                  <code>{active.artifact.code}</code>
                </pre>
              </div>
            ) : (
              <div className="space-y-2.5">
                <div className="border border-amber-400 bg-amber-100/40">
                  <div className="border-b border-amber-400/60 bg-amber-100/70 px-3 py-1.5 text-[11px] leading-4 text-amber-1000">
                    Guest <code className="font-mono">stdout</code> (untrusted)
                  </div>
                  <pre className="scb-no-scrollbar m-0 overflow-x-auto p-3 font-mono text-[11px] leading-5 whitespace-pre text-gray-1000">
                    <code>{active.artifact.output}</code>
                  </pre>
                </div>
                <JsonView
                  identity="bash-turn-result-metadata"
                  label="Trusted host metadata"
                  value={active.artifact.metadata}
                />
              </div>
            )}
          </div>

          <div
            className={`mt-4 flex items-start gap-2 border p-3 text-xs leading-5 ${
              active.id === "edge"
                ? "border-green-400 bg-green-100 text-green-1000"
                : "border-gray-alpha-300 bg-background-100 text-gray-900"
            }`}
          >
            <span className="flex h-5 shrink-0 items-center">
              <ShieldCheck
                className={`size-3.5 ${active.id === "edge" ? "text-green-900" : "text-gray-900"}`}
              />
            </span>
            <div className="text-pretty">
              <strong className="font-medium text-gray-1000">Security impact:</strong>{" "}
              {active.securityImpact}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
