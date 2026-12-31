"use client";

import { AlertTriangle, Check, Terminal, X } from "lucide-react";
import { type KeyboardEvent, type ReactNode, useId, useRef, useState } from "react";
import { Mono } from "./inline-code";

interface TerminalMoment {
  id: string;
  num: string;
  label: string;
  situation: ReactNode;
  naiveTitle: string;
  naiveCommand: string;
  naiveExit: string;
  naiveOutput: string;
  naiveNextTurn: ReactNode;
  asecTitle: string;
  asecCommand: string;
  asecExit: string;
  asecOutput: string;
  asecNextTurn: ReactNode;
}

const moments: TerminalMoment[] = [
  {
    id: "quoting",
    num: "01",
    label: "Quoting",
    situation: (
      <>
        Agent comments on a PR with backticks and a literal <Mono>$PRICE</Mono> variable.
      </>
    ),
    naiveTitle: "Unframed double quotes",
    naiveCommand: '$ gh pr comment 42 \\\n    --body "Fix $PRICE; `pnpm test`"',
    naiveExit: "exit 0 (silent corruption)",
    naiveOutput: `https://github.com/acme/app/pull/42#c-88

# What actually got posted:
Fix ; > @acme/app@1.0 test ... 42 passed`,
    naiveNextTurn:
      "Model thinks the comment succeeded. The literal text is silently mangled on GitHub.",
    asecTitle: "Single-quoted unique-delimiter heredoc",
    asecCommand: `$ gh pr comment 42 -F - <<'EOF_9F2A'
Fix $PRICE; run \`pnpm test\`
EOF_9F2A`,
    asecExit: "exit 0 (exact bytes)",
    asecOutput: `https://github.com/acme/app/pull/42#c-89

# What actually got posted:
Fix $PRICE; run \`pnpm test\``,
    asecNextTurn:
      "Exact literal bytes arrive on the first call with no wrapper parameters or retry turn.",
  },
  {
    id: "pipes",
    num: "02",
    label: "Pipelines",
    situation: (
      <>
        Agent pipes a command into <Mono>head</Mono> or <Mono>jq</Mono>.
      </>
    ),
    naiveTitle: "Global pipefail ON (or blind OFF)",
    naiveCommand: `$ set -o pipefail && pnpm test | head -n 40
# ...or with pipefail OFF:
$ gh api /repos/acme/app/issues | jq '.[].title'`,
    naiveExit: "exit 141 / silent exit 0",
    naiveOutput: `# With pipefail ON:
exitCode: 141 (SIGPIPE when head closes early)

# With pipefail OFF and no observation:
(empty output) — exitCode: 0 despite gh exit 1`,
    naiveNextTurn: (
      <>
        Either benign <Mono>| head</Mono> commands crash and force rewrites, or broken upstream
        calls fail silently.
      </>
    ),
    asecTitle: "pipefail OFF + advisory [stages:] note",
    asecCommand: `$ pnpm test | head -n 40   # 141 suppressed -> exit 0
$ gh api /repos/acme/app/issues | jq '.[].title'`,
    asecExit: "exit 0 + [stages: 1 | 0]",
    asecOutput: `gh: HTTP 403 Forbidden (rate limit)
[stages: 1 | 0]`,
    asecNextTurn: (
      <>
        <Mono>cmd | head</Mono> stays green, and genuine upstream failures surface immediately
        without altering <Mono>exitCode</Mono>.
      </>
    ),
  },
  {
    id: "truncation",
    num: "03",
    label: "Long Failures",
    situation: "A 2,000-line test suite fails on line 14 and prints a long summary at the end.",
    naiveTitle: "Tail-only truncation, no handle",
    naiveCommand: "$ pnpm test",
    naiveExit: "exit 1",
    naiveOutput: `... [truncated first 1,960 lines] ...
 PASS src/utils/format.test.ts (12ms)
 PASS src/utils/slug.test.ts (9ms)
Test Files  1 failed | 41 passed (42)`,
    naiveNextTurn: (
      <>
        The failing assertion at line 14 was thrown away. Model has to re-run <Mono>pnpm test</Mono>{" "}
        piped to <Mono>head</Mono> or <Mono>grep</Mono>.
      </>
    ),
    asecTitle: "Failure head+tail + out-of-repo $OUT_1",
    asecCommand: "$ pnpm test",
    asecExit: "exit 1 · $OUT_1 saved",
    asecOutput: `FAIL src/auth/token.test.ts (line 14)
  AssertionError: expected 403, got 200
... [omitted 1,918 lines] ...
Test Files  1 failed | 41 passed (42)
[truncated: head+tail; saved as $OUT_1]`,
    asecNextTurn: (
      <>
        Model sees the root error immediately—and can inspect details with{" "}
        <Mono>{'grep -n token "$OUT_1"'}</Mono> in 0.1s.
      </>
    ),
  },
  {
    id: "timeouts",
    num: "04",
    label: "Timeouts",
    situation: (
      <>
        Model passes <Mono>timeout: 120000</Mono> thinking in milliseconds instead of seconds.
      </>
    ),
    naiveTitle: "Silent clamp or guessed units",
    naiveCommand: `$ bash({ command: "pnpm test:e2e", timeout: 120000 })`,
    naiveExit: "ambiguous / killed or hung",
    naiveOutput: `Running 48 Playwright tests...
(Wait silently clamped or unit guessed;
 model gets no feedback and repeats 120000)`,
    naiveNextTurn:
      "Model repeats millisecond timeouts across turns, causing unexpected backgrounding or premature kills.",
    asecTitle: "Stable seconds semantics + clear notice",
    asecCommand: `$ bash({ command: "pnpm test:e2e", timeout: 120000 })`,
    asecExit: "running in background",
    asecOutput: `Running 48 Playwright tests...
[note: timeout 120000 exceeds 120s max
 (timeout is in seconds, not milliseconds);
 waited 30s and continuing in background]`,
    asecNextTurn:
      "Termination rules are never guessed from magnitude, and the model learns seconds-not-ms in one turn.",
  },
];

export const ModelViewTerminal = () => {
  const [activeId, setActiveId] = useState<string>("truncation");
  const baseId = useId();
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const active = moments.find((m) => m.id === activeId) ?? moments[0];

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") nextIndex = (index + 1) % moments.length;
    else if (event.key === "ArrowLeft") nextIndex = (index - 1 + moments.length) % moments.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = moments.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    setActiveId(moments[nextIndex].id);
    tabRefs.current[nextIndex]?.focus();
  };

  return (
    <div className="not-prose @container my-8 border border-gray-alpha-400 bg-background-100 leading-normal">
      {/* Top tab strip */}
      <div
        aria-label="Shell behavior scenarios"
        className="flex flex-wrap items-center gap-1 border-b border-gray-alpha-300 bg-background-200 px-3 py-2"
        role="tablist"
      >
        {moments.map((m, idx) => {
          const selected = m.id === active.id;
          return (
            <button
              aria-controls={`${baseId}-panel`}
              aria-selected={selected}
              className={`inline-flex cursor-pointer items-center gap-2 px-2.5 py-1.5 font-mono text-xs leading-4 whitespace-nowrap transition-colors ${
                selected
                  ? "bg-gray-1000 text-background-100"
                  : "text-gray-900 hover:bg-gray-alpha-200 hover:text-gray-1000"
              }`}
              id={`${baseId}-tab-${m.id}`}
              key={m.id}
              onClick={() => setActiveId(m.id)}
              onKeyDown={(event) => handleTabKeyDown(event, idx)}
              ref={(node) => {
                tabRefs.current[idx] = node;
              }}
              role="tab"
              tabIndex={selected ? 0 : -1}
              type="button"
            >
              <span className="opacity-60">{m.num}</span>
              <span>{m.label}</span>
            </button>
          );
        })}
      </div>

      <div aria-labelledby={`${baseId}-tab-${active.id}`} id={`${baseId}-panel`} role="tabpanel">
        {/* Situation bar */}
        <div className="border-b border-gray-alpha-300 px-4 py-2.5 text-xs text-gray-900">
          <strong className="font-semibold text-gray-1000">Situation:</strong> {active.situation}
        </div>

        {/* Side-by-side terminal comparison */}
        <div className="grid divide-y divide-gray-alpha-300 @[600px]:grid-cols-2 @[600px]:divide-x @[600px]:divide-y-0">
          {/* Left: Naive shell */}
          <div className="flex min-w-0 flex-col justify-between bg-red-100/25 p-4">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-red-900 uppercase">
                  <AlertTriangle className="size-3.5 shrink-0" />
                  <span>Naive Shell · {active.naiveTitle}</span>
                </span>
                <span className="bg-red-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 font-semibold text-red-1000">
                  {active.naiveExit}
                </span>
              </div>

              <pre className="scb-no-scrollbar mt-3 overflow-x-auto border border-gray-alpha-300 bg-background-200 p-3 font-mono text-[11px] leading-5 whitespace-pre text-gray-1000">
                <code>{active.naiveCommand}</code>
              </pre>

              <pre className="scb-no-scrollbar mt-2 overflow-x-auto border border-red-300 bg-background-100 p-3 font-mono text-[11px] leading-5 whitespace-pre text-gray-1000">
                <code>{active.naiveOutput}</code>
              </pre>
            </div>

            <div className="mt-3 flex items-start gap-2 border-t border-gray-alpha-300 pt-2.5 text-xs leading-5 text-gray-900">
              <span className="mt-0.5 inline-flex size-4 shrink-0 items-center justify-center bg-red-200 text-red-900">
                <X className="size-3" />
              </span>
              <p className="m-0 text-pretty">
                <strong className="text-gray-1000">Next turn:</strong> {active.naiveNextTurn}
              </p>
            </div>
          </div>

          {/* Right: ASEC defaults */}
          <div className="flex min-w-0 flex-col justify-between bg-green-100/25 p-4">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-green-900 uppercase">
                  <Terminal className="size-3.5 shrink-0" />
                  <span>With ASEC · {active.asecTitle}</span>
                </span>
                <span className="bg-green-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 font-semibold text-green-1000">
                  {active.asecExit}
                </span>
              </div>

              <pre className="scb-no-scrollbar mt-3 overflow-x-auto border border-gray-alpha-300 bg-background-200 p-3 font-mono text-[11px] leading-5 whitespace-pre text-gray-1000">
                <code>{active.asecCommand}</code>
              </pre>

              <pre className="scb-no-scrollbar mt-2 overflow-x-auto border border-green-400 bg-background-100 p-3 font-mono text-[11px] leading-5 whitespace-pre text-gray-1000">
                <code>{active.asecOutput}</code>
              </pre>
            </div>

            <div className="mt-3 flex items-start gap-2 border-t border-gray-alpha-300 pt-2.5 text-xs leading-5 text-gray-900">
              <span className="mt-0.5 inline-flex size-4 shrink-0 items-center justify-center bg-green-200 text-green-900">
                <Check className="size-3" />
              </span>
              <p className="m-0 text-pretty">
                <strong className="text-gray-1000">Next turn:</strong> {active.asecNextTurn}
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
