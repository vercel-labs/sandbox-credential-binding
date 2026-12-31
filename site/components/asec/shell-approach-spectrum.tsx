import { Check, Minus, X } from "lucide-react";
import type { ReactNode } from "react";
import { Mono } from "./inline-code";

interface ApproachCell {
  label: ReactNode;
  detail: ReactNode;
  status: "bad" | "warn" | "good";
}

interface ApproachRow {
  dimension: string;
  raw: ApproachCell;
  wrapper: ApproachCell;
  asec: ApproachCell;
}

const rows: ApproachRow[] = [
  {
    dimension: "Security boundary",
    raw: {
      label: "Raw tokens in env",
      detail: (
        <>
          Any command or dependency can read <Mono>/proc/self/environ</Mono> and exfiltrate secrets.
        </>
      ),
      status: "bad",
    },
    wrapper: {
      label: "Command-string parser",
      detail: (
        <>
          Regex/AST allowlists break on <Mono>eval</Mono>, <Mono>python3</Mono>, <Mono>curl</Mono>,
          or binaries; models self-grant scopes.
        </>
      ),
      status: "bad",
    },
    asec: {
      label: "External SCB proxy",
      detail: "Out-of-band approval + wire-level substitution and revocation; shell is untrusted.",
      status: "good",
    },
  },
  {
    dimension: "Quoting & payloads",
    raw: {
      label: "Silent expansion",
      detail: (
        <>
          Double-quoted backticks and <Mono>$VAR</Mono> corrupt PR bodies and inline scripts with{" "}
          <Mono>exit 0</Mono>.
        </>
      ),
      status: "bad",
    },
    wrapper: {
      label: (
        <>
          <code className="font-mono">args</code> / <code className="font-mono">env</code> /{" "}
          <code className="font-mono">files</code>
        </>
      ),
      detail:
        "Bloats Step-1 schema, doubles JSON backslashes, and leaves quick one-liners unguarded.",
      status: "warn",
    },
    asec: {
      label: "4 verbatim rules",
      detail: (
        <>
          ~312 tokens of portable guidance (<Mono>{"<<'UNIQUE_EOF'"}</Mono>, <Mono>{"'...'"}</Mono>,{" "}
          <Mono>--</Mono>, <Mono>printf</Mono>); 0 silent corruptions.
        </>
      ),
      status: "good",
    },
  },
  {
    dimension: "Pipes & long logs",
    raw: {
      label: "pipefail or blind tails",
      detail: (
        <>
          <Mono>pipefail</Mono> breaks <Mono>cmd | head</Mono> (<Mono>141</Mono>); tail-only slicing
          drops root errors; <Mono>child.kill()</Mono> leaks.
        </>
      ),
      status: "bad",
    },
    wrapper: {
      label: "Optional output flags",
      detail: (
        <>
          Models ignore optional <Mono>outputFile</Mono> / <Mono>mergeStderr</Mono> flags while
          paying schema tokens every turn.
        </>
      ),
      status: "warn",
    },
    asec: {
      label: "Automatic defaults",
      detail: (
        <>
          Merged output, <Mono>[stages:]</Mono> notes, failure head+tail, <Mono>$OUT_N</Mono>{" "}
          handles, <Mono>-PGID</Mono> teardown.
        </>
      ),
      status: "good",
    },
  },
  {
    dimension: "Tool schema",
    raw: {
      label: <code className="font-mono">{"{ command, timeout? }"}</code>,
      detail: "Simple and composable—just missing the boundary and defaults around it.",
      status: "good",
    },
    wrapper: {
      label: "Custom wrapper schema",
      detail: "Hundreds of extra schema tokens per turn; breaks backgrounding and CLI composition.",
      status: "bad",
    },
    asec: {
      label: <code className="font-mono">{"{ command, timeout? }"}</code>,
      detail: "Minimal schema with no auth or payload parameters and full Unix composition.",
      status: "good",
    },
  },
];

const StatusIcon = ({ status }: { status: "bad" | "warn" | "good" }) => {
  if (status === "good") {
    return (
      <span className="inline-flex size-4 shrink-0 items-center justify-center bg-green-200 text-green-900">
        <Check className="size-3" />
      </span>
    );
  }
  if (status === "warn") {
    return (
      <span className="inline-flex size-4 shrink-0 items-center justify-center bg-amber-200 text-amber-900">
        <Minus className="size-3" />
      </span>
    );
  }
  return (
    <span className="inline-flex size-4 shrink-0 items-center justify-center bg-red-200 text-red-900">
      <X className="size-3" />
    </span>
  );
};

export const ShellApproachSpectrum = () => (
  <div className="not-prose @container my-8 border border-gray-alpha-400 bg-background-100 leading-normal">
    {/* 3-column header row */}
    <div className="hidden grid-cols-3 items-stretch border-b border-gray-alpha-400 font-mono text-[11px] leading-4 @[560px]:grid">
      <div className="flex items-center bg-background-200 px-3.5 py-2.5 font-semibold text-gray-900">
        Unframed raw bash
      </div>
      <div className="flex items-center border-l border-gray-alpha-300 bg-background-200 px-3.5 py-2.5 font-semibold text-gray-900">
        Wrapper / parser
      </div>
      <div className="flex items-center border-l border-green-400/60 bg-green-100/70 px-3.5 py-2.5 font-semibold text-green-1000">
        Plain bash + SCB (ASEC)
      </div>
    </div>

    {/* Body bands: full-width concern label over a 3-column comparison */}
    <div className="divide-y divide-gray-alpha-400">
      {rows.map((row) => (
        <div key={row.dimension}>
          <div className="border-b border-gray-alpha-300 bg-background-200/80 px-3.5 py-1.5 font-mono text-[10px] leading-4 font-semibold tracking-wider text-gray-900 uppercase">
            {row.dimension}
          </div>

          <div className="grid grid-cols-1 divide-y divide-gray-alpha-300 @[560px]:grid-cols-3 @[560px]:divide-x @[560px]:divide-y-0">
            <div className="flex items-start gap-2.5 bg-background-100 px-3.5 py-3">
              <StatusIcon status={row.raw.status} />
              <div className="min-w-0">
                <div className="font-mono text-[10px] tracking-wider text-gray-800 uppercase @[560px]:hidden">
                  Unframed raw bash
                </div>
                <div className="text-xs leading-4 font-semibold text-gray-1000">
                  {row.raw.label}
                </div>
                <p className="mt-1.5 mb-0 text-xs leading-5 text-pretty text-gray-900">
                  {row.raw.detail}
                </p>
              </div>
            </div>

            <div className="flex items-start gap-2.5 bg-background-100 px-3.5 py-3">
              <StatusIcon status={row.wrapper.status} />
              <div className="min-w-0">
                <div className="font-mono text-[10px] tracking-wider text-gray-800 uppercase @[560px]:hidden">
                  Wrapper / parser
                </div>
                <div className="text-xs leading-4 font-semibold text-gray-1000">
                  {row.wrapper.label}
                </div>
                <p className="mt-1.5 mb-0 text-xs leading-5 text-pretty text-gray-900">
                  {row.wrapper.detail}
                </p>
              </div>
            </div>

            <div className="flex items-start gap-2.5 bg-green-100/35 px-3.5 py-3">
              <StatusIcon status={row.asec.status} />
              <div className="min-w-0">
                <div className="font-mono text-[10px] tracking-wider text-green-900 uppercase @[560px]:hidden">
                  Plain bash + SCB (ASEC)
                </div>
                <div className="text-xs leading-4 font-semibold text-gray-1000">
                  {row.asec.label}
                </div>
                <p className="mt-1.5 mb-0 text-xs leading-5 text-pretty text-gray-900">
                  {row.asec.detail}
                </p>
              </div>
            </div>
          </div>
        </div>
      ))}
    </div>
  </div>
);
