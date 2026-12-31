import {
  ArrowDown,
  ArrowRight,
  BookOpen,
  Globe,
  Lock,
  ShieldCheck,
  Terminal,
  Wrench,
} from "lucide-react";

const handoffSteps = [
  {
    num: "01",
    edge: "Control Plane → SCB Egress Proxy",
    detail: "Out-of-band approval provisions scoped Resolved Grants and synchronous revocation",
  },
  {
    num: "02",
    edge: "Layer 2 Guidance → Agent",
    detail: "Versioned 4-bullet quoting contract (asec.guidance.v1) supplied before Step 1",
  },
  {
    num: "03",
    edge: "Host Launcher → Sandbox Shell",
    detail:
      "Delivers command byte-for-byte verbatim with $OUT_N spill handles when enabled (no auth parsing)",
  },
  {
    num: "04",
    edge: "Sandbox → SCB Proxy → Upstream",
    detail:
      "HTTPS + placeholder verified on the wire (host, slot, rules, TTL) → real secret upstream",
  },
];

export const AsecSystemBoundariesDiagram = () => (
  <div className="not-prose @container my-6 border border-gray-alpha-400 bg-background-100 leading-normal">
    {/* Header bar */}
    <div className="grid grid-cols-1 items-center gap-2 border-b border-gray-alpha-300 bg-background-200 px-4 py-2 font-mono text-[11px] leading-4 @[520px]:grid-cols-[minmax(0,1fr)_auto]">
      <span className="font-semibold tracking-wider text-gray-1000 uppercase">
        ASEC System Boundaries &amp; Trust Domains
      </span>
      <span className="whitespace-nowrap text-gray-900">spec §3.1</span>
    </div>

    <div className="space-y-3 p-5">
      {/* TRUSTED DOMAIN: Layer 1 Control/Network + Host Runtime */}
      <div className="grid grid-cols-1 gap-3 @[720px]:grid-cols-2">
        {/* Layer 1 Control & Network Plane */}
        <div className="border border-green-400 bg-green-100 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-green-900 uppercase">
              <ShieldCheck className="size-3.5 shrink-0" />
              Trusted Control &amp; Network (Layer 1)
            </span>
            <span className="bg-green-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 font-medium whitespace-nowrap text-green-1000 uppercase">
              Security invariants
            </span>
          </div>

          <div className="grid grid-cols-1 items-stretch gap-2 @[440px]:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
            <div className="border border-gray-alpha-300 bg-background-100 p-3">
              <div className="flex items-center gap-1.5 font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
                <Lock className="size-3 shrink-0" />
                <span>Authorization</span>
              </div>
              <div className="mt-1 text-xs leading-5 font-semibold text-gray-1000">
                Out-of-Band Grant Broker
              </div>
              <p className="mt-1 mb-0 font-mono text-[10px] leading-4 text-pretty text-gray-900">
                Approvals, policy, token custody &amp; synchronous revocation
              </p>
            </div>

            <div className="flex items-center justify-center text-gray-700">
              <ArrowDown className="size-4 @[440px]:hidden" />
              <ArrowRight className="hidden size-4 @[440px]:block" />
            </div>

            <div className="border border-green-400 bg-background-100 p-3">
              <div className="flex items-center gap-1.5 font-mono text-[10px] leading-4 tracking-wider text-green-900 uppercase">
                <ShieldCheck className="size-3 shrink-0" />
                <span>SCB 0.1 Proxy</span>
              </div>
              <div className="mt-1 text-xs leading-5 font-semibold text-gray-1000">
                Egress Proxy &amp; Isolation
              </div>
              <p className="mt-1 mb-0 font-mono text-[10px] leading-4 text-pretty text-gray-900">
                Placeholder substitution, L7 rules, TTL &amp; loopback isolation
              </p>
            </div>
          </div>
        </div>

        {/* Trusted Host Runtime (Layer 2 + Optional Layer 3) */}
        <div className="border border-gray-alpha-400 bg-background-200 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-gray-1000 uppercase">
              <Wrench className="size-3.5 shrink-0" />
              Trusted Host Runtime (Layer 2 + 3)
            </span>
            <span className="bg-gray-alpha-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 font-medium whitespace-nowrap text-gray-1000 uppercase">
              No auth parsing
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 @[440px]:grid-cols-2">
            <div className="border border-gray-alpha-300 bg-background-100 p-3">
              <div className="flex items-center gap-1.5 font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
                <BookOpen className="size-3 shrink-0" />
                <span>Layer 2 · Baseline</span>
              </div>
              <div className="mt-1 text-xs leading-5 font-semibold text-gray-1000">
                Payload Integrity
              </div>
              <p className="mt-1 mb-0 font-mono text-[10px] leading-4 text-pretty text-gray-900">
                Versioned 4-bullet quoting contract (asec.guidance.v1)
              </p>
            </div>

            <div className="border border-gray-alpha-300 bg-background-100 p-3">
              <div className="flex items-center gap-1.5 font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
                <Terminal className="size-3 shrink-0" />
                <span>Layer 3 · Recommended</span>
              </div>
              <div className="mt-1 text-xs leading-5 font-semibold text-gray-1000">
                Operational Reliability
              </div>
              <p className="mt-1 mb-0 font-mono text-[10px] leading-4 text-pretty text-gray-900">
                Verbatim dispatch, -PGID scopes, slicing &amp; trusted $OUT_N registry
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* TRUST BOUNDARY RULE */}
      <div className="flex items-center gap-3">
        <div className="h-px flex-1 border-t border-dashed border-gray-alpha-500" />
        <span className="bg-background-200 px-2.5 py-0.5 font-mono text-[10px] leading-4 font-semibold tracking-wider text-gray-1000 uppercase ring-1 ring-gray-alpha-400">
          Trust Boundary · Agent, command text, guest shell &amp; output bytes are untrusted
        </span>
        <div className="h-px flex-1 border-t border-dashed border-gray-alpha-500" />
      </div>

      {/* UNTRUSTED EXECUTION DOMAIN + UPSTREAM APIs */}
      <div className="grid grid-cols-1 gap-3 @[680px]:grid-cols-[minmax(0,1.35fr)_minmax(0,0.85fr)]">
        <div className="border border-amber-400 bg-amber-100 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-amber-1000 uppercase">
              <Terminal className="size-3.5 shrink-0" />
              Untrusted Execution Domain
            </span>
            <span className="bg-amber-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 whitespace-nowrap text-amber-1000 uppercase">
              Untrusted bytes &amp; placeholders
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 @[460px]:grid-cols-3">
            <div className="border border-amber-300 bg-background-100 p-2.5">
              <div className="font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
                Agent (LLM)
              </div>
              <div className="mt-0.5 text-xs leading-5 font-semibold text-gray-1000">
                Calls plain bash
              </div>
              <p className="mt-1 mb-0 font-mono text-[10px] leading-4 text-pretty text-gray-900">
                Sends verbatim command text; requests permissions out-of-band
              </p>
            </div>

            <div className="border border-amber-300 bg-background-100 p-2.5">
              <div className="font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
                Sandbox Shell
              </div>
              <div className="mt-0.5 text-xs leading-5 font-semibold text-gray-1000">
                Verbatim Interpreter
              </div>
              <p className="mt-1 mb-0 font-mono text-[10px] leading-4 text-pretty text-gray-900">
                Runs git, gh, jq, scripts; holds only SCB placeholders
              </p>
            </div>

            <div className="border border-amber-300 bg-background-100 p-2.5">
              <div className="font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
                Spill Artifacts
              </div>
              <div className="mt-0.5 text-xs leading-5 font-semibold text-gray-1000">
                $OUT_N (Non-Repo)
              </div>
              <p className="mt-1 mb-0 font-mono text-[10px] leading-4 text-pretty text-gray-900">
                Guest-visible retained bytes; identity-checked by host on read
              </p>
            </div>
          </div>
        </div>

        <div className="flex flex-col justify-between border border-gray-alpha-400 bg-background-200 p-4">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-gray-1000 uppercase">
                <Globe className="size-3.5 shrink-0" />
                Approved HTTPS Upstreams
              </span>
              <span className="bg-green-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 whitespace-nowrap text-green-1000 uppercase">
                Real secret on wire
              </span>
            </div>
            <div className="mt-2 text-xs leading-5 font-semibold text-gray-1000">
              GitHub, Registries, Internal APIs
            </div>
            <p className="mt-1 mb-0 font-mono text-[11px] leading-4 text-pretty text-gray-900">
              Receive verified requests with real credentials substituted by the SCB egress proxy
              outside the sandbox.
            </p>
          </div>
          <div className="mt-3 border-t border-gray-alpha-300 pt-2 font-mono text-[10px] leading-4 text-gray-900">
            Layer-Invariance (<code className="text-gray-1000">ASEC-L1-02</code>): omitting Layer 2
            or Layer 3 never expands guest authority.
          </div>
        </div>
      </div>
    </div>

    {/* 4-step handoff ledger */}
    <div className="grid grid-cols-1 divide-y divide-gray-alpha-300 border-t border-gray-alpha-300 bg-background-200 font-mono text-[11px] leading-4 @[640px]:grid-cols-2 @[640px]:divide-x">
      {handoffSteps.map((step, idx) => (
        <div
          className={`flex items-start gap-2.5 px-4 py-2.5 ${
            idx >= 2 ? "@[640px]:border-t @[640px]:border-gray-alpha-300" : ""
          } ${idx % 2 === 1 ? "@[640px]:border-r-0" : ""}`}
          key={step.num}
        >
          <span className="shrink-0 font-semibold text-gray-900">{step.num}</span>
          <div className="min-w-0">
            <div className="font-semibold text-gray-1000">{step.edge}</div>
            <div className="mt-0.5 text-[10px] leading-4 text-pretty text-gray-900">
              {step.detail}
            </div>
          </div>
        </div>
      ))}
    </div>
  </div>
);
