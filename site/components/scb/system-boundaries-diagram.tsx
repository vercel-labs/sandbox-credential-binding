import { ArrowDown, ArrowRight, Globe, KeyRound, Lock, ShieldCheck, Terminal } from "lucide-react";

const handoffSteps = [
  {
    num: "01",
    edge: "Secret Source -> Runtime",
    detail: "Authoring Grant (ref URI or OAuth token + TTL)",
  },
  {
    num: "02",
    edge: "Runtime -> Egress Proxy",
    detail: "Resolved Proxy Grant (in-memory secret + 128-bit placeholder + TTL)",
  },
  {
    num: "03",
    edge: "Runtime -> Sandbox",
    detail: "Ephemeral per-sandbox CA PEM + placeholder env / templated files[]",
  },
  {
    num: "04",
    edge: "Sandbox -> Proxy -> API",
    detail: "HTTPS + placeholder verified (SNI/Host, slot, rules, TTL) -> real secret on wire",
  },
];

export const SystemBoundariesDiagram = () => (
  <div className="not-prose @container my-6 border border-gray-alpha-400 bg-background-100 leading-normal">
    {/* Header bar */}
    <div className="grid grid-cols-1 items-center gap-2 border-b border-gray-alpha-300 bg-background-200 px-4 py-2 font-mono text-[11px] leading-4 @[520px]:grid-cols-[minmax(0,1fr)_auto]">
      <span className="font-semibold tracking-wider text-gray-1000 uppercase">
        System Boundaries &amp; Two-Layer Grant Handoff
      </span>
      <span className="whitespace-nowrap text-gray-900">spec §3.1</span>
    </div>

    <div className="p-5">
      {/* TRUSTED HOST DOMAIN */}
      <div className="border border-green-400 bg-green-100 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-green-900 uppercase">
            <ShieldCheck className="size-3.5 shrink-0" />
            Trusted Side (Outside Sandbox)
          </span>
          <span className="bg-green-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 font-medium whitespace-nowrap text-green-1000 uppercase">
            Real secrets live here only
          </span>
        </div>

        <div className="grid grid-cols-1 items-stretch gap-2 @[640px]:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto_minmax(0,1fr)]">
          {/* Secret Source */}
          <div className="border border-gray-alpha-300 bg-background-100 p-3">
            <div className="flex items-center gap-1.5 font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
              <KeyRound className="size-3 shrink-0" />
              <span>01 · Secret Source</span>
            </div>
            <div className="mt-1 text-xs leading-5 font-semibold text-gray-1000">
              Vault / 1Password / OAuth
            </div>
            <p className="mt-1 font-mono text-[10px] leading-4 text-pretty text-gray-900">
              Holds real tokens &amp; handles upstream OAuth refresh
            </p>
          </div>

          <div className="flex items-center justify-center text-gray-700">
            <ArrowDown className="size-4 @[640px]:hidden" />
            <ArrowRight className="hidden size-4 @[640px]:block" />
          </div>

          {/* Sandbox Runtime */}
          <div className="border border-gray-alpha-300 bg-background-100 p-3">
            <div className="flex items-center gap-1.5 font-mono text-[10px] leading-4 tracking-wider text-gray-900 uppercase">
              <Lock className="size-3 shrink-0" />
              <span>02 · Sandbox Runtime</span>
            </div>
            <div className="mt-1 text-xs leading-5 font-semibold text-gray-1000">
              Runtime / Control Plane
            </div>
            <p className="mt-1 font-mono text-[10px] leading-4 text-pretty text-gray-900">
              Resolves refs, mints 128-bit placeholders, renders env/files[]
            </p>
          </div>

          <div className="flex items-center justify-center text-gray-700">
            <ArrowDown className="size-4 @[640px]:hidden" />
            <ArrowRight className="hidden size-4 @[640px]:block" />
          </div>

          {/* Egress Proxy */}
          <div className="border border-green-400 bg-background-100 p-3">
            <div className="flex items-center gap-1.5 font-mono text-[10px] leading-4 tracking-wider text-green-900 uppercase">
              <ShieldCheck className="size-3 shrink-0" />
              <span>03 · Egress Proxy</span>
            </div>
            <div className="mt-1 text-xs leading-5 font-semibold text-gray-1000">
              Selective TLS MITM
            </div>
            <p className="mt-1 font-mono text-[10px] leading-4 text-pretty text-gray-900">
              In-memory Resolved Grants only; enforces SNI/Host, slot, rules, TTL
            </p>
          </div>
        </div>
      </div>

      {/* TRUST BOUNDARY RULE */}
      <div className="my-3 flex items-center gap-3">
        <div className="h-px flex-1 border-t border-dashed border-gray-alpha-500" />
        <span className="bg-background-200 px-2.5 py-0.5 font-mono text-[10px] leading-4 font-semibold tracking-wider text-gray-1000 uppercase ring-1 ring-gray-alpha-400">
          Trust Boundary · No real secret bytes cross below
        </span>
        <div className="h-px flex-1 border-t border-dashed border-gray-alpha-500" />
      </div>

      {/* UNTRUSTED SANDBOX + UPSTREAM API */}
      <div className="grid grid-cols-1 gap-3 @[580px]:grid-cols-2">
        <div className="border border-amber-400 bg-amber-100 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-amber-1000 uppercase">
              <Terminal className="size-3.5 shrink-0" />
              Untrusted Sandbox
            </span>
            <span className="bg-amber-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 whitespace-nowrap text-amber-1000 uppercase">
              Placeholders only
            </span>
          </div>
          <div className="mt-1.5 text-xs leading-5 font-semibold text-gray-1000">
            Agent / CLI / SDK Workload
          </div>
          <p className="mt-1 font-mono text-[11px] leading-4 text-pretty text-gray-900">
            Trusts ephemeral per-sandbox CA; sends standard HTTPS carrying placeholders to the
            egress proxy.
          </p>
        </div>

        <div className="border border-gray-alpha-400 bg-background-200 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] leading-4 font-semibold tracking-wider text-gray-1000 uppercase">
              <Globe className="size-3.5 shrink-0" />
              Upstream HTTPS API
            </span>
            <span className="bg-green-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 whitespace-nowrap text-green-1000 uppercase">
              TLS 1.3 + Real secret
            </span>
          </div>
          <div className="mt-1.5 text-xs leading-5 font-semibold text-gray-1000">
            GitHub, OpenAI, npm, Internal APIs
          </div>
          <p className="mt-1 font-mono text-[11px] leading-4 text-pretty text-gray-900">
            Receives standard Bearer, Basic, or custom header credentials substituted by the proxy
            on the wire.
          </p>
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
