import { ArrowDown, Cloud, Container, Cpu } from "lucide-react";

const topologies = [
  {
    num: "01",
    icon: Cpu,
    title: "Local MicroVM",
    subtitle: "In-process transparent egress stack",
    transport: "Resolved Proxy Grants (local IPC)",
    example: "smoltcp + embedded SCB proxy",
    capability: "scb.core, l7_rules, inject, basic_username, query",
    detail:
      "Intercepts L3/L4 traffic at the VM gateway, so guest tools do not need HTTPS_PROXY configuration.",
  },
  {
    num: "02",
    icon: Container,
    title: "Container / Worker",
    subtitle: "Standalone HTTP CONNECT proxy",
    transport: "grants.json + HTTPS_PROXY + CA PEM",
    example: "local-sandbox-scb serve",
    capability: "scb.core, l7_rules, inject, basic_username, query",
    detail:
      "Runs on the trusted side of the container boundary without modifying the guest network stack.",
  },
  {
    num: "03",
    icon: Cloud,
    title: "Hosted Cloud Sandbox",
    subtitle: "Managed egress proxy",
    transport: "Native grants or lowered scb.inject",
    example: "Vercel Sandbox networkPolicy / Envoy",
    capability: "Fail-closed scb_unsupported on gaps",
    detail:
      "Migrates incrementally from ambient header transforms to native scb.core with one profile format.",
  },
];

export const RuntimeTopologiesDiagram = () => (
  <div className="not-prose @container my-6 border border-gray-alpha-400 bg-background-100 leading-normal">
    {/* Control plane hub */}
    <div className="bg-gray-1000 px-5 py-4 text-background-100">
      <div className="grid grid-cols-1 items-baseline gap-2 @[560px]:grid-cols-[minmax(0,1fr)_auto]">
        <div>
          <div className="font-mono text-[10px] leading-4 tracking-wider uppercase opacity-70">
            Single Authoring Layer
          </div>
          <div className="mt-0.5 text-sm leading-5 font-semibold">
            Host Orchestrator / Control Plane
          </div>
        </div>
        <div className="flex flex-wrap gap-1.5 font-mono text-[10px] leading-4">
          {["Zero-secret Profiles", "Authoring Grants", "OAuth / Vault Refresh"].map((chip) => (
            <span
              className="border border-background-100/20 bg-background-100/10 px-2 py-0.5 whitespace-nowrap"
              key={chip}
            >
              {chip}
            </span>
          ))}
        </div>
      </div>
    </div>

    {/* Three branch connectors */}
    <div className="hidden grid-cols-3 border-b border-gray-alpha-300 bg-background-200 @[640px]:grid">
      {topologies.map((t) => (
        <div className="flex flex-col items-center py-1.5 text-gray-700" key={t.num}>
          <span className="h-2.5 w-px bg-gray-alpha-400" />
          <ArrowDown className="-mt-1 size-3.5" />
        </div>
      ))}
    </div>

    {/* Three runtime targets */}
    <div className="grid grid-cols-1 divide-y divide-gray-alpha-300 @[640px]:grid-cols-3 @[640px]:divide-x @[640px]:divide-y-0">
      {topologies.map((t) => {
        const Icon = t.icon;
        return (
          <div className="flex flex-col justify-between p-4" key={t.num}>
            <div>
              <div className="flex items-center justify-between gap-2 font-mono text-[10px] leading-4 text-gray-900">
                <span>{t.num}</span>
                <Icon className="size-3.5 shrink-0" />
              </div>
              <div className="mt-1.5 text-sm leading-5 font-semibold text-gray-1000">{t.title}</div>
              <div className="font-mono text-[11px] leading-4 text-gray-900">{t.subtitle}</div>
              <p className="mt-2.5 text-xs leading-5 text-pretty text-gray-900">{t.detail}</p>
            </div>

            <dl className="mt-4 space-y-1.5 border-t border-gray-alpha-300 pt-3 font-mono text-[10px] leading-4">
              <div>
                <dt className="tracking-wider text-gray-900 uppercase">Delivery</dt>
                <dd className="text-gray-1000">{t.transport}</dd>
              </div>
              <div>
                <dt className="tracking-wider text-gray-900 uppercase">Example</dt>
                <dd className="text-gray-1000">{t.example}</dd>
              </div>
              <div>
                <dt className="tracking-wider text-gray-900 uppercase">Capabilities</dt>
                <dd className="text-green-900">{t.capability}</dd>
              </div>
            </dl>
          </div>
        );
      })}
    </div>
  </div>
);
