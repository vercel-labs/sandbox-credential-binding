const lanes = [
  {
    num: "LANE 01",
    host: "api.github.com:443",
    classification: "Bound host (active grant: gr-github)",
    proxyAction: "TLS terminated via per-sandbox guest CA",
    resultBadge: "200 · Substituted",
    tone: "emerald" as const,
    detail:
      "Placeholder matches gr-github in Authorization: Bearer. Proxy swaps in the real token on a fresh upstream TLS 1.3 connection.",
  },
  {
    num: "LANE 02",
    host: "api.openai.com:443",
    classification: "Second bound host (active grant: gr-openai)",
    proxyAction: "TLS terminated · GitHub placeholder spotted",
    resultBadge: "403 scb_placeholder_misbound",
    tone: "red" as const,
    detail:
      "Even though api.openai.com is allowed, the GitHub placeholder is recognized in S.known_placeholders and rejected before any bytes leave the proxy (SCB-04).",
  },
  {
    num: "LANE 03",
    host: "pypi.org:443 / drop.attacker.test:443",
    classification: "Unbound host (no active or tombstoned grant)",
    proxyAction: "Opaque TLS passthrough (no MITM)",
    resultBadge: "Encrypted TCP tunnel",
    tone: "neutral" as const,
    detail:
      "Proxy never terminates TLS, so certificate pinning stays intact. Even if guest code sends a placeholder here, no real secret bytes cross the wire.",
  },
];

export const SelectiveTlsDiagram = () => (
  <div className="not-prose @container my-6 border border-gray-alpha-400 bg-background-100 leading-normal">
    <div className="grid grid-cols-1 items-center gap-2 border-b border-gray-alpha-300 bg-background-200 px-4 py-2 font-mono text-[11px] leading-4 @[560px]:grid-cols-[minmax(0,1fr)_auto]">
      <span className="font-semibold tracking-wider text-gray-1000 uppercase">
        Selective TLS Interception · Three Concurrent Flows
      </span>
      <span className="whitespace-nowrap text-gray-900">spec §3.2 · §6.2</span>
    </div>

    <div className="divide-y divide-gray-alpha-300">
      {lanes.map((lane) => {
        const badgeStyle =
          lane.tone === "emerald"
            ? "bg-green-200 text-green-1000"
            : lane.tone === "red"
              ? "bg-red-200 text-red-1000"
              : "bg-gray-alpha-200 text-gray-1000";

        return (
          <div
            className="grid gap-3 p-4 @[640px]:grid-cols-[200px_minmax(0,1fr)_auto] @[640px]:items-start"
            key={lane.num}
          >
            <div>
              <div className="font-mono text-[10px] tracking-wider text-gray-900 uppercase">
                {lane.num}
              </div>
              <div className="mt-0.5 font-mono text-xs font-semibold text-gray-1000">
                {lane.host}
              </div>
              <div className="mt-0.5 text-xs text-gray-900">{lane.classification}</div>
            </div>

            <div>
              <div className="font-mono text-xs font-medium text-gray-1000">{lane.proxyAction}</div>
              <p className="mt-1 mb-0 text-xs leading-5 text-gray-900">{lane.detail}</p>
            </div>

            <span
              className={`self-start px-2 py-1 font-mono text-[11px] font-semibold ${badgeStyle}`}
            >
              {lane.resultBadge}
            </span>
          </div>
        );
      })}
    </div>
  </div>
);
