interface StandardLink {
  text: string;
  href: string;
  title: string;
}

interface StandardCell {
  label: string;
  links: StandardLink[];
}

const upstreamStandards: StandardCell[] = [
  {
    label: "OAuth 2.0",
    links: [
      {
        text: "RFC 6749",
        href: "https://www.rfc-editor.org/rfc/rfc6749",
        title: "RFC 6749 — The OAuth 2.0 Authorization Framework",
      },
    ],
  },
  {
    label: "Device Flow",
    links: [
      {
        text: "RFC 8628",
        href: "https://www.rfc-editor.org/rfc/rfc8628",
        title: "RFC 8628 — OAuth 2.0 Device Authorization Grant",
      },
    ],
  },
  {
    label: "Token Exchange",
    links: [
      {
        text: "RFC 8693",
        href: "https://www.rfc-editor.org/rfc/rfc8693",
        title: "RFC 8693 — OAuth 2.0 Token Exchange",
      },
    ],
  },
  {
    label: "OpenID Connect",
    links: [
      {
        text: "OIDC Core",
        href: "https://openid.net/specs/openid-connect-core-1_0.html",
        title: "OpenID Connect Core 1.0",
      },
    ],
  },
  {
    label: "Workload ID",
    links: [
      {
        text: "SPIFFE",
        href: "https://spiffe.io/docs/latest/spiffe-about/overview/",
        title: "SPIFFE — Secure Production Identity Framework for Everyone",
      },
      {
        text: "WIMSE",
        href: "https://datatracker.ietf.org/wg/wimse/about/",
        title: "IETF WIMSE — Workload Identity in Multi System Environments",
      },
    ],
  },
  {
    label: "DPoP",
    links: [
      {
        text: "RFC 9449",
        href: "https://www.rfc-editor.org/rfc/rfc9449",
        title: "RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)",
      },
    ],
  },
];

const wireStandards: StandardCell[] = [
  {
    label: "TLS & SNI",
    links: [
      {
        text: "RFC 8446",
        href: "https://www.rfc-editor.org/rfc/rfc8446",
        title: "RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3",
      },
      {
        text: "6066",
        href: "https://www.rfc-editor.org/rfc/rfc6066",
        title: "RFC 6066 — TLS Server Name Indication (SNI)",
      },
    ],
  },
  {
    label: "HTTP & CONNECT",
    links: [
      {
        text: "RFC 9110",
        href: "https://www.rfc-editor.org/rfc/rfc9110",
        title: "RFC 9110 — HTTP Semantics",
      },
    ],
  },
  {
    label: "HTTP/2",
    links: [
      {
        text: "RFC 9113",
        href: "https://www.rfc-editor.org/rfc/rfc9113",
        title: "RFC 9113 — HTTP/2",
      },
    ],
  },
  {
    label: "URI Syntax",
    links: [
      {
        text: "RFC 3986",
        href: "https://www.rfc-editor.org/rfc/rfc3986",
        title: "RFC 3986 — Uniform Resource Identifier (URI) Syntax",
      },
    ],
  },
  {
    label: "Bearer Auth",
    links: [
      {
        text: "RFC 6750",
        href: "https://www.rfc-editor.org/rfc/rfc6750",
        title: "RFC 6750 — OAuth 2.0 Bearer Token Usage",
      },
    ],
  },
  {
    label: "Basic Auth",
    links: [
      {
        text: "RFC 7617",
        href: "https://www.rfc-editor.org/rfc/rfc7617",
        title: "RFC 7617 — The 'Basic' HTTP Authentication Scheme",
      },
    ],
  },
];

const StandardGrid = ({ items }: { items: StandardCell[] }) => (
  <div className="grid grid-cols-1 gap-1.5 font-mono text-[11px] leading-4 @[440px]:grid-cols-2 @[680px]:grid-cols-3">
    {items.map((item) => (
      <div
        className="flex items-baseline justify-between gap-2 border border-gray-alpha-300 bg-background-200 px-2.5 py-1.5"
        key={item.label}
      >
        <span className="text-gray-1000">{item.label}</span>
        <span className="inline-flex shrink-0 items-baseline text-gray-900 tabular-nums">
          {item.links.map((link, idx) => (
            <span className="inline-flex items-baseline" key={link.href}>
              {idx > 0 ? <span className="px-0.5 text-gray-700">/</span> : null}
              <a
                className="underline decoration-gray-alpha-400 underline-offset-2 transition-colors hover:text-gray-1000 hover:decoration-gray-1000"
                href={link.href}
                rel="noreferrer"
                target="_blank"
                title={link.title}
              >
                {link.text}
              </a>
            </span>
          ))}
        </span>
      </div>
    ))}
  </div>
);

const deliverables = [
  {
    num: "01",
    name: "Credential Profile",
    note: "Zero-secret JSON for auth slots and host rules; safe to commit.",
  },
  {
    num: "02",
    name: "Two-Layer Grant",
    note: "Runtime-facing refs separated from in-memory proxy grants with hard TTLs.",
  },
  {
    num: "03",
    name: "Proxy Algorithm",
    note: "Deterministic SNI/Host check, RFC 3986 normalization, & slot substitution.",
  },
  {
    num: "04",
    name: "21 Test Vectors",
    note: "Declarative JSON suite (SCB-01..21) split into scb.core + 6 capabilities.",
  },
];

export const StackCutaway = () => (
  <div className="not-prose @container border border-gray-alpha-400 leading-normal">
    {/* Layer 03: Upstream Identity */}
    <div className="grid gap-3 border-b border-gray-alpha-300 bg-background-100 px-5 py-4 @[860px]:grid-cols-[200px_minmax(0,1fr)]">
      <div>
        <div className="font-mono text-[11px] leading-4 tracking-wider text-gray-900 uppercase">
          Above SCB · Untouched
        </div>
        <div className="mt-0.5 text-sm leading-5 font-semibold text-gray-1000">
          Identity &amp; Token Minting
        </div>
      </div>
      <div className="min-w-0">
        <StandardGrid items={upstreamStandards} />
        <p className="mt-2.5 text-xs leading-5 text-pretty text-gray-900">
          Runs outside the sandbox (control plane or local runtime) to authenticate users, mint short-lived tokens,
          or fetch vault secrets before binding a grant.
        </p>
      </div>
    </div>

    {/* Layer 02: SCB Narrow Conduit — high-contrast inverted band */}
    <div className="bg-gray-1000 text-background-100">
      <div className="grid grid-cols-1 items-baseline gap-2 border-b border-background-100/15 px-5 py-3 @[640px]:grid-cols-[minmax(0,1fr)_auto]">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <span className="font-mono text-xs leading-4 font-semibold tracking-wider uppercase">
            SCB v0.1 · The Narrow Conduit
          </span>
          <span className="text-xs leading-4 opacity-75">What the specification defines</span>
        </div>
        <span className="font-mono text-[11px] leading-4 whitespace-nowrap opacity-75">
          scb.core + 6 optional capabilities
        </span>
      </div>
      <div className="grid divide-y divide-background-100/15 @[520px]:grid-cols-2 @[520px]:divide-x @[880px]:grid-cols-4 @[880px]:divide-y-0">
        {deliverables.map((d) => (
          <div className="p-4" key={d.num}>
            <div className="font-mono text-[11px] leading-4 opacity-60">{d.num}</div>
            <div className="mt-1 text-sm leading-5 font-semibold">{d.name}</div>
            <p className="mt-1 text-xs leading-5 text-pretty opacity-80">{d.note}</p>
          </div>
        ))}
      </div>
    </div>

    {/* Layer 01: Wire Transport */}
    <div className="grid gap-3 border-t border-gray-alpha-300 bg-background-100 px-5 py-4 @[860px]:grid-cols-[200px_minmax(0,1fr)]">
      <div>
        <div className="font-mono text-[11px] leading-4 tracking-wider text-gray-900 uppercase">
          Below SCB · Untouched
        </div>
        <div className="mt-0.5 text-sm leading-5 font-semibold text-gray-1000">
          Wire Transport &amp; Auth Slots
        </div>
      </div>
      <div className="min-w-0">
        <StandardGrid items={wireStandards} />
        <p className="mt-2.5 text-xs leading-5 text-pretty text-gray-900">
          Existing <code className="font-mono">git</code>, <code className="font-mono">gh</code>,{" "}
          <code className="font-mono">curl</code>, <code className="font-mono">npm</code>, Python,
          and coding agents speak standard HTTPS with opaque placeholders.
        </p>
      </div>
    </div>
  </div>
);
