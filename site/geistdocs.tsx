import type {
  GeistdocsAgentReadinessConfig,
  GeistdocsAIConfig,
  GeistdocsNavbarBrand,
} from "@vercel/geistdocs/config";

export const navbarBrand: GeistdocsNavbarBrand = "labs";

export const Logo = () => (
  <span
    className="font-sans text-[22px] font-semibold leading-none tracking-[-0.05em] text-black dark:text-white"
    style={{ transform: "translateY(-0.5px)" }}
  >
    SCB
  </span>
);

export const github = {
  branch: "main",
  editPath: "site/content/docs/{path}",
  owner: "vercel-labs",
  repo: "sandbox-credential-binding",
};

export const repositoryUrl = `https://github.com/${github.owner}/${github.repo}`;

export const nav = [
  { label: "Docs", href: "/docs" },
  { label: "Standards", href: "/docs/standards" },
  { label: "Conformance", href: "/docs/conformance" },
  { label: "Spec v0.1", href: "/docs/spec-v0.1" },
  { label: "ASEC v0.1", href: "/docs/asec" },
  { label: "RFCs", href: "/docs/rfcs" },
];

export const title = "Sandbox Credential Binding (SCB)";
export const description =
  "A minimal, standards-based specification and conformance suite for binding authenticated HTTP access to sandboxes without placing real secrets inside them.";

export const ai = {
  enabled: false,
} satisfies GeistdocsAIConfig;

export const agent = {
  product: {
    name: title,
    description,
    category: "Open specifications",
    audience: ["Sandbox implementors", "Secret-management vendors", "Security engineers"],
    useCases: [
      "Keep real API keys and OAuth tokens out of untrusted sandboxes while running unmodified CLIs and SDKs",
      "Verify egress credential-substitution proxies against a shared conformance suite",
      "Expose plain bash safely and reliably in agent harnesses on top of SCB (ASEC v0.1)",
    ],
  },
  links: [
    {
      label: "Specification v0.1",
      href: "/docs/spec-v0.1",
      description: "Normative draft specification for Sandbox Credential Binding v0.1",
    },
    {
      label: "Runtime Adoption",
      href: "/docs/adoption",
      description:
        "Multi-runtime integration across microVMs, CONNECT proxies, and cloud sandboxes",
    },
    {
      label: "Conformance",
      href: "/docs/conformance",
      description: "Executable test vectors SCB-01 through SCB-22",
    },
    {
      label: "ASEC v0.1 (Companion Spec)",
      href: "/docs/asec",
      description:
        "Agent Shell Execution Contract: exposing plain bash safely and reliably on top of SCB v0.1",
    },
    {
      label: "RFCs",
      href: "/docs/rfcs",
      description: "Design proposals for runtime adapters and extensions around SCB v0.1",
    },
  ],
} satisfies GeistdocsAgentReadinessConfig;

export const translations = {
  en: { displayName: "English" },
};

export const basePath: string | undefined = undefined;
export const siteId = "sandbox-credential-binding";
