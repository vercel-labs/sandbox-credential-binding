// Target header placement descriptors and pre-lowering supportability checks
// for @vercel/sandbox@5.1.0 NetworkPolicy.

import { escapeRe2, sortCapabilities } from "../../scb-core/src/index.ts";
import type {
  NetworkPolicyKeyValueMatcher,
  PlaceholderStrategy,
  ScbCapability,
  ScbGrant,
  ScbHeaderLikePlacement,
  ScbHttpRule,
} from "./types.ts";

export type LoweringConfig = {
  readonly placeholderStrategy: PlaceholderStrategy;
};

export type HeaderSlotDescriptor = {
  readonly canonicalName: string;
  readonly wireName: string;
  readonly placementKind: ScbHeaderLikePlacement["kind"];
  readonly canonicalWirePrefix: string;
  formatSecret(secretValue: string): string;
  buildMatcher(placeholder: string): NetworkPolicyKeyValueMatcher;
};

export function isValidPlaceholderStrategy(
  value: unknown,
): value is PlaceholderStrategy {
  return value === "fail-closed" || value === "match-headers";
}

function formatAuthorizationScheme(scheme: string): string {
  return scheme.toLowerCase() === "bearer" ? "Bearer" : scheme;
}

/**
 * Single owner of header-slot canonicalization, wire formatting, and RE2
 * matcher generation for the two placements expressible in `@vercel/sandbox@5.1.0`
 * `NetworkPolicy`.
 */
export function describeHeaderPlacement(
  placement: ScbHeaderLikePlacement,
): HeaderSlotDescriptor {
  if (placement.kind === "authorization") {
    const scheme = placement.scheme;
    const wireScheme = formatAuthorizationScheme(scheme);
    return {
      canonicalName: "authorization",
      wireName: "Authorization",
      placementKind: "authorization",
      canonicalWirePrefix: `${scheme.toLowerCase()} `,
      formatSecret: (secretValue) => `${wireScheme} ${secretValue}`,
      buildMatcher: (placeholder) => ({
        key: { regex: "^(?i:authorization)$" },
        value: {
          regex: `^(?i:${escapeRe2(scheme)}) ${escapeRe2(placeholder)}$`,
        },
      }),
    };
  }

  const name = placement.name;
  const prefix = placement.prefix ?? "";
  return {
    canonicalName: name.toLowerCase(),
    wireName: name,
    placementKind: "header",
    canonicalWirePrefix: prefix,
    formatSecret: (secretValue) => `${prefix}${secretValue}`,
    buildMatcher: (placeholder) => ({
      key: { regex: `^(?i:${escapeRe2(name)})$` },
      value: { exact: `${prefix}${placeholder}` },
    }),
  };
}

export function splitEndpointRules(rules: readonly ScbHttpRule[] | undefined): {
  denyRules: ScbHttpRule[];
  allowRules: ScbHttpRule[];
} {
  const denyRules: ScbHttpRule[] = [];
  const allowRules: ScbHttpRule[] = [];
  if (!rules) {
    return { denyRules, allowRules };
  }
  for (const rule of rules) {
    if (rule.action === "deny") {
      denyRules.push(rule);
    } else {
      allowRules.push(rule);
    }
  }
  return { denyRules, allowRules };
}

export type SupportabilityResult =
  | { ok: true }
  | { ok: false; missingCapabilities: ScbCapability[]; reasons: string[] };

/**
 * Verifies that every grant in the batch can be lowered onto
 * `@vercel/sandbox@5.1.0` under `config.placeholderStrategy`.
 *
 * Always fails closed on:
 * - `mode: "placeholder"` under `placeholderStrategy: "fail-closed"` (default)
 * - `deny` rules in every mode/strategy (v5 proxy does not block `//`, `%2e%2e`,
 *   `%2f`, or `\` path-traversal bypasses; route exclusions to a `forwardURL`
 *   polyfill or native `scb.core`)
 * - Basic auth, `query`, `path_template`, `aws_sigv4` placements, and non-443 ports
 */
export function checkGrantSupportability(
  grants: readonly ScbGrant[],
  config: LoweringConfig,
): SupportabilityResult {
  const missing = new Set<ScbCapability>();
  const reasons: string[] = [];

  for (const grant of grants) {
    const mode = grant.mode ?? "placeholder";

    if (mode === "placeholder" && config.placeholderStrategy === "fail-closed") {
      missing.add("scb.core");
      reasons.push(
        `grant "${grant.grant_id}" uses mode "placeholder", which fails closed under placeholderStrategy "fail-closed" (requires native scb.core or explicit placeholderStrategy: "match-headers")`,
      );
    }

    for (const endpoint of grant.profile.endpoints) {
      const port = endpoint.port ?? 443;
      if (port !== 443) {
        missing.add("scb.core");
        reasons.push(
          `grant "${grant.grant_id}" endpoint "${endpoint.host}:${port}" uses non-443 port; Vercel Sandbox NetworkPolicy only supports HTTPS port 443`,
        );
      }

      const { denyRules } = splitEndpointRules(endpoint.rules);
      if (denyRules.length > 0) {
        missing.add("scb.l7_rules");
        reasons.push(
          `grant "${grant.grant_id}" endpoint "${endpoint.host}" declares deny rules, which cannot be enforced reliably on @vercel/sandbox@5.1.0 NetworkPolicy (double-slash and percent-encoded path traversals bypass path globs); route exclusions to a forwardURL proxy or native scb.core`,
        );
      }
    }

    // Check every declared credential's placements (aligned with Spec §6.1 Step 2
    // and computeRequiredCapabilities).
    for (const cred of grant.profile.credentials) {
      for (const placement of cred.placements) {
        switch (placement.kind) {
          case "authorization_basic_password":
            missing.add("scb.core");
            reasons.push(
              `grant "${grant.grant_id}" credential "${cred.id}" uses authorization_basic_password; static header transforms cannot decode Base64 and preserve guest usernames (SCB-02)`,
            );
            break;
          case "authorization_basic_username":
            missing.add("scb.basic_username");
            reasons.push(
              `grant "${grant.grant_id}" credential "${cred.id}" uses authorization_basic_username; static header transforms cannot decode Base64 and preserve guest passwords (SCB-18)`,
            );
            break;
          case "query":
            missing.add("scb.query");
            reasons.push(
              `grant "${grant.grant_id}" credential "${cred.id}" uses query placement; NetworkTransformer only modifies headers (SCB-19)`,
            );
            break;
          case "path_template":
            missing.add("scb.path_template");
            reasons.push(
              `grant "${grant.grant_id}" credential "${cred.id}" uses path_template placement; NetworkTransformer cannot rewrite URL path segments (SCB-20)`,
            );
            break;
          case "aws_sigv4":
            missing.add("scb.aws_sigv4");
            reasons.push(
              `grant "${grant.grant_id}" credential "${cred.id}" uses aws_sigv4 placement; NetworkPolicy cannot recompute AWS SigV4 signatures (SCB-21)`,
            );
            break;
          case "authorization":
          case "header":
            break;
        }
      }
    }
  }

  if (missing.size > 0) {
    return { ok: false, missingCapabilities: sortCapabilities(missing), reasons };
  }
  return { ok: true };
}
