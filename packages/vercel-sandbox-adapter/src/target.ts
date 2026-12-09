// Target capability matrix, header placement descriptors, and pre-lowering
// supportability checks for Vercel Sandbox NetworkPolicy tiers.

import { escapeRe2 } from "./glob.ts";
import type {
  LowerTarget,
  NetworkPolicyKeyValueMatcher,
  PlaceholderStrategy,
  ScbAuthorizationPlacement,
  ScbCapability,
  ScbGrant,
  ScbHeaderPlacement,
  ScbHttpRule,
} from "./types.ts";
import { sortCapabilities } from "./validate.ts";

export type TargetCapabilities = {
  readonly matchHeaders: boolean;
  readonly responseRules: boolean;
};

export const TARGET_CAPABILITIES: Record<LowerTarget, TargetCapabilities> = {
  "vercel-sandbox-v5": { matchHeaders: true, responseRules: true },
  "vercel-sandbox-v2": { matchHeaders: true, responseRules: false },
  "transform-only": { matchHeaders: false, responseRules: false },
};

export type LoweringConfig = {
  readonly target: LowerTarget;
  readonly capabilities: TargetCapabilities;
  readonly placeholderStrategy: PlaceholderStrategy;
  readonly emitMisboundDenyRules: boolean;
};

export type DispatchKind = "match-headers" | "unconditional";

export function isUnconditionalDispatch(
  mode: "placeholder" | "inject",
  placeholderStrategy: PlaceholderStrategy,
): boolean {
  return mode === "inject" || placeholderStrategy === "ambient";
}

export type HeaderPlacement = ScbAuthorizationPlacement | ScbHeaderPlacement;

export type HeaderSlotDescriptor = {
  readonly canonicalName: string;
  readonly wireName: string;
  formatSecret(secretValue: string): string;
  buildMatcher(placeholder: string): NetworkPolicyKeyValueMatcher;
};

function formatAuthorizationScheme(scheme: string): string {
  return scheme.toLowerCase() === "bearer" ? "Bearer" : scheme;
}

/**
 * Single owner of header-slot canonicalization, wire formatting, and RE2
 * matcher generation for the two placements expressible in `NetworkPolicy`.
 */
export function describeHeaderPlacement(
  placement: HeaderPlacement,
): HeaderSlotDescriptor {
  if (placement.kind === "authorization") {
    const scheme = placement.scheme;
    const wireScheme = formatAuthorizationScheme(scheme);
    return {
      canonicalName: "authorization",
      wireName: "Authorization",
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
 * Verifies that every grant in the batch can be lowered on `config.target`
 * under `config.placeholderStrategy`. Always fails closed for placements,
 * non-443 ports, and deny rules that the target cannot express safely.
 */
export function checkGrantSupportability(
  grants: readonly ScbGrant[],
  config: LoweringConfig,
): SupportabilityResult {
  const missing = new Set<ScbCapability>();
  const reasons: string[] = [];

  for (const grant of grants) {
    const mode = grant.mode ?? "placeholder";

    if (mode === "placeholder") {
      if (config.placeholderStrategy === "fail-closed") {
        missing.add("scb.core");
        reasons.push(
          `grant "${grant.grant_id}" uses mode "placeholder", which fails closed under placeholderStrategy "fail-closed" (requires native scb.core)`,
        );
      } else if (
        config.placeholderStrategy === "match-headers" &&
        !config.capabilities.matchHeaders
      ) {
        missing.add("scb.core");
        reasons.push(
          `grant "${grant.grant_id}": target "${config.target}" lacks match.headers required for placeholderStrategy "match-headers"`,
        );
      }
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
        if (!config.capabilities.responseRules) {
          missing.add("scb.l7_rules");
          reasons.push(
            `grant "${grant.grant_id}" endpoint "${endpoint.host}" declares deny rules, which target "${config.target}" cannot lower without response rules`,
          );
        } else if (isUnconditionalDispatch(mode, config.placeholderStrategy)) {
          missing.add("scb.l7_rules");
          reasons.push(
            `grant "${grant.grant_id}" endpoint "${endpoint.host}" declares deny rules without placeholder header matching; emitting 403 without a placeholder selector would break unauthenticated traffic (SCB-15)`,
          );
        }
      }
    }

    for (const cred of grant.profile.credentials) {
      if (!Object.prototype.hasOwnProperty.call(grant.bindings, cred.id)) {
        continue;
      }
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
