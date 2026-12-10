// First-match-wins host rule stack and outer `basePolicy` composition (SCB §3.1)
// for @vercel/sandbox@5.1.0 NetworkPolicy.
//
// Per-host rule order is structurally fixed here:
//   0. Outer `basePolicy` `response` rules (direct and inherited from covering
//      wildcards) so lowered SCB rules never preempt outer synthetic responses.
//   1. Lowered `match-headers` rules (allow transforms + trailing catch-all 403,
//      or expired/revoked 403 tombstones).
//   2. Lowered `inject` rules (merged multi-header transforms grouped per exact
//      `(method, path)` match so same-host multi-credential grants sharing
//      identical allowRules collapse into one transform rule).

import { hostPatternCovers, hostsOverlap } from "../../scb-core/src/index.ts";
import { asciiCompare } from "./normalize.ts";
import type {
  NetworkPolicy,
  NetworkPolicyMatch,
  NetworkPolicyObject,
  NetworkPolicyRule,
} from "./types.ts";

function cloneBaseAllow(
  basePolicy: NetworkPolicyObject,
): Record<string, NetworkPolicyRule[]> {
  const out: Record<string, NetworkPolicyRule[]> = {};
  if (Array.isArray(basePolicy.allow)) {
    for (const host of basePolicy.allow) {
      out[host] = [];
    }
  } else if (basePolicy.allow && typeof basePolicy.allow === "object") {
    for (const [host, rules] of Object.entries(basePolicy.allow)) {
      out[host] = [...rules];
    }
  }
  return out;
}

function isResponseRule(rule: NetworkPolicyRule): boolean {
  return "response" in rule && rule.response !== undefined;
}

function toSafeHeaderRecord(entries: ReadonlyMap<string, string>): Record<string, string> {
  const sorted = [...entries.entries()].sort((a, b) => asciiCompare(a[0], b[0]));
  return Object.fromEntries(sorted);
}

/**
 * Checks SCB §3.1 outer firewall compatibility before emitting rules:
 * - Active lowered hosts must be covered by `basePolicy` unless
 *   `widenOuterPolicy: true` is explicitly passed.
 * - Overlapping outer non-response rules (`transform` or `forwardURL`) ALWAYS
 *   fail closed — even when `widenOuterPolicy: true` — because widening an
 *   allow-list must never silently hijack or preempt an outer transform or
 *   `forwardURL` proxy route.
 */
export function checkOuterPolicyCompatibility(
  activeHosts: ReadonlySet<string>,
  basePolicy: NetworkPolicy | undefined,
  widenOuterPolicy: boolean,
): { ok: true } | { ok: false; reasons: string[] } {
  if (activeHosts.size === 0 || basePolicy === undefined) {
    return { ok: true };
  }

  const sortedHosts = [...activeHosts].sort(asciiCompare);

  if (basePolicy === "deny-all") {
    if (widenOuterPolicy) {
      return { ok: true };
    }
    return {
      ok: false,
      reasons: [
        `basePolicy "deny-all" denies bound host(s) [${sortedHosts.join(", ")}]; pass widenOuterPolicy: true to explicitly compose grant endpoints into the outer network policy (§3.1)`,
      ],
    };
  }

  if (typeof basePolicy !== "object") {
    return { ok: true };
  }

  const baseAllowMap = cloneBaseAllow(basePolicy);
  const baseAllowedPatterns = Object.keys(baseAllowMap).sort(asciiCompare);

  if (!widenOuterPolicy) {
    const deniedHosts = sortedHosts.filter(
      (host) =>
        !baseAllowedPatterns.some((pattern) => hostPatternCovers(pattern, host)),
    );
    if (deniedHosts.length > 0) {
      return {
        ok: false,
        reasons: [
          `basePolicy.allow does not permit bound host(s) [${deniedHosts.join(", ")}]; pass widenOuterPolicy: true to widen the outer allow-list (§3.1)`,
        ],
      };
    }
  }

  // Always check overlapping outer rules in BOTH directions (including wildcard
  // grants overlapping exact outer entries) regardless of widenOuterPolicy.
  for (const activeHost of sortedHosts) {
    for (const outerKey of baseAllowedPatterns) {
      const overlaps =
        outerKey === "*" ||
        outerKey === activeHost ||
        hostsOverlap(outerKey, activeHost);
      if (!overlaps) {
        continue;
      }
      const existing = baseAllowMap[outerKey] ?? [];
      if (existing.some((rule) => !isResponseRule(rule))) {
        return {
          ok: false,
          reasons: [
            `basePolicy.allow["${outerKey}"] contains existing non-response rules (transform/forwardURL) that overlap lowered SCB host "${activeHost}"; widening the allow-list cannot safely override or preempt outer transforms or forwardURL routes`,
          ],
        };
      }
      // If a wildcard SCB grant overlaps a narrower exact outer key that has
      // response rules, exact-host precedence would keep the exact key separate
      // and could split or shadow rules unpredictably.
      if (
        outerKey !== "*" &&
        outerKey !== activeHost &&
        !hostPatternCovers(outerKey, activeHost) &&
        existing.length > 0
      ) {
        return {
          ok: false,
          reasons: [
            `wildcard SCB host "${activeHost}" overlaps narrower outer basePolicy.allow["${outerKey}"] carrying rules; exact host keys take precedence over wildcards in @vercel/sandbox@5.1.0`,
          ],
        };
      }
    }
  }

  return { ok: true };
}

type MergedInjectBucket = {
  match: NetworkPolicyMatch | undefined;
  headers: Map<string, string>;
};

export class HostRuleLayers {
  private readonly matchHeaders = new Map<string, NetworkPolicyRule[]>();
  private readonly mergedInject = new Map<string, Map<string, MergedInjectBucket>>();

  addMatchHeader(host: string, rule: NetworkPolicyRule): void {
    let arr = this.matchHeaders.get(host);
    if (!arr) {
      arr = [];
      this.matchHeaders.set(host, arr);
    }
    arr.push(rule);
  }

  /**
   * Accumulates `inject` headers on the same `(host, match)` into one
   * multi-header `transform` rule under first-match-wins evaluation.
   */
  addInjectHeader(
    host: string,
    match: NetworkPolicyMatch | undefined,
    wireName: string,
    value: string,
  ): void {
    let byMatch = this.mergedInject.get(host);
    if (!byMatch) {
      byMatch = new Map<string, MergedInjectBucket>();
      this.mergedInject.set(host, byMatch);
    }
    const canonicalMatch =
      match && match.method && match.method.length > 0
        ? { ...match, method: [...new Set(match.method)].sort(asciiCompare) }
        : match;
    const key = canonicalMatch
      ? JSON.stringify(canonicalMatch)
      : "__UNGUARDED__";
    let bucket = byMatch.get(key);
    if (!bucket) {
      bucket = { match: canonicalMatch, headers: new Map<string, string>() };
      byMatch.set(key, bucket);
    }
    bucket.headers.set(wireName, value);
  }

  /**
   * Flattens all lowered layers in deterministic first-match-wins order for
   * every host that actually emits at least one rule. Never emits empty `[]`
   * host entries (which would shadow outer wildcard denials on v5).
   */
  toLoweredHostRules(): Record<string, NetworkPolicyRule[]> {
    const allHosts = new Set<string>([
      ...this.matchHeaders.keys(),
      ...this.mergedInject.keys(),
    ]);

    const out: Record<string, NetworkPolicyRule[]> = {};
    for (const host of [...allHosts].sort(asciiCompare)) {
      const rules: NetworkPolicyRule[] = [
        ...(this.matchHeaders.get(host) ?? []),
      ];

      const injectByMatch = this.mergedInject.get(host);
      if (injectByMatch) {
        for (const bucket of injectByMatch.values()) {
          if (bucket.headers.size === 0) {
            continue;
          }
          const headers = toSafeHeaderRecord(bucket.headers);
          rules.push({
            ...(bucket.match ? { match: bucket.match } : {}),
            transform: [{ headers }],
          });
        }
      }

      if (rules.length > 0) {
        out[host] = rules;
      }
    }
    return out;
  }
}

/**
 * Composes lowered per-host SCB rules with an optional outer `basePolicy`,
 * placing outer `response` rules (direct and wildcard-inherited) ahead of
 * lowered SCB rules and never inserting empty exact-host entries.
 */
export function composeNetworkPolicy(
  layers: HostRuleLayers,
  basePolicy: NetworkPolicy | undefined,
): NetworkPolicy {
  const loweredHostRules = layers.toLoweredHostRules();
  const hostCount = Object.keys(loweredHostRules).length;

  if (basePolicy === undefined) {
    return { allow: loweredHostRules };
  }
  if (basePolicy === "allow-all") {
    return hostCount === 0
      ? "allow-all"
      : { allow: { "*": [], ...loweredHostRules } };
  }
  if (basePolicy === "deny-all") {
    return hostCount === 0 ? "deny-all" : { allow: loweredHostRules };
  }

  const baseAllow = cloneBaseAllow(basePolicy);
  const baseAllowKeys = Object.keys(baseAllow).sort(asciiCompare);
  const mergedKeys = new Set<string>([
    ...baseAllowKeys,
    ...Object.keys(loweredHostRules),
  ]);
  const sortedKeys = [...mergedKeys].sort((a, b) => {
    if (a === "*") return -1;
    if (b === "*") return 1;
    return asciiCompare(a, b);
  });

  const composedAllow: Record<string, NetworkPolicyRule[]> = {};
  for (const key of sortedKeys) {
    const scbRules = loweredHostRules[key] ?? [];
    const existingRules = baseAllow[key] ?? [];
    if (scbRules.length === 0) {
      composedAllow[key] = existingRules;
      continue;
    }

    const outerResponseRules: NetworkPolicyRule[] = [];
    for (const rule of existingRules) {
      if (isResponseRule(rule)) {
        outerResponseRules.push(rule);
      }
    }
    for (const outerKey of baseAllowKeys) {
      if (outerKey === key || !hostPatternCovers(outerKey, key)) {
        continue;
      }
      for (const rule of baseAllow[outerKey] ?? []) {
        if (isResponseRule(rule)) {
          outerResponseRules.push(rule);
        }
      }
    }

    composedAllow[key] = [...outerResponseRules, ...scbRules];
  }

  const composed: NetworkPolicyObject = { allow: composedAllow };
  if (basePolicy.subnets) {
    composed.subnets = {
      ...(basePolicy.subnets.allow ? { allow: [...basePolicy.subnets.allow] } : {}),
      ...(basePolicy.subnets.deny ? { deny: [...basePolicy.subnets.deny] } : {}),
    };
  }
  return composed;
}
