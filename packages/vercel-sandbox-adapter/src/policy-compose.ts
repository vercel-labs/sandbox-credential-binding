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

import {
  hostPatternCovers,
  hostsOverlap,
  isValidHostPattern,
} from "../../scb-core/src/index.ts";
import { asciiCompare } from "./normalize.ts";
import type {
  NetworkPolicy,
  NetworkPolicyMatch,
  NetworkPolicyObject,
  NetworkPolicyRule,
} from "./types.ts";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isValidOuterHostKey(host: string): boolean {
  return host === "*" || isValidHostPattern(host);
}

function setSafeProp<T>(obj: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(obj, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function cloneBaseAllowMap(
  basePolicy: NetworkPolicyObject,
): Map<string, NetworkPolicyRule[]> {
  const out = new Map<string, NetworkPolicyRule[]>();
  if (Array.isArray(basePolicy.allow)) {
    for (const host of basePolicy.allow) {
      out.set(host, []);
    }
  } else if (isPlainObject(basePolicy.allow)) {
    for (const [host, rules] of Object.entries(basePolicy.allow)) {
      out.set(host, [...(rules as NetworkPolicyRule[])]);
    }
  }
  return out;
}

/**
 * Fail-closed runtime validation of `options.basePolicy` so string typos (e.g.
 * `"deny_all"`), `null`, invalid allow-list host keys (uppercase, trailing dot,
 * or non-array rule entries), or malformed structures cannot silently widen or
 * crash policy composition.
 */
export function validateBasePolicyOption(
  basePolicy: unknown,
): { ok: true } | { ok: false; reasons: string[] } {
  if (
    basePolicy === undefined ||
    basePolicy === "allow-all" ||
    basePolicy === "deny-all"
  ) {
    return { ok: true };
  }
  if (!isPlainObject(basePolicy)) {
    return {
      ok: false,
      reasons: [
        `invalid basePolicy (${typeof basePolicy === "string" ? JSON.stringify(basePolicy) : String(basePolicy)}); expected "allow-all", "deny-all", or a NetworkPolicyObject`,
      ],
    };
  }
  if (basePolicy.allow !== undefined) {
    const seenLower = new Set<string>();
    if (Array.isArray(basePolicy.allow)) {
      for (let i = 0; i < basePolicy.allow.length; i += 1) {
        const host = basePolicy.allow[i];
        if (typeof host !== "string" || !isValidOuterHostKey(host)) {
          return {
            ok: false,
            reasons: [
              `basePolicy.allow[${i}]: invalid host pattern ${JSON.stringify(host)} (expected "*", lowercase DNS host, or *.label.label without trailing dot)`,
            ],
          };
        }
        const lower = host.toLowerCase();
        if (seenLower.has(lower)) {
          return {
            ok: false,
            reasons: [
              `basePolicy.allow[${i}]: duplicate host pattern "${host}"`,
            ],
          };
        }
        seenLower.add(lower);
      }
    } else if (isPlainObject(basePolicy.allow)) {
      for (const [host, rules] of Object.entries(basePolicy.allow)) {
        if (!isValidOuterHostKey(host)) {
          return {
            ok: false,
            reasons: [
              `basePolicy.allow["${host}"]: invalid host pattern (expected "*", lowercase DNS host, or *.label.label without trailing dot)`,
            ],
          };
        }
        const lower = host.toLowerCase();
        if (seenLower.has(lower)) {
          return {
            ok: false,
            reasons: [
              `basePolicy.allow["${host}"]: duplicate host pattern after normalization`,
            ],
          };
        }
        seenLower.add(lower);
        if (!Array.isArray(rules)) {
          return {
            ok: false,
            reasons: [
              `basePolicy.allow["${host}"]: rules must be an array`,
            ],
          };
        }
      }
    } else {
      return {
        ok: false,
        reasons: ["basePolicy.allow: must be an array of host patterns or a host-to-rules map"],
      };
    }
  }
  return { ok: true };
}

function isResponseRule(rule: NetworkPolicyRule): boolean {
  return "response" in rule && rule.response !== undefined;
}

/**
 * Returns true if any outer `basePolicy` response rule covering an active SCB
 * host matches on `path` (meaning v5's raw-path matcher can be bypassed via
 * `%2e%2e` or `//` while still reaching the SCB credential transform).
 */
export function hasOuterPathScopedResponseRules(
  activeHosts: ReadonlySet<string>,
  basePolicy: NetworkPolicy | undefined,
): boolean {
  if (
    activeHosts.size === 0 ||
    !basePolicy ||
    typeof basePolicy !== "object"
  ) {
    return false;
  }
  const baseAllowMap = cloneBaseAllowMap(basePolicy);
  for (const activeHost of activeHosts) {
    for (const [outerKey, rules] of baseAllowMap.entries()) {
      if (
        outerKey !== "*" &&
        outerKey !== activeHost &&
        !hostsOverlap(outerKey, activeHost)
      ) {
        continue;
      }
      if (
        rules.some(
          (rule) =>
            isResponseRule(rule) && rule.match?.path !== undefined,
        )
      ) {
        return true;
      }
    }
  }
  return false;
}

function outerSpecificityCompare(a: string, b: string): number {
  if (a === b) return 0;
  if (a === "*") return 1;
  if (b === "*") return -1;
  // More specific wildcard (more labels, e.g. *.sub.example.test) precedes
  // broader wildcard (*.example.test).
  const aWild = a.startsWith("*.");
  const bWild = b.startsWith("*.");
  if (!aWild && bWild) return -1;
  if (aWild && !bWild) return 1;
  const aDepth = a.split(".").length;
  const bDepth = b.split(".").length;
  if (aDepth !== bDepth) return bDepth - aDepth;
  return asciiCompare(a, b);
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

  const baseAllowMap = cloneBaseAllowMap(basePolicy);
  const baseAllowedPatterns = [...baseAllowMap.keys()].sort(asciiCompare);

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
      const existing = baseAllowMap.get(outerKey) ?? [];
      if (existing.some((rule) => !isResponseRule(rule))) {
        return {
          ok: false,
          reasons: [
            `basePolicy.allow["${outerKey}"] contains existing non-response rules (transform/forwardURL) that overlap lowered SCB host "${activeHost}"; widening the allow-list cannot safely override or preempt outer transforms or forwardURL routes`,
          ],
        };
      }
      // If a wildcard SCB grant overlaps a narrower outer key (even with empty
      // rules `[]`), exact/narrower host keys exclusively shadow wildcards on
      // @vercel/sandbox@5.1.0, silently bypassing SCB allow/catch-all/tombstone
      // rules on that host.
      if (
        outerKey !== "*" &&
        outerKey !== activeHost &&
        !hostPatternCovers(outerKey, activeHost)
      ) {
        return {
          ok: false,
          reasons: [
            `wildcard SCB host "${activeHost}" overlaps narrower outer basePolicy.allow["${outerKey}"]; exact/narrower host keys exclusively shadow wildcards in @vercel/sandbox@5.1.0 even when empty`,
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
  private readonly forwardRules = new Map<string, string>();

  addMatchHeader(host: string, rule: NetworkPolicyRule): void {
    let arr = this.matchHeaders.get(host);
    if (!arr) {
      arr = [];
      this.matchHeaders.set(host, arr);
    }
    arr.push(rule);
  }

  addForwardRule(host: string, forwardURL: string): void {
    this.forwardRules.set(host, forwardURL);
  }

  mergeFrom(other: HostRuleLayers): void {
    for (const [host, rules] of other.matchHeaders.entries()) {
      for (const rule of rules) {
        this.addMatchHeader(host, rule);
      }
    }
    for (const [host, byMatch] of other.mergedInject.entries()) {
      for (const bucket of byMatch.values()) {
        for (const [wireName, value] of bucket.headers.entries()) {
          this.addInjectHeader(host, bucket.match, wireName, value);
        }
      }
    }
    for (const [host, url] of other.forwardRules.entries()) {
      this.addForwardRule(host, url);
    }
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
  toLoweredHostRulesMap(): Map<string, NetworkPolicyRule[]> {
    const allHosts = new Set<string>([
      ...this.matchHeaders.keys(),
      ...this.mergedInject.keys(),
      ...this.forwardRules.keys(),
    ]);

    const out = new Map<string, NetworkPolicyRule[]>();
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

      const forwardURL = this.forwardRules.get(host);
      if (forwardURL !== undefined) {
        rules.push({ forwardURL });
      }

      if (rules.length > 0) {
        out.set(host, rules);
      }
    }
    return out;
  }

  toLoweredHostRules(): Record<string, NetworkPolicyRule[]> {
    const out: Record<string, NetworkPolicyRule[]> = {};
    for (const [host, rules] of this.toLoweredHostRulesMap().entries()) {
      setSafeProp(out, host, rules);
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
  const loweredHostRulesMap = layers.toLoweredHostRulesMap();
  const loweredHostRules = layers.toLoweredHostRules();
  const hostCount = loweredHostRulesMap.size;

  if (basePolicy === undefined) {
    return { allow: loweredHostRules };
  }
  if (basePolicy === "allow-all") {
    if (hostCount === 0) {
      return "allow-all";
    }
    const allow: Record<string, NetworkPolicyRule[]> = {};
    setSafeProp(allow, "*", []);
    for (const [host, rules] of loweredHostRulesMap.entries()) {
      setSafeProp(allow, host, rules);
    }
    return { allow };
  }
  if (basePolicy === "deny-all") {
    return hostCount === 0 ? "deny-all" : { allow: loweredHostRules };
  }

  const baseAllow = cloneBaseAllowMap(basePolicy);
  const baseAllowKeys = [...baseAllow.keys()].sort(outerSpecificityCompare);
  const mergedKeys = new Set<string>([
    ...baseAllow.keys(),
    ...loweredHostRulesMap.keys(),
  ]);
  const sortedKeys = [...mergedKeys].sort((a, b) => {
    if (a === "*") return -1;
    if (b === "*") return 1;
    return asciiCompare(a, b);
  });

  const composedAllow: Record<string, NetworkPolicyRule[]> = {};
  for (const key of sortedKeys) {
    const scbRules = loweredHostRulesMap.get(key) ?? [];
    const existingRules = baseAllow.get(key) ?? [];
    if (scbRules.length === 0) {
      setSafeProp(composedAllow, key, existingRules);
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
      for (const rule of baseAllow.get(outerKey) ?? []) {
        if (isResponseRule(rule)) {
          outerResponseRules.push(rule);
        }
      }
    }

    setSafeProp(composedAllow, key, [...outerResponseRules, ...scbRules]);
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
