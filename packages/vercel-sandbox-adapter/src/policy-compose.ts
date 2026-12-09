// First-match-wins host rule stack and outer `basePolicy` composition (SCB §3.1).
//
// Per-host rule order is structurally fixed here:
//   0. Outer `basePolicy` `response` (denial) rules — direct and inherited from
//      covering wildcards — so credential attachment never bypasses outer denials.
//   1. Cross-host misbound placeholder denials (403 scb_placeholder_misbound).
//   2. Wrong-slot misbound placeholder denials (403 scb_placeholder_misbound),
//      ahead of match-headers transforms so a valid Authorization placeholder
//      cannot shadow a replayed placeholder in another header on the same request.
//   3. Authorized placeholder-matched rules (deny -> allow transform -> catch-all 403).
//   4. Unconditional rules (allow-guarded transforms + merged unguarded transform).
//   5. Any remaining outer non-response rules (only reachable with widenOuterPolicy).

import { hostPatternCovers } from "./glob.ts";
import { asciiCompare } from "./normalize.ts";
import type {
  NetworkPolicy,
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
  return "response" in rule;
}

/**
 * Checks SCB §3.1 outer firewall compatibility before emitting rules:
 * bound hosts must be allowed by `basePolicy` and must not collide with
 * existing non-response rules (`transform`/`forwardURL`) unless
 * `widenOuterPolicy` is explicitly set.
 */
export function checkOuterPolicyCompatibility(
  boundHosts: ReadonlySet<string>,
  basePolicy: NetworkPolicy | undefined,
  widenOuterPolicy: boolean,
): { ok: true } | { ok: false; reasons: string[] } {
  if (boundHosts.size === 0 || basePolicy === undefined || widenOuterPolicy) {
    return { ok: true };
  }

  const sortedHosts = [...boundHosts].sort(asciiCompare);

  if (basePolicy === "deny-all") {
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

  const deniedHosts = sortedHosts.filter(
    (boundHost) =>
      !baseAllowedPatterns.some((pattern) =>
        hostPatternCovers(pattern, boundHost),
      ),
  );
  if (deniedHosts.length > 0) {
    return {
      ok: false,
      reasons: [
        `basePolicy.allow does not permit bound host(s) [${deniedHosts.join(", ")}]; pass widenOuterPolicy: true to widen the outer allow-list (§3.1)`,
      ],
    };
  }

  for (const boundHost of sortedHosts) {
    for (const outerKey of baseAllowedPatterns) {
      if (outerKey === boundHost || hostPatternCovers(outerKey, boundHost)) {
        const existing = baseAllowMap[outerKey] ?? [];
        if (existing.some((rule) => !isResponseRule(rule))) {
          return {
            ok: false,
            reasons: [
              `basePolicy.allow["${outerKey}"] contains existing non-response rules that conflict with lowered SCB rules for "${boundHost}" under first-match-wins evaluation; pass widenOuterPolicy: true to override`,
            ],
          };
        }
      }
    }
  }

  return { ok: true };
}

export class HostRuleLayers {
  private readonly crossHostMisbound = new Map<string, NetworkPolicyRule[]>();
  private readonly wrongSlotMisbound = new Map<string, NetworkPolicyRule[]>();
  private readonly matchHeaders = new Map<string, NetworkPolicyRule[]>();
  private readonly unconditional = new Map<string, NetworkPolicyRule[]>();
  private readonly mergedUnguardedHeaders = new Map<
    string,
    Map<string, string>
  >();

  private pushTo(
    bucketMap: Map<string, NetworkPolicyRule[]>,
    host: string,
    rule: NetworkPolicyRule,
  ): void {
    let arr = bucketMap.get(host);
    if (!arr) {
      arr = [];
      bucketMap.set(host, arr);
    }
    arr.push(rule);
  }

  addCrossHostMisbound(host: string, rule: NetworkPolicyRule): void {
    this.pushTo(this.crossHostMisbound, host, rule);
  }

  addWrongSlotMisbound(host: string, rule: NetworkPolicyRule): void {
    this.pushTo(this.wrongSlotMisbound, host, rule);
  }

  addMatchHeader(host: string, rule: NetworkPolicyRule): void {
    this.pushTo(this.matchHeaders, host, rule);
  }

  addUnconditional(host: string, rule: NetworkPolicyRule): void {
    this.pushTo(this.unconditional, host, rule);
  }

  /**
   * Accumulates unguarded unconditional headers on the same host so they emit
   * as one multi-header `transform` rule under first-match-wins evaluation.
   */
  addUnguardedHeader(host: string, wireName: string, value: string): void {
    let hdrMap = this.mergedUnguardedHeaders.get(host);
    if (!hdrMap) {
      hdrMap = new Map<string, string>();
      this.mergedUnguardedHeaders.set(host, hdrMap);
    }
    hdrMap.set(wireName, value);
  }

  /**
   * Flattens all lowered layers in deterministic first-match-wins order for
   * every host in `boundHosts` (preserving hosts with empty rule arrays, such
   * as expired unconditional grants, so allow-list membership stays explicit).
   */
  toLoweredHostRules(
    boundHosts: ReadonlySet<string>,
  ): Record<string, NetworkPolicyRule[]> {
    const allHosts = new Set<string>([
      ...boundHosts,
      ...this.crossHostMisbound.keys(),
      ...this.wrongSlotMisbound.keys(),
      ...this.matchHeaders.keys(),
      ...this.unconditional.keys(),
      ...this.mergedUnguardedHeaders.keys(),
    ]);

    const out: Record<string, NetworkPolicyRule[]> = {};
    for (const host of [...allHosts].sort(asciiCompare)) {
      const rules: NetworkPolicyRule[] = [
        ...(this.crossHostMisbound.get(host) ?? []),
        ...(this.wrongSlotMisbound.get(host) ?? []),
        ...(this.matchHeaders.get(host) ?? []),
        ...(this.unconditional.get(host) ?? []),
      ];

      const unguarded = this.mergedUnguardedHeaders.get(host);
      if (unguarded && unguarded.size > 0) {
        const mergedHeaders: Record<string, string> = {};
        const sortedEntries = [...unguarded.entries()].sort((a, b) =>
          asciiCompare(a[0], b[0]),
        );
        for (const [name, value] of sortedEntries) {
          mergedHeaders[name] = value;
        }
        rules.push({ transform: [{ headers: mergedHeaders }] });
      }

      out[host] = rules;
    }
    return out;
  }
}

/**
 * Composes lowered per-host SCB rules with an optional outer `basePolicy`,
 * placing outer `response` denials (direct and wildcard-inherited) ahead of
 * lowered SCB rules.
 */
export function composeNetworkPolicy(
  layers: HostRuleLayers,
  boundHosts: ReadonlySet<string>,
  basePolicy: NetworkPolicy | undefined,
): NetworkPolicy {
  const loweredHostRules = layers.toLoweredHostRules(boundHosts);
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
    const outerNonResponseRules: NetworkPolicyRule[] = [];
    for (const rule of existingRules) {
      if (isResponseRule(rule)) {
        outerResponseRules.push(rule);
      } else {
        outerNonResponseRules.push(rule);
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

    composedAllow[key] = [
      ...outerResponseRules,
      ...scbRules,
      ...outerNonResponseRules,
    ];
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
