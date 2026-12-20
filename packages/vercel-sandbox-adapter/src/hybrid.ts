// Opt-in hybrid Tier 1 (`NetworkPolicy`) + Tier 2 (`forwardURL`) compiler
// for @vercel/sandbox@5.1.0 (RFC 0002).

import {
  hostsOverlap,
  validateScbGrantBatch,
} from "../../scb-core/src/index.ts";
import {
  buildGuestArtifactsFromGrants,
  compileForwardLayers,
} from "./forward.ts";
import { lowerScbGrantsToNetworkPolicy } from "./lower.ts";
import { asciiCompare } from "./normalize.ts";
import {
  HostRuleLayers,
  composeNetworkPolicy,
  validateBasePolicyOption,
} from "./policy-compose.ts";
import type {
  HybridCompileFailure,
  HybridCompileOptions,
  HybridCompileResult,
  LoweredDegradation,
  NetworkPolicy,
  NetworkPolicyRule,
  ScbCapability,
  ScbGrant,
} from "./types.ts";

function collectGrantHosts(grants: readonly ScbGrant[]): Set<string> {
  const hosts = new Set<string>();
  for (const grant of grants) {
    for (const ep of grant.profile.endpoints) {
      hosts.add(ep.host);
    }
  }
  return hosts;
}

function extractTier1Layers(
  policy: NetworkPolicy,
  tier1Hosts: ReadonlySet<string>,
): HostRuleLayers {
  const layers = new HostRuleLayers();
  if (typeof policy !== "object" || !policy.allow || Array.isArray(policy.allow)) {
    return layers;
  }
  for (const [host, rules] of Object.entries(policy.allow)) {
    if (!tier1Hosts.has(host)) {
      continue;
    }
    for (const rule of rules as NetworkPolicyRule[]) {
      layers.addMatchHeader(host, rule);
    }
  }
  return layers;
}

/**
 * Partitions a validated batch of SCB v0.1 grants across Tier 1 (`NetworkPolicy`
 * lowering) and Tier 2 (`forwardURL` proxy), verifies zero cross-tier host
 * overlap, and composes a single `NetworkPolicy` alongside unified `guestEnv`,
 * `guestFiles`, `tier1Grants`, and `tier2Grants`.
 */
export function compileVercelSandboxPolicy(
  rawGrants: readonly unknown[],
  options: HybridCompileOptions,
): HybridCompileResult {
  const fail = (
    error: HybridCompileFailure["error"],
    missing_capabilities: ScbCapability[],
    reasons: string[],
  ): HybridCompileFailure => ({
    ok: false,
    error,
    missing_capabilities,
    reasons,
  });

  if (!options || typeof options !== "object" || !options.tier2) {
    return fail("scb_invalid_grant", [], ["options.tier2 with forwardURL is required"]);
  }
  const basePolicyValidation = validateBasePolicyOption(options.basePolicy);
  if (!basePolicyValidation.ok) {
    return fail("scb_invalid_grant", [], basePolicyValidation.reasons);
  }
  const nowMs = options.nowMs === undefined ? Date.now() : options.nowMs;
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
    return fail("scb_invalid_grant", [], [
      `invalid nowMs (${String(nowMs)}); expected a finite epoch millisecond timestamp`,
    ]);
  }
  const allowNonExpiring = options.allowNonExpiring ?? false;
  const maxSeverity = options.maxTier1DegradationSeverity ?? "high";

  // 1. Validate full grant batch atomically so cross-tier collisions fail closed.
  const batch = validateScbGrantBatch(rawGrants, {
    allowNonExpiring,
    requirePlaceholders: true,
  });
  if (!batch.ok) {
    return fail(batch.error, [], batch.reasons);
  }

  const sortedGrants = [...batch.grants].sort((a, b) =>
    asciiCompare(a.grant_id, b.grant_id),
  );

  // 2. Partition grants across Tier 1 and Tier 2.
  const tier1Grants: ScbGrant[] = [];
  const tier2Grants: ScbGrant[] = [];

  for (const grant of sortedGrants) {
    const decision = options.route ? options.route(grant) : "auto";
    if (decision === "tier1") {
      tier1Grants.push(grant);
      continue;
    }
    if (decision === "tier2") {
      tier2Grants.push(grant);
      continue;
    }
    if (decision !== "auto") {
      return fail("scb_invalid_grant", [], [
        `invalid route result "${String(decision)}" for grant "${grant.grant_id}"`,
      ]);
    }

    const probe = lowerScbGrantsToNetworkPolicy([grant], {
      ...options.tier1,
      allowNonExpiring,
      nowMs,
      basePolicy: "allow-all",
    });
    if (!probe.ok) {
      tier2Grants.push(grant);
      continue;
    }
    if (
      maxSeverity === "warning" &&
      probe.degradations.some((d) => d.severity === "high")
    ) {
      tier2Grants.push(grant);
      continue;
    }
    tier1Grants.push(grant);
  }

  // 3. Enforce zero host overlap across Tier 1 and Tier 2 (prevents exact/wildcard shadowing).
  const tier1Hosts = collectGrantHosts(tier1Grants);
  const tier2Hosts = collectGrantHosts(tier2Grants);
  for (const h1 of tier1Hosts) {
    for (const h2 of tier2Hosts) {
      if (hostsOverlap(h1, h2)) {
        return fail("scb_grant_conflict", [], [
          `Tier 1 host "${h1}" overlaps Tier 2 forwarded host "${h2}"; route all overlapping hosts to the same tier`,
        ]);
      }
    }
  }

  // 4. Lower Tier 1 grants (if any) and compile Tier 2 forward rules (if any).
  const mergedLayers = new HostRuleLayers();
  const degradations: LoweredDegradation[] = [];
  let forwardedHosts: string[] = [];

  if (tier1Grants.length > 0 || (options.tier1?.tombstones?.length ?? 0) > 0) {
    // Validate outer basePolicy compatibility for Tier 1 + compute Tier 1 degradations.
    const t1WithBase = lowerScbGrantsToNetworkPolicy(tier1Grants, {
      ...options.tier1,
      basePolicy: options.basePolicy,
      widenOuterPolicy: options.widenOuterPolicy,
      allowNonExpiring,
      nowMs,
    });
    if (!t1WithBase.ok) {
      return fail(
        t1WithBase.error,
        t1WithBase.missing_capabilities,
        t1WithBase.reasons,
      );
    }
    // Re-lower without basePolicy so we can compose both tiers cleanly once against basePolicy.
    const t1Bare = lowerScbGrantsToNetworkPolicy(tier1Grants, {
      ...options.tier1,
      allowNonExpiring,
      nowMs,
    });
    if (!t1Bare.ok) {
      return fail(t1Bare.error, t1Bare.missing_capabilities, t1Bare.reasons);
    }
    const t1AllHosts = new Set<string>(tier1Hosts);
    for (const tb of options.tier1?.tombstones ?? []) {
      for (const h of tb.hosts) {
        t1AllHosts.add(h);
      }
    }
    mergedLayers.mergeFrom(extractTier1Layers(t1Bare.networkPolicy, t1AllHosts));
    degradations.push(...t1WithBase.degradations);
  }

  if (tier2Grants.length > 0) {
    const t2 = compileForwardLayers(
      tier2Grants,
      {
        ...options.tier2,
        basePolicy: options.basePolicy,
        widenOuterPolicy: options.widenOuterPolicy,
        allowNonExpiring,
        nowMs,
      },
      nowMs,
    );
    if (!t2.ok) {
      return t2;
    }
    mergedLayers.mergeFrom(t2.layers);
    degradations.push(...t2.degradations);
    forwardedHosts = t2.forwardedHosts;
  }

  // 5. Compose merged Tier 1 + Tier 2 layers once against outer basePolicy.
  const networkPolicy = composeNetworkPolicy(mergedLayers, options.basePolicy);
  const { guestEnv, guestFiles, summaries, nextExpiryMs } =
    buildGuestArtifactsFromGrants(sortedGrants, nowMs);

  return {
    ok: true,
    networkPolicy,
    guestEnv,
    guestFiles,
    nextExpiryMs,
    degradations,
    grants: summaries,
    tier1Grants,
    tier2Grants,
    forwardedHosts,
  };
}
