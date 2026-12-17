// Top-level lowering pipeline from SCB v0.1 Resolved Proxy Grants to
// @vercel/sandbox@5.1.0 `NetworkPolicy` plus secret-free guest env, rendered
// files, reconciliation metadata, and explicit degradation diagnostics.

import { collectDegradations } from "./degradations.ts";
import {
  compilePathGlobToRe2,
  validateScbGrant,
} from "../../scb-core/src/index.ts";
import {
  asciiCompare,
  checkCompositionConflicts,
  normalizeGrants,
  type NormalizedGrant,
  type NormalizedTombstone,
} from "./normalize.ts";
import {
  checkOuterPolicyCompatibility,
  composeNetworkPolicy,
  hasOuterPathScopedResponseRules,
  HostRuleLayers,
  validateBasePolicyOption,
} from "./policy-compose.ts";
import {
  checkGrantSupportability,
  isValidPlaceholderStrategy,
  type LoweringConfig,
} from "./target.ts";
import type {
  LowerFailure,
  LowerOptions,
  LowerResult,
  LoweredGrantSummary,
  LoweredGuestFile,
  NetworkPolicyKeyValueMatcher,
  NetworkPolicyMatch,
  NetworkPolicyMatcher,
  NetworkPolicyResponse,
  ScbCapability,
  ScbGrant,
} from "./types.ts";

const DEFAULT_FILE_MODE = 0o600;

function buildPathMatcher(glob: string): NetworkPolicyMatcher | undefined {
  if (glob === "/**") {
    return undefined;
  }
  if (!glob.includes("*")) {
    return { exact: glob };
  }
  return { regex: compilePathGlobToRe2(glob) };
}

function buildMatchObject(
  headerMatcher: NetworkPolicyKeyValueMatcher | undefined,
  methods: readonly string[] | undefined,
  pathMatcher: NetworkPolicyMatcher | undefined,
): NetworkPolicyMatch | undefined {
  const match: NetworkPolicyMatch = {};
  let hasField = false;
  if (headerMatcher) {
    match.headers = [headerMatcher];
    hasField = true;
  }
  if (methods && methods.length > 0) {
    match.method = [...new Set(methods)].sort(asciiCompare);
    hasField = true;
  }
  if (pathMatcher) {
    match.path = pathMatcher;
    hasField = true;
  }
  return hasField ? match : undefined;
}

function makeErrorResponse(code: string): NetworkPolicyResponse {
  return {
    statusCode: 403,
    contentType: "application/json",
    body: JSON.stringify({ error: code }),
  };
}

function validateAndSortBatch(
  rawGrants: readonly unknown[],
  allowNonExpiring: boolean,
):
  | { ok: true; grants: ScbGrant[] }
  | { ok: false; error: LowerFailure["error"]; reasons: string[] } {
  if (!Array.isArray(rawGrants)) {
    return {
      ok: false,
      error: "scb_invalid_grant",
      reasons: ["grants input must be an array"],
    };
  }

  const validated: ScbGrant[] = [];
  const seenIds = new Set<string>();

  for (let i = 0; i < rawGrants.length; i += 1) {
    const res = validateScbGrant(rawGrants[i], {
      allowNonExpiring,
      requirePlaceholders: true,
    });
    if (!res.ok) {
      return {
        ok: false,
        error: res.error,
        reasons: res.reasons.map((r) => `grants[${i}]: ${r}`),
      };
    }
    if (seenIds.has(res.grant.grant_id)) {
      return {
        ok: false,
        error: "scb_grant_conflict",
        reasons: [`duplicate grant_id "${res.grant.grant_id}" in grant set`],
      };
    }
    seenIds.add(res.grant.grant_id);
    validated.push(res.grant);
  }

  validated.sort((a, b) => asciiCompare(a.grant_id, b.grant_id));
  return { ok: true, grants: validated };
}

function emitAuthorizedRules(
  grants: readonly NormalizedGrant[],
  layers: HostRuleLayers,
): void {
  for (const grant of grants) {
    if (grant.mode === "placeholder") {
      for (const endpoint of grant.endpoints) {
        for (const binding of endpoint.bindings) {
          for (const slot of binding.slots) {
            const secretHeaderValue = slot.formatSecret(binding.secretValue);
            const headerMatcher = slot.buildMatcher(binding.placeholder);

            if (grant.expired) {
              // Never emit expired secret bytes; emit 403 scb_grant_expired for new connections.
              layers.addMatchHeader(endpoint.host, {
                match: { headers: [headerMatcher] },
                response: makeErrorResponse("scb_grant_expired"),
              });
              continue;
            }

            // Allow transforms (or single wildcard transform when no allow rules declared).
            if (endpoint.allowRules.length === 0) {
              layers.addMatchHeader(endpoint.host, {
                match: { headers: [headerMatcher] },
                transform: [{ headers: { [slot.wireName]: secretHeaderValue } }],
              });
            } else {
              for (const rule of endpoint.allowRules) {
                for (const glob of rule.paths ?? ["/**"]) {
                  layers.addMatchHeader(endpoint.host, {
                    match: buildMatchObject(
                      headerMatcher,
                      rule.methods,
                      buildPathMatcher(glob),
                    ),
                    transform: [
                      { headers: { [slot.wireName]: secretHeaderValue } },
                    ],
                  });
                }
              }

              // Trailing placeholder catch-all 403 (preserves unauthenticated passthrough).
              layers.addMatchHeader(endpoint.host, {
                match: { headers: [headerMatcher] },
                response: makeErrorResponse("scb_endpoint_denied"),
              });
            }
          }
        }
      }
      continue;
    }

    // mode === "inject": emit nothing if expired (and never create an empty host entry).
    if (grant.expired) {
      continue;
    }

    for (const endpoint of grant.endpoints) {
      for (const binding of endpoint.bindings) {
        for (const slot of binding.slots) {
          const secretHeaderValue = slot.formatSecret(binding.secretValue);
          if (endpoint.allowRules.length === 0) {
            layers.addInjectHeader(
              endpoint.host,
              undefined,
              slot.wireName,
              secretHeaderValue,
            );
          } else {
            for (const rule of endpoint.allowRules) {
              for (const glob of rule.paths ?? ["/**"]) {
                const match = buildMatchObject(
                  undefined,
                  rule.methods,
                  buildPathMatcher(glob),
                );
                layers.addInjectHeader(
                  endpoint.host,
                  match,
                  slot.wireName,
                  secretHeaderValue,
                );
              }
            }
          }
        }
      }
    }
  }
}

function emitTombstoneRules(
  tombstones: readonly NormalizedTombstone[],
  layers: HostRuleLayers,
): void {
  for (const tombstone of tombstones) {
    const errorCode =
      tombstone.reason === "revoked" ? "scb_grant_revoked" : "scb_grant_expired";
    for (const host of tombstone.hosts) {
      for (const slot of tombstone.slots) {
        layers.addMatchHeader(host, {
          match: { headers: [slot.buildMatcher(tombstone.placeholder)] },
          response: makeErrorResponse(errorCode),
        });
      }
    }
  }
}

function collectGuestArtifacts(
  grants: readonly NormalizedGrant[],
  nowMs: number,
): {
  guestEnv: Record<string, string>;
  guestFiles: LoweredGuestFile[];
  summaries: LoweredGrantSummary[];
  nextExpiryMs: number | null;
} {
  const envEntries: Array<[string, string]> = [];
  const guestFiles: LoweredGuestFile[] = [];
  const summaries: LoweredGrantSummary[] = [];
  let nextExpiryMs: number | null = null;

  for (const grant of grants) {
    const ttlMs =
      grant.expiresAtMs !== null ? Math.max(0, grant.expiresAtMs - nowMs) : null;
    if (grant.expiresAtMs !== null && !grant.expired) {
      if (nextExpiryMs === null || grant.expiresAtMs < nextExpiryMs) {
        nextExpiryMs = grant.expiresAtMs;
      }
    }

    summaries.push({
      grantId: grant.grantId,
      profileId: grant.profileId,
      mode: grant.mode,
      hosts: [...grant.hosts],
      expiresAt: grant.expiresAt,
      expiresAtMs: grant.expiresAtMs,
      ttlMs,
      expired: grant.expired,
    });

    if (grant.mode !== "placeholder") {
      continue;
    }

    for (const binding of grant.bindings) {
      const placeholder = binding.placeholder;
      if (binding.credential.env) {
        for (const envName of binding.credential.env) {
          envEntries.push([envName, placeholder]);
        }
      }
      if (binding.credential.files) {
        for (const file of binding.credential.files) {
          guestFiles.push({
            path: file.path,
            content: file.content.replaceAll("{{placeholder}}", () => placeholder),
            mode: file.mode ?? DEFAULT_FILE_MODE,
            grantId: grant.grantId,
            credentialId: binding.credential.id,
          });
        }
      }
    }
  }

  const guestEnv = Object.fromEntries(
    envEntries.sort((a, b) => asciiCompare(a[0], b[0])),
  );
  guestFiles.sort((a, b) => asciiCompare(a.path, b.path));

  return { guestEnv, guestFiles, summaries, nextExpiryMs };
}

/**
 * Pure, deterministic compiler lowering SCB v0.1 Resolved Proxy Grants (and
 * optional secret-free tombstones) into an `@vercel/sandbox@5.1.0` `NetworkPolicy`
 * plus secret-free guest env, rendered files, reconciliation metadata, and
 * explicit degradation diagnostics.
 */
export function lowerScbGrantsToNetworkPolicy(
  rawGrants: readonly unknown[],
  options: LowerOptions = {},
): LowerResult {
  const rawStrategy: unknown = options.placeholderStrategy ?? "fail-closed";
  const fail = (
    error: LowerFailure["error"],
    missing_capabilities: ScbCapability[],
    reasons: string[],
  ): LowerFailure => ({
    ok: false,
    placeholderStrategy:
      typeof rawStrategy === "string" ? rawStrategy : String(rawStrategy),
    error,
    missing_capabilities,
    reasons,
  });

  // 0. Validate runtime options fail-closed (never let typos or NaN bypass fail-closed).
  if (!isValidPlaceholderStrategy(rawStrategy)) {
    return fail("scb_invalid_grant", [], [
      `unsupported placeholderStrategy "${String(rawStrategy)}"; expected "fail-closed" or "match-headers"`,
    ]);
  }
  const basePolicyValidation = validateBasePolicyOption(options.basePolicy);
  if (!basePolicyValidation.ok) {
    return fail("scb_invalid_grant", [], basePolicyValidation.reasons);
  }
  const config: LoweringConfig = { placeholderStrategy: rawStrategy };
  const widenOuterPolicy = options.widenOuterPolicy ?? false;
  const allowNonExpiring = options.allowNonExpiring ?? false;
  const nowMs = options.nowMs === undefined ? Date.now() : options.nowMs;
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
    return fail("scb_invalid_grant", [], [
      `invalid nowMs (${String(nowMs)}); expected a finite epoch millisecond timestamp`,
    ]);
  }

  if (
    options.tombstones !== undefined &&
    Array.isArray(options.tombstones) &&
    options.tombstones.length > 0 &&
    config.placeholderStrategy === "fail-closed"
  ) {
    return fail("scb_unsupported", ["scb.core"], [
      `tombstones require placeholderStrategy "match-headers" (fails closed under "fail-closed")`,
    ]);
  }

  // 1. Validate every Resolved Proxy Grant (requiring explicit placeholders) and sort deterministically.
  const batch = validateAndSortBatch(rawGrants, allowNonExpiring);
  if (!batch.ok) {
    return fail(batch.error, [], batch.reasons);
  }

  // 2. Check @vercel/sandbox@5.1.0 supportability (fail closed on placeholder under fail-closed, deny rules, non-header placements, non-443 ports).
  const support = checkGrantSupportability(batch.grants, config);
  if (!support.ok) {
    return fail("scb_unsupported", support.missingCapabilities, support.reasons);
  }

  // 3. Check cross-grant collisions, validate secret-free tombstones, and build typed lowering IR.
  const normalized = normalizeGrants(batch.grants, options.tombstones, nowMs);
  if (!normalized.ok) {
    return fail(normalized.error, [], normalized.reasons);
  }

  // 4. Reject overlapping host topologies, mixed/multi-slot shadowing, and outer basePolicy conflicts.
  const conflicts = checkCompositionConflicts(
    normalized.grants,
    normalized.tombstones,
    normalized.activeHosts,
  );
  if (!conflicts.ok) {
    return fail("scb_grant_conflict", [], conflicts.reasons);
  }
  const outerCheck = checkOuterPolicyCompatibility(
    normalized.activeHosts,
    options.basePolicy,
    widenOuterPolicy,
  );
  if (!outerCheck.ok) {
    return fail("scb_grant_conflict", [], outerCheck.reasons);
  }

  // 5. Emit per-host rules and compose with outer basePolicy in first-match-wins order.
  const layers = new HostRuleLayers();
  emitAuthorizedRules(normalized.grants, layers);
  emitTombstoneRules(normalized.tombstones, layers);
  const networkPolicy = composeNetworkPolicy(layers, options.basePolicy);

  // 6. Assemble secret-free guest outputs, reconciliation metadata, and degradation diagnostics.
  const { guestEnv, guestFiles, summaries, nextExpiryMs } =
    collectGuestArtifacts(normalized.grants, nowMs);
  const outerPathDenials = hasOuterPathScopedResponseRules(
    normalized.activeHosts,
    options.basePolicy,
  );
  const degradations = collectDegradations(
    normalized.grants,
    normalized.tombstones,
    outerPathDenials,
  );

  return {
    ok: true,
    placeholderStrategy: config.placeholderStrategy,
    networkPolicy,
    guestEnv,
    guestFiles,
    nextExpiryMs,
    degradations,
    grants: summaries,
  };
}
