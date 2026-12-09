// Top-level lowering pipeline from SCB v0.1 Resolved Proxy Grants to Vercel
// Sandbox `NetworkPolicy` plus secret-free guest env, rendered files, expiry
// timers, and explicit degradation diagnostics.

import { collectDegradations } from "./degradations.ts";
import { compilePathGlobToRe2, escapeRe2, hostsOverlap } from "./glob.ts";
import {
  asciiCompare,
  checkUnconditionalConflicts,
  normalizeGrants,
  type NormalizedGrant,
} from "./normalize.ts";
import {
  checkOuterPolicyCompatibility,
  composeNetworkPolicy,
  HostRuleLayers,
} from "./policy-compose.ts";
import {
  checkGrantSupportability,
  TARGET_CAPABILITIES,
  type LoweringConfig,
} from "./target.ts";
import type {
  LowerFailure,
  LowerOptions,
  LowerResult,
  LowerTarget,
  LoweredGrantSummary,
  LoweredGrantTimer,
  LoweredGuestFile,
  NetworkPolicyKeyValueMatcher,
  NetworkPolicyMatch,
  NetworkPolicyMatcher,
  NetworkPolicyResponse,
  PlaceholderStrategy,
  ScbCapability,
  ScbGrant,
} from "./types.ts";
import { validateScbGrant } from "./validate.ts";

const DEFAULT_FILE_MODE = 0o600;
const BASE_INSPECTED_HEADERS = [
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
];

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
    match.method = [...methods];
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
    const res = validateScbGrant(rawGrants[i], { allowNonExpiring });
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
  config: LoweringConfig,
  layers: HostRuleLayers,
): void {
  for (const grant of grants) {
    if (grant.dispatch === "match-headers") {
      for (const endpoint of grant.endpoints) {
        for (const binding of endpoint.bindings) {
          for (const slot of binding.slots) {
            const secretHeaderValue = slot.formatSecret(binding.secretValue);
            const headerMatcher = slot.buildMatcher(binding.placeholder);

            if (grant.expired) {
              // Never emit expired secret bytes; on v5 emit 403 scb_grant_expired.
              if (config.capabilities.responseRules) {
                layers.addMatchHeader(endpoint.host, {
                  match: { headers: [headerMatcher] },
                  response: makeErrorResponse("scb_grant_expired"),
                });
              }
              continue;
            }

            // 1. Leading deny response rules (v5 only; v2/transform-only fail closed earlier).
            for (const rule of endpoint.denyRules) {
              for (const glob of rule.paths ?? ["/**"]) {
                layers.addMatchHeader(endpoint.host, {
                  match: buildMatchObject(
                    headerMatcher,
                    rule.methods,
                    buildPathMatcher(glob),
                  ),
                  response: makeErrorResponse("scb_endpoint_denied"),
                });
              }
            }

            // 2. Allow transforms (or single wildcard transform when no allow rules declared).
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

              // 3. Trailing placeholder catch-all 403 (preserves unauthenticated passthrough).
              if (config.capabilities.responseRules) {
                layers.addMatchHeader(endpoint.host, {
                  match: { headers: [headerMatcher] },
                  response: makeErrorResponse("scb_endpoint_denied"),
                });
              }
            }
          }
        }
      }
      continue;
    }

    // Unconditional dispatch (mode === "inject" or placeholderStrategy === "ambient").
    if (grant.expired) {
      continue;
    }

    for (const endpoint of grant.endpoints) {
      for (const binding of endpoint.bindings) {
        for (const slot of binding.slots) {
          const secretHeaderValue = slot.formatSecret(binding.secretValue);
          if (endpoint.allowRules.length === 0) {
            layers.addUnguardedHeader(
              endpoint.host,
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
                layers.addUnconditional(endpoint.host, {
                  ...(match ? { match } : {}),
                  transform: [
                    { headers: { [slot.wireName]: secretHeaderValue } },
                  ],
                });
              }
            }
          }
        }
      }
    }
  }
}

function emitMisboundRules(
  grants: readonly NormalizedGrant[],
  boundHosts: ReadonlySet<string>,
  config: LoweringConfig,
  layers: HostRuleLayers,
): void {
  if (
    !config.emitMisboundDenyRules ||
    !config.capabilities.responseRules ||
    config.placeholderStrategy !== "match-headers"
  ) {
    return;
  }

  const inspectedHeaders = new Set<string>(BASE_INSPECTED_HEADERS);
  for (const grant of grants) {
    for (const binding of grant.bindings) {
      for (const slot of binding.slots) {
        inspectedHeaders.add(slot.canonicalName);
      }
    }
  }
  const sortedHeaders = [...inspectedHeaders].sort(asciiCompare);
  const sortedHosts = [...boundHosts].sort(asciiCompare);

  for (const grant of grants) {
    if (grant.mode !== "placeholder") {
      continue;
    }
    for (const binding of grant.bindings) {
      const placeholder = binding.placeholder;
      const authorizedSlots = new Set(binding.slots.map((s) => s.canonicalName));

      for (const host of sortedHosts) {
        const isAuthorizedOnHost = grant.endpoints.some(
          (ep) =>
            hostsOverlap(ep.host, host) &&
            ep.bindings.some((b) => b.credential.id === binding.credential.id),
        );

        for (const headerName of sortedHeaders) {
          if (isAuthorizedOnHost && authorizedSlots.has(headerName)) {
            continue;
          }
          const denyRule = {
            match: {
              headers: [
                {
                  key: { regex: `^(?i:${escapeRe2(headerName)})$` },
                  value: { regex: escapeRe2(placeholder) },
                },
              ],
            },
            response: makeErrorResponse("scb_placeholder_misbound"),
          };
          if (isAuthorizedOnHost) {
            layers.addWrongSlotMisbound(host, denyRule);
          } else {
            layers.addCrossHostMisbound(host, denyRule);
          }
        }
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
  timers: LoweredGrantTimer[];
  summaries: LoweredGrantSummary[];
} {
  const envEntries: Array<[string, string]> = [];
  const guestFiles: LoweredGuestFile[] = [];
  const timers: LoweredGrantTimer[] = [];
  const summaries: LoweredGrantSummary[] = [];

  for (const grant of grants) {
    if (grant.expiresAt !== null && grant.expiresAtMs !== null) {
      timers.push({
        grantId: grant.grantId,
        expiresAt: grant.expiresAt,
        expiresAtMs: grant.expiresAtMs,
        ttlMs: Math.max(0, grant.expiresAtMs - nowMs),
        expired: grant.expired,
      });
    }

    summaries.push({
      grantId: grant.grantId,
      profileId: grant.profileId,
      mode: grant.mode,
      hosts: [...grant.hosts],
      expiresAt: grant.expiresAt,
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

  const guestEnv: Record<string, string> = {};
  for (const [key, value] of envEntries.sort((a, b) =>
    asciiCompare(a[0], b[0]),
  )) {
    guestEnv[key] = value;
  }
  guestFiles.sort((a, b) => asciiCompare(a.path, b.path));
  timers.sort((a, b) =>
    a.expiresAtMs !== b.expiresAtMs
      ? a.expiresAtMs - b.expiresAtMs
      : asciiCompare(a.grantId, b.grantId),
  );

  return { guestEnv, guestFiles, timers, summaries };
}

/**
 * Lowers a set of SCB v0.1 Resolved Proxy Grants into a Vercel Sandbox
 * `NetworkPolicy` plus secret-free guest environment variables, rendered guest
 * files, expiry timers, and explicit degradation diagnostics.
 */
export function lowerScbGrantsToNetworkPolicy(
  rawGrants: readonly unknown[],
  options: LowerOptions = {},
): LowerResult {
  const target: LowerTarget = options.target ?? "vercel-sandbox-v5";
  const placeholderStrategy: PlaceholderStrategy =
    options.placeholderStrategy ?? "fail-closed";
  const config: LoweringConfig = {
    target,
    capabilities: TARGET_CAPABILITIES[target],
    placeholderStrategy,
    emitMisboundDenyRules: options.emitMisboundDenyRules ?? false,
  };
  const widenOuterPolicy = options.widenOuterPolicy ?? false;
  const allowNonExpiring = options.allowNonExpiring ?? false;
  const nowMs = options.nowMs ?? Date.now();

  const fail = (
    error: LowerFailure["error"],
    missing_capabilities: ScbCapability[],
    reasons: string[],
  ): LowerFailure => ({
    ok: false,
    target,
    placeholderStrategy,
    error,
    missing_capabilities,
    reasons,
  });

  // 1. Validate every grant against SCB v0.1 schema rules and sort deterministically.
  const batch = validateAndSortBatch(rawGrants, allowNonExpiring);
  if (!batch.ok) {
    return fail(batch.error, [], batch.reasons);
  }

  // 2. Check target supportability (fail closed on unsupported modes/placements/ports/denies).
  const support = checkGrantSupportability(batch.grants, config);
  if (!support.ok) {
    return fail("scb_unsupported", support.missingCapabilities, support.reasons);
  }

  // 3. Resolve/mint placeholders, check cross-grant collisions, and build typed lowering IR.
  const normalized = normalizeGrants(
    batch.grants,
    config,
    nowMs,
    options.mintPlaceholder,
  );
  if (!normalized.ok) {
    return fail(normalized.error, [], normalized.reasons);
  }

  // 4. Reject overlapping unconditional claims and incompatible outer basePolicy rules.
  const conflicts = checkUnconditionalConflicts(normalized.grants);
  if (!conflicts.ok) {
    return fail("scb_grant_conflict", [], conflicts.reasons);
  }
  const outerCheck = checkOuterPolicyCompatibility(
    normalized.boundHosts,
    options.basePolicy,
    widenOuterPolicy,
  );
  if (!outerCheck.ok) {
    return fail("scb_grant_conflict", [], outerCheck.reasons);
  }

  // 5. Emit per-host rule layers and compose with basePolicy in first-match-wins order.
  const layers = new HostRuleLayers();
  emitAuthorizedRules(normalized.grants, config, layers);
  emitMisboundRules(normalized.grants, normalized.boundHosts, config, layers);
  const networkPolicy = composeNetworkPolicy(
    layers,
    normalized.boundHosts,
    options.basePolicy,
  );

  // 6. Assemble secret-free guest outputs, timers, summaries, and degradation diagnostics.
  const { guestEnv, guestFiles, timers, summaries } = collectGuestArtifacts(
    normalized.grants,
    nowMs,
  );
  const degradations = collectDegradations(normalized.grants, config);

  return {
    ok: true,
    target,
    placeholderStrategy,
    networkPolicy,
    guestEnv,
    guestFiles,
    timers,
    degradations,
    grants: summaries,
  };
}
