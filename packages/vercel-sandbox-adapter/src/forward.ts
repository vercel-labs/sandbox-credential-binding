// Secret-free `forwardURL` compiler for @vercel/sandbox@5.1.0 (RFC 0002).

import {
  DEFAULT_EVALUATOR_CAPABILITIES,
  computeRequiredCapabilities,
  hostPatternCovers,
  hostsOverlap,
  renderScbGuestArtifacts,
  sortCapabilities,
  validateScbGrantBatch,
} from "@scb/core";
import {
  HostRuleLayers,
  asciiCompare,
  checkOuterPolicyCompatibility,
  composeNetworkPolicy,
  hasOuterPathScopedResponseRules,
  validateBasePolicyOption,
} from "./policy-compose.ts";
import type {
  ForwardLowerFailure,
  ForwardLowerOptions,
  ForwardLowerResult,
  ForwardNotice,
  NetworkPolicy,
  ScbCapability,
  ScbGrant,
} from "./types.ts";

export function validateForwardUrl(
  rawUrl: unknown,
):
  | { ok: true; normalizedUrl: string; proxyHost: string }
  | { ok: false; reason: string } {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    return {
      ok: false,
      reason: "forwardURL must be a non-empty https:// URL string",
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: `invalid forwardURL "${rawUrl}"` };
  }
  if (parsed.protocol !== "https:") {
    return {
      ok: false,
      reason: `forwardURL must use the https: scheme (got "${parsed.protocol}")`,
    };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return {
      ok: false,
      reason: "forwardURL must not contain embedded URL credentials",
    };
  }
  if (parsed.hash !== "") {
    return {
      ok: false,
      reason: "forwardURL must not contain a URL fragment (#)",
    };
  }
  const proxyHost = parsed.hostname.toLowerCase();
  if (proxyHost.length === 0) {
    return { ok: false, reason: "forwardURL must specify a valid hostname" };
  }
  return { ok: true, normalizedUrl: rawUrl, proxyHost };
}

function checkDirectProxyHostExposure(
  proxyHost: string,
  activeHosts: ReadonlySet<string>,
  basePolicy: NetworkPolicy | undefined,
  allowDirectProxyHost: boolean,
):
  | { ok: true; wildcardReachable: boolean }
  | { ok: false; error: ForwardLowerFailure["error"]; reason: string } {
  // Always reject if a grant host overlaps the proxy's own host (would loop).
  for (const host of activeHosts) {
    if (hostsOverlap(host, proxyHost)) {
      return {
        ok: false,
        error: "scb_grant_conflict",
        reason: `bound grant host "${host}" overlaps forwardURL proxy host "${proxyHost}", which would create a forwarding loop`,
      };
    }
  }

  if (
    allowDirectProxyHost ||
    basePolicy === undefined ||
    basePolicy === "deny-all"
  ) {
    return { ok: true, wildcardReachable: false };
  }

  if (basePolicy === "allow-all") {
    return { ok: true, wildcardReachable: true };
  }

  const allowKeys: string[] = Array.isArray(basePolicy.allow)
    ? basePolicy.allow
    : basePolicy.allow && typeof basePolicy.allow === "object"
      ? Object.keys(basePolicy.allow)
      : [];

  let wildcardStar = false;
  for (const key of allowKeys) {
    if (key === "*") {
      wildcardStar = true;
      continue;
    }
    if (hostPatternCovers(key, proxyHost)) {
      return {
        ok: false,
        error: "scb_grant_conflict",
        reason: `basePolicy.allow["${key}"] directly exposes forwardURL proxy host "${proxyHost}" to guest egress; remove it from basePolicy or pass allowDirectProxyHost: true`,
      };
    }
  }

  return { ok: true, wildcardReachable: wildcardStar };
}

export function compileForwardLayers(
  grants: readonly ScbGrant[],
  options: ForwardLowerOptions,
):
  | {
      ok: true;
      layers: HostRuleLayers;
      activeHosts: Set<string>;
      forwardedHosts: string[];
      degradations: ForwardNotice[];
      forwardURL: string;
    }
  | ForwardLowerFailure {
  const fail = (
    error: ForwardLowerFailure["error"],
    missing_capabilities: ScbCapability[],
    reasons: string[],
  ): ForwardLowerFailure => ({
    ok: false,
    error,
    missing_capabilities,
    reasons,
  });

  const urlCheck = validateForwardUrl(options.forwardURL);
  if (!urlCheck.ok) {
    return fail("scb_invalid_grant", [], [urlCheck.reason]);
  }

  const advertisedCaps = new Set<ScbCapability>(
    options.capabilities ?? DEFAULT_EVALUATOR_CAPABILITIES,
  );
  const missingCaps = new Set<ScbCapability>();
  const unsupportedReasons: string[] = [];

  for (const grant of grants) {
    for (const cap of computeRequiredCapabilities(grant)) {
      if (!advertisedCaps.has(cap)) {
        missingCaps.add(cap);
        unsupportedReasons.push(
          `grant "${grant.grant_id}" requires capability "${cap}", which is not advertised by the configured SCB proxy`,
        );
      }
    }
  }
  if (missingCaps.size > 0) {
    return fail(
      "scb_unsupported",
      sortCapabilities(missingCaps),
      unsupportedReasons,
    );
  }

  const activeHosts = new Set<string>();
  for (const grant of grants) {
    for (const ep of grant.profile.endpoints) {
      activeHosts.add(ep.host);
    }
  }

  const proxyExposure = checkDirectProxyHostExposure(
    urlCheck.proxyHost,
    activeHosts,
    options.basePolicy,
    options.allowDirectProxyHost ?? false,
  );
  if (!proxyExposure.ok) {
    return fail(proxyExposure.error, [], [proxyExposure.reason]);
  }

  const outerCheck = checkOuterPolicyCompatibility(
    activeHosts,
    options.basePolicy,
    options.widenOuterPolicy ?? false,
  );
  if (!outerCheck.ok) {
    return fail("scb_grant_conflict", [], outerCheck.reasons);
  }

  // Outer basePolicy path-scoped response rules execute on Vercel's raw-path
  // matcher before forwarding, whereas the SCB proxy canonicalizes paths
  // afterward without knowledge of basePolicy path denials. Fail closed until
  // those path restrictions are represented in SCB endpoint rules.
  if (hasOuterPathScopedResponseRules(activeHosts, options.basePolicy)) {
    return fail(
      "scb_grant_conflict",
      [],
      [
        "outer basePolicy contains path-scoped response rules overlapping forwarded host(s); raw-path outer denials can be bypassed via non-canonical paths that the SCB proxy later canonicalizes — express path denials in SCB endpoint rules instead",
      ],
    );
  }

  const layers = new HostRuleLayers();
  const forwardedHosts = [...activeHosts].sort(asciiCompare);
  for (const host of forwardedHosts) {
    layers.addForwardRule(host, urlCheck.normalizedUrl);
  }

  const degradations: ForwardNotice[] = [];
  const allGrantIds = grants.map((g) => g.grant_id).sort(asciiCompare);
  if (forwardedHosts.length > 0) {
    degradations.push({
      conformanceId: "RFC-0002",
      code: "forward_http1_alpn_only",
      severity: "warning",
      confidentiality: "preserved",
      grantIds: allGrantIds,
      message:
        "Vercel Sandbox forwardURL hosts negotiate http/1.1 ALPN only (Probe #3); dual-stack clients fall back automatically, while strict h2-only clients (e.g. gRPC) cannot route through forwardURL.",
    });
  }
  if (proxyExposure.wildcardReachable && forwardedHosts.length > 0) {
    degradations.push({
      conformanceId: "RFC-0002",
      code: "proxy_host_wildcard_reachable",
      severity: "warning",
      confidentiality: "preserved",
      grantIds: allGrantIds,
      message: `Outer basePolicy permits "*" egress, so guest processes can dial "${urlCheck.proxyHost}" directly; the proxy enforces RS256 Vercel-Sandbox-Oidc-Token verification so unauthenticated direct calls fail closed.`,
    });
  }

  return {
    ok: true,
    layers,
    activeHosts,
    forwardedHosts,
    degradations,
    forwardURL: urlCheck.normalizedUrl,
  };
}

/**
 * Pure, secret-free `forwardURL` compiler for Vercel Sandbox (RFC 0002).
 *
 * Emits `{ allow: { [host]: [{ forwardURL }] } }` with zero raw secret bytes in
 * `networkPolicy`, renders placeholder-only `guestEnv` and `guestFiles`, and
 * enforces outer `basePolicy` and proxy-host isolation invariants.
 */
export function lowerScbGrantsToForwardPolicy(
  rawGrants: readonly unknown[],
  options: ForwardLowerOptions,
): ForwardLowerResult {
  const fail = (
    error: ForwardLowerFailure["error"],
    missing_capabilities: ScbCapability[],
    reasons: string[],
  ): ForwardLowerFailure => ({
    ok: false,
    error,
    missing_capabilities,
    reasons,
  });

  if (!options || typeof options !== "object") {
    return fail("scb_invalid_grant", [], ["options with forwardURL is required"]);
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

  const batch = validateScbGrantBatch(rawGrants, {
    allowNonExpiring: options.allowNonExpiring ?? false,
    requirePlaceholders: true,
  });
  if (!batch.ok) {
    return fail(batch.error, [], batch.reasons);
  }

  const sortedGrants = [...batch.grants].sort((a, b) =>
    asciiCompare(a.grant_id, b.grant_id),
  );
  const compiled = compileForwardLayers(sortedGrants, options);
  if (!compiled.ok) {
    return compiled;
  }

  const networkPolicy = composeNetworkPolicy(
    compiled.layers,
    options.basePolicy,
  );
  const { guestEnv, guestFiles, grants, nextExpiryMs } =
    renderScbGuestArtifacts(sortedGrants, nowMs);

  return {
    ok: true,
    forwardURL: compiled.forwardURL,
    networkPolicy,
    guestEnv,
    guestFiles,
    nextExpiryMs,
    degradations: compiled.degradations,
    grants,
    forwardedHosts: compiled.forwardedHosts,
  };
}
