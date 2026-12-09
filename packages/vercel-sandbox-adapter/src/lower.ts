import {
  compilePathGlobToRe2,
  escapeRe2,
  hostPatternCovers,
  hostsOverlap,
} from "./glob.ts";
import type {
  LowerFailure,
  LowerOptions,
  LowerResult,
  LowerSuccess,
  LowerTarget,
  LoweredDegradation,
  LoweredGrantSummary,
  LoweredGrantTimer,
  LoweredGuestFile,
  NetworkPolicy,
  NetworkPolicyKeyValueMatcher,
  NetworkPolicyMatch,
  NetworkPolicyMatcher,
  NetworkPolicyObject,
  NetworkPolicyRule,
  PlaceholderStrategy,
  ScbAuthorizationPlacement,
  ScbCapability,
  ScbCredentialDeclaration,
  ScbEndpointDeclaration,
  ScbGrant,
  ScbHeaderPlacement,
  ScbHttpRule,
  ScbInlineSecret,
  ScbPlacement,
} from "./types.ts";
import {
  isValidPlaceholderValue,
  sortCapabilities,
  validateScbGrant,
} from "./validate.ts";

const DEFAULT_PLACEHOLDER_PREFIX = "scb_ph_v1_";
const DEFAULT_FILE_MODE = 0o600;
const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const BASE_INSPECTED_HEADERS = [
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
];

function asciiCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function encodeBase64Url24(bytes: Uint8Array): string {
  // Encodes 24 bytes (192 bits, multiple of 3) into 32 unpadded base64url chars.
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1]!;
    const b2 = bytes[i + 2]!;
    out += BASE64URL_ALPHABET[(b0 >> 2) & 0x3f]!;
    out += BASE64URL_ALPHABET[((b0 & 0x03) << 4) | ((b1 >> 4) & 0x0f)]!;
    out += BASE64URL_ALPHABET[((b1 & 0x0f) << 2) | ((b2 >> 6) & 0x03)]!;
    out += BASE64URL_ALPHABET[b2 & 0x3f]!;
  }
  return out;
}

function defaultMintPlaceholder(prefix: string): string {
  const bytes = new Uint8Array(24);
  globalThis.crypto.getRandomValues(bytes);
  return `${prefix}${encodeBase64Url24(bytes)}`;
}

function formatAuthorizationScheme(scheme: string): string {
  return scheme.toLowerCase() === "bearer" ? "Bearer" : scheme;
}

function headerSlotOfPlacement(
  placement: ScbAuthorizationPlacement | ScbHeaderPlacement,
): string {
  return placement.kind === "authorization"
    ? "authorization"
    : placement.name.toLowerCase();
}

function headerOutputNameOfPlacement(
  placement: ScbAuthorizationPlacement | ScbHeaderPlacement,
): string {
  return placement.kind === "authorization" ? "Authorization" : placement.name;
}

function formatSecretHeaderValue(
  placement: ScbAuthorizationPlacement | ScbHeaderPlacement,
  secretValue: string,
): string {
  if (placement.kind === "authorization") {
    return `${formatAuthorizationScheme(placement.scheme)} ${secretValue}`;
  }
  return `${placement.prefix ?? ""}${secretValue}`;
}

function buildPlacementHeaderMatcher(
  placement: ScbAuthorizationPlacement | ScbHeaderPlacement,
  placeholder: string,
): NetworkPolicyKeyValueMatcher {
  if (placement.kind === "authorization") {
    return {
      key: { regex: "^(?i:authorization)$" },
      value: {
        regex: `^(?i:${escapeRe2(placement.scheme)}) ${escapeRe2(placeholder)}$`,
      },
    };
  }
  return {
    key: { regex: `^(?i:${escapeRe2(placement.name)})$` },
    value: { exact: `${placement.prefix ?? ""}${placeholder}` },
  };
}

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
  methods: string[] | undefined,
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

function makeErrorResponse(code: string): {
  statusCode: number;
  contentType: string;
  body: string;
} {
  return {
    statusCode: 403,
    contentType: "application/json",
    body: JSON.stringify({ error: code }),
  };
}

function boundCredentialsForEndpoint(
  grant: ScbGrant,
  endpoint: ScbEndpointDeclaration,
): ScbCredentialDeclaration[] {
  const allowedIds = endpoint.credentials
    ? new Set(endpoint.credentials)
    : null;
  return grant.profile.credentials.filter((cred) => {
    if (!Object.prototype.hasOwnProperty.call(grant.bindings, cred.id)) {
      return false;
    }
    return allowedIds === null || allowedIds.has(cred.id);
  });
}

function splitEndpointRules(rules: ScbHttpRule[] | undefined): {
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

function allowedMethodsSummary(allowRules: ScbHttpRule[]): Set<string> | null {
  if (allowRules.length === 0) {
    return null; // all methods allowed
  }
  const methods = new Set<string>();
  for (const rule of allowRules) {
    if (!rule.methods || rule.methods.length === 0) {
      return null; // wildcard methods
    }
    for (const m of rule.methods) {
      methods.add(m);
    }
  }
  return methods;
}

function methodsOverlap(
  a: Set<string> | null,
  b: Set<string> | null,
): boolean {
  if (a === null || b === null) {
    return true;
  }
  for (const m of a) {
    if (b.has(m)) {
      return true;
    }
  }
  return false;
}

type DegradationBuilder = Map<
  string,
  {
    conformanceId: string;
    code: string;
    severity: "warning" | "high";
    grantIds: Set<string>;
    message: string;
  }
>;

function addDegradation(
  map: DegradationBuilder,
  entry: {
    conformanceId: string;
    code: string;
    severity: "warning" | "high";
    grantId: string;
    message: string;
  },
): void {
  const key = `${entry.conformanceId}::${entry.code}`;
  const existing = map.get(key);
  if (existing) {
    existing.grantIds.add(entry.grantId);
  } else {
    map.set(key, {
      conformanceId: entry.conformanceId,
      code: entry.code,
      severity: entry.severity,
      grantIds: new Set([entry.grantId]),
      message: entry.message,
    });
  }
}

function finalizeDegradations(map: DegradationBuilder): LoweredDegradation[] {
  return [...map.values()]
    .sort((a, b) => {
      const byId = asciiCompare(a.conformanceId, b.conformanceId);
      return byId !== 0 ? byId : asciiCompare(a.code, b.code);
    })
    .map((item) => ({
      conformanceId: item.conformanceId,
      code: item.code,
      severity: item.severity,
      grantIds: [...item.grantIds].sort(asciiCompare),
      message: item.message,
    }));
}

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

type UnconditionalSlotClaim = {
  grantId: string;
  host: string;
  slot: string;
  methods: Set<string> | null;
  hasAllowRules: boolean;
};

type ResolvedPlaceholderRecord = {
  grant: ScbGrant;
  credential: ScbCredentialDeclaration;
  placeholder: string;
};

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
  const widenOuterPolicy = options.widenOuterPolicy ?? false;
  const allowNonExpiring = options.allowNonExpiring ?? false;
  const nowMs = options.nowMs ?? Date.now();
  const emitMisboundDenyRules = options.emitMisboundDenyRules ?? false;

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

  if (!Array.isArray(rawGrants)) {
    return fail("scb_invalid_grant", [], ["grants input must be an array"]);
  }

  // Step 1: Validate every grant against SCB v0.1 schema rules.
  const validatedGrants: ScbGrant[] = [];
  for (let i = 0; i < rawGrants.length; i += 1) {
    const res = validateScbGrant(rawGrants[i], { allowNonExpiring });
    if (!res.ok) {
      return fail(
        res.error,
        [],
        res.reasons.map((r) => `grants[${i}]: ${r}`),
      );
    }
    validatedGrants.push(res.grant);
  }

  // Step 2: Check duplicate grant_id across batch.
  const seenGrantIds = new Set<string>();
  for (const grant of validatedGrants) {
    if (seenGrantIds.has(grant.grant_id)) {
      return fail("scb_grant_conflict", [], [
        `duplicate grant_id "${grant.grant_id}" in grant set`,
      ]);
    }
    seenGrantIds.add(grant.grant_id);
  }

  // Sort grants deterministically by grant_id for deterministic rule/output ordering.
  const grants = [...validatedGrants].sort((a, b) =>
    asciiCompare(a.grant_id, b.grant_id),
  );

  // Step 3: Capability and target supportability checks (always fail closed).
  const hasMatchHeaders =
    target === "vercel-sandbox-v5" || target === "vercel-sandbox-v2";
  const hasResponseRules = target === "vercel-sandbox-v5";

  const missingCaps = new Set<ScbCapability>();
  const unsupportedReasons: string[] = [];

  for (const grant of grants) {
    const mode = grant.mode ?? "placeholder";

    if (mode === "placeholder") {
      if (placeholderStrategy === "fail-closed") {
        missingCaps.add("scb.core");
        unsupportedReasons.push(
          `grant "${grant.grant_id}" uses mode "placeholder", which fails closed under placeholderStrategy "fail-closed" (requires native scb.core)`,
        );
      } else if (placeholderStrategy === "match-headers" && !hasMatchHeaders) {
        missingCaps.add("scb.core");
        unsupportedReasons.push(
          `grant "${grant.grant_id}": target "${target}" lacks match.headers required for placeholderStrategy "match-headers"`,
        );
      }
    }

    for (const endpoint of grant.profile.endpoints) {
      const port = endpoint.port ?? 443;
      if (port !== 443) {
        missingCaps.add("scb.core");
        unsupportedReasons.push(
          `grant "${grant.grant_id}" endpoint "${endpoint.host}:${port}" uses non-443 port; Vercel Sandbox NetworkPolicy only supports HTTPS port 443`,
        );
      }

      const { denyRules } = splitEndpointRules(endpoint.rules);
      if (denyRules.length > 0) {
        if (!hasResponseRules) {
          missingCaps.add("scb.l7_rules");
          unsupportedReasons.push(
            `grant "${grant.grant_id}" endpoint "${endpoint.host}" declares deny rules, which target "${target}" cannot lower without response rules`,
          );
        } else if (mode === "inject" || placeholderStrategy === "ambient") {
          missingCaps.add("scb.l7_rules");
          unsupportedReasons.push(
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
            missingCaps.add("scb.core");
            unsupportedReasons.push(
              `grant "${grant.grant_id}" credential "${cred.id}" uses authorization_basic_password; static header transforms cannot decode Base64 and preserve guest usernames (SCB-02)`,
            );
            break;
          case "authorization_basic_username":
            missingCaps.add("scb.basic_username");
            unsupportedReasons.push(
              `grant "${grant.grant_id}" credential "${cred.id}" uses authorization_basic_username; static header transforms cannot decode Base64 and preserve guest passwords (SCB-18)`,
            );
            break;
          case "query":
            missingCaps.add("scb.query");
            unsupportedReasons.push(
              `grant "${grant.grant_id}" credential "${cred.id}" uses query placement; NetworkTransformer only modifies headers (SCB-19)`,
            );
            break;
          case "path_template":
            missingCaps.add("scb.path_template");
            unsupportedReasons.push(
              `grant "${grant.grant_id}" credential "${cred.id}" uses path_template placement; NetworkTransformer cannot rewrite URL path segments (SCB-20)`,
            );
            break;
          case "aws_sigv4":
            missingCaps.add("scb.aws_sigv4");
            unsupportedReasons.push(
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

  if (missingCaps.size > 0) {
    return fail(
      "scb_unsupported",
      sortCapabilities(missingCaps),
      unsupportedReasons,
    );
  }

  // Step 4: Resolve/mint placeholders and check cross-grant placeholder, env, and file collisions.
  const resolvedPlaceholders = new Map<string, string>(); // `${grantId}::${credId}` -> placeholder
  const placeholderRecords: ResolvedPlaceholderRecord[] = [];
  const usedPlaceholders = new Set<string>();
  const usedEnv = new Map<string, string>(); // envName -> grantId
  const usedFilePaths = new Map<string, string>(); // path -> grantId

  for (const grant of grants) {
    const mode = grant.mode ?? "placeholder";
    if (mode !== "placeholder") {
      continue;
    }

    for (const cred of grant.profile.credentials) {
      const binding = grant.bindings[cred.id];
      if (!binding) {
        continue;
      }

      const prefix = cred.placeholder_prefix ?? DEFAULT_PLACEHOLDER_PREFIX;
      let placeholder = binding.placeholder;
      if (placeholder === undefined) {
        if (options.mintPlaceholder) {
          placeholder = options.mintPlaceholder(prefix, {
            grantId: grant.grant_id,
            credentialId: cred.id,
          });
          if (
            typeof placeholder !== "string" ||
            !isValidPlaceholderValue(placeholder, cred.placeholder_prefix)
          ) {
            return fail("scb_invalid_grant", [], [
              `grant "${grant.grant_id}" credential "${cred.id}": mintPlaceholder returned an invalid SCB placeholder-value`,
            ]);
          }
        } else {
          // Loop defensively against astronomical CSPRNG collision.
          do {
            placeholder = defaultMintPlaceholder(prefix);
          } while (usedPlaceholders.has(placeholder));
        }
      }

      if (usedPlaceholders.has(placeholder)) {
        return fail("scb_grant_conflict", [], [
          `duplicate placeholder across grants (grant "${grant.grant_id}", credential "${cred.id}")`,
        ]);
      }
      usedPlaceholders.add(placeholder);
      resolvedPlaceholders.set(`${grant.grant_id}::${cred.id}`, placeholder);
      placeholderRecords.push({ grant, credential: cred, placeholder });

      if (cred.env) {
        for (const envName of cred.env) {
          const prevGrant = usedEnv.get(envName);
          if (prevGrant !== undefined) {
            return fail("scb_grant_conflict", [], [
              `environment variable "${envName}" collides between grants "${prevGrant}" and "${grant.grant_id}" (§5.3)`,
            ]);
          }
          usedEnv.set(envName, grant.grant_id);
        }
      }

      if (cred.files) {
        for (const file of cred.files) {
          const prevGrant = usedFilePaths.get(file.path);
          if (prevGrant !== undefined) {
            return fail("scb_grant_conflict", [], [
              `guest file path "${file.path}" collides between grants "${prevGrant}" and "${grant.grant_id}"`,
            ]);
          }
          usedFilePaths.set(file.path, grant.grant_id);
        }
      }
    }
  }

  // Step 5: Check overlapping unconditional (host, header slot) conflicts for inject and ambient.
  const unconditionalClaims: UnconditionalSlotClaim[] = [];
  for (const grant of grants) {
    const mode = grant.mode ?? "placeholder";
    const isUnconditional =
      mode === "inject" ||
      (mode === "placeholder" && placeholderStrategy === "ambient");
    if (!isUnconditional) {
      continue;
    }

    for (const endpoint of grant.profile.endpoints) {
      const { allowRules } = splitEndpointRules(endpoint.rules);
      const methods = allowedMethodsSummary(allowRules);
      const creds = boundCredentialsForEndpoint(grant, endpoint);
      for (const cred of creds) {
        for (const placement of cred.placements) {
          const headerPlacement = placement as
            | ScbAuthorizationPlacement
            | ScbHeaderPlacement;
          unconditionalClaims.push({
            grantId: grant.grant_id,
            host: endpoint.host,
            slot: headerSlotOfPlacement(headerPlacement),
            methods,
            hasAllowRules: allowRules.length > 0,
          });
        }
      }
    }
  }

  for (let i = 0; i < unconditionalClaims.length; i += 1) {
    for (let j = i + 1; j < unconditionalClaims.length; j += 1) {
      const a = unconditionalClaims[i]!;
      const b = unconditionalClaims[j]!;
      if (
        hostsOverlap(a.host, b.host) &&
        methodsOverlap(a.methods, b.methods)
      ) {
        if (a.slot === b.slot) {
          return fail("scb_grant_conflict", [], [
            `overlapping unconditional header injection for slot "${a.slot}" between "${a.grantId}" (${a.host}) and "${b.grantId}" (${b.host}) (§6.1 Step 5, SCB-17)`,
          ]);
        }
        // Under first-match-wins NetworkPolicy evaluation, two unconditional
        // rules targeting different slots can only coexist safely when they
        // share the exact same host and are both unguarded (allowing them to
        // merge into a single multi-header transform rule).
        const canMergeSameHostUnguarded =
          a.host === b.host && !a.hasAllowRules && !b.hasAllowRules;
        if (!canMergeSameHostUnguarded) {
          return fail("scb_grant_conflict", [], [
            `overlapping unconditional rules for slots "${a.slot}" ("${a.grantId}" on ${a.host}) and "${b.slot}" ("${b.grantId}" on ${b.host}) cannot be lowered safely under first-match-wins evaluation without shadowing`,
          ]);
        }
      }
    }
  }

  // Step 6: Outer firewall composition check (§3.1).
  const boundHosts = new Set<string>();
  for (const grant of grants) {
    for (const endpoint of grant.profile.endpoints) {
      boundHosts.add(endpoint.host);
    }
  }

  const basePolicy = options.basePolicy;
  if (boundHosts.size > 0 && basePolicy !== undefined && !widenOuterPolicy) {
    if (basePolicy === "deny-all") {
      const hostsList = [...boundHosts].sort(asciiCompare).join(", ");
      return fail("scb_grant_conflict", [], [
        `basePolicy "deny-all" denies bound host(s) [${hostsList}]; pass widenOuterPolicy: true to explicitly compose grant endpoints into the outer network policy (§3.1)`,
      ]);
    }
    if (typeof basePolicy === "object") {
      const baseAllowMap = cloneBaseAllow(basePolicy);
      const baseAllowedPatterns = Object.keys(baseAllowMap);
      const deniedHosts = [...boundHosts]
        .sort(asciiCompare)
        .filter(
          (boundHost) =>
            !baseAllowedPatterns.some((pattern) =>
              hostPatternCovers(pattern, boundHost),
            ),
        );
      if (deniedHosts.length > 0) {
        return fail("scb_grant_conflict", [], [
          `basePolicy.allow does not permit bound host(s) [${deniedHosts.join(", ")}]; pass widenOuterPolicy: true to widen the outer allow-list (§3.1)`,
        ]);
      }

      // Reject composition if a matching or covering basePolicy host defines
      // existing non-response rules (transform/forwardURL) that would conflict
      // with SCB rules under first-match-wins evaluation. Existing response
      // (denial) rules are preserved ahead of SCB rules in Step 9.
      for (const boundHost of [...boundHosts].sort(asciiCompare)) {
        for (const outerKey of [...baseAllowedPatterns].sort(asciiCompare)) {
          if (outerKey === boundHost || hostPatternCovers(outerKey, boundHost)) {
            const existing = baseAllowMap[outerKey] ?? [];
            const hasNonResponseRule = existing.some(
              (rule) => !("response" in rule),
            );
            if (hasNonResponseRule) {
              return fail("scb_grant_conflict", [], [
                `basePolicy.allow["${outerKey}"] contains existing non-response rules that conflict with lowered SCB rules for "${boundHost}" under first-match-wins evaluation; pass widenOuterPolicy: true to override`,
              ]);
            }
          }
        }
      }
    }
  }

  // Step 7: Lower grants into per-host rules, guestEnv, guestFiles, timers, and degradations.
  const hostMatchHeaderRules = new Map<string, NetworkPolicyRule[]>();
  const hostUnconditionalRules = new Map<string, NetworkPolicyRule[]>();
  const hostMergedUnguardedHeaders = new Map<string, Map<string, string>>();
  const hostCrossHostMisboundRules = new Map<string, NetworkPolicyRule[]>();
  const hostWrongSlotMisboundRules = new Map<string, NetworkPolicyRule[]>();

  const ensureHostBucket = (
    map: Map<string, NetworkPolicyRule[]>,
    host: string,
  ): NetworkPolicyRule[] => {
    let arr = map.get(host);
    if (!arr) {
      arr = [];
      map.set(host, arr);
    }
    return arr;
  };

  const guestEnvEntries: Array<[string, string]> = [];
  const guestFiles: LoweredGuestFile[] = [];
  const timers: LoweredGrantTimer[] = [];
  const summaries: LoweredGrantSummary[] = [];
  const degradations: DegradationBuilder = new Map();

  for (const grant of grants) {
    const mode = grant.mode ?? "placeholder";
    const expiresAtMs =
      grant.expires_at !== null ? Date.parse(grant.expires_at) : null;
    const expired = expiresAtMs !== null && nowMs >= expiresAtMs;

    if (grant.expires_at !== null && expiresAtMs !== null) {
      timers.push({
        grantId: grant.grant_id,
        expiresAt: grant.expires_at,
        expiresAtMs,
        ttlMs: Math.max(0, expiresAtMs - nowMs),
        expired,
      });
    }

    const grantHosts = [
      ...new Set(grant.profile.endpoints.map((ep) => ep.host)),
    ].sort(asciiCompare);

    summaries.push({
      grantId: grant.grant_id,
      profileId: grant.profile.id,
      mode,
      hosts: grantHosts,
      expiresAt: grant.expires_at,
      expired,
    });

    // Record exact degradations for this grant.
    addDegradation(degradations, {
      conformanceId: "SCB-07",
      code: "sni_host_reconciliation_unverified",
      severity: "warning",
      grantId: grant.grant_id,
      message:
        "Declarative NetworkPolicy delegates TLS SNI vs. HTTP Host reconciliation (scb_authority_mismatch) to the host proxy.",
    });
    if (grant.expires_at !== null) {
      addDegradation(degradations, {
        conformanceId: "SCB-08",
        code: "ttl_expiry_timer_based",
        severity: "high",
        grantId: grant.grant_id,
        message:
          "TTL cutoff relies on host control-plane timers calling updateNetworkPolicy; mid-connection per-request expiry on open keep-alive sockets is not guaranteed natively.",
      });
    }
    addDegradation(degradations, {
      conformanceId: "SCB-09",
      code: "revocation_policy_rewrite",
      severity: "warning",
      grantId: grant.grant_id,
      message:
        "Grant revocation requires updating NetworkPolicy from the control plane; synchronous keep-alive teardown and long-lived tombstones are not guaranteed natively.",
    });
    addDegradation(degradations, {
      conformanceId: "SCB-10",
      code: "rotation_policy_rewrite",
      severity: "warning",
      grantId: grant.grant_id,
      message:
        "In-place secret rotation requires rewriting NetworkPolicy from the control plane rather than atomic per-grant proxy state swap.",
    });

    if (mode === "placeholder") {
      if (placeholderStrategy === "match-headers") {
        addDegradation(degradations, {
          conformanceId: "SCB-04",
          code:
            emitMisboundDenyRules && target === "vercel-sandbox-v5"
              ? "cross_host_misbound_partial"
              : "cross_host_misbound_unverified",
          severity:
            emitMisboundDenyRules && target === "vercel-sandbox-v5"
              ? "warning"
              : "high",
          grantId: grant.grant_id,
          message:
            emitMisboundDenyRules && target === "vercel-sandbox-v5"
              ? "Cross-host placeholder replay is blocked with 403 scb_placeholder_misbound on other bound hosts for known inspected headers, but unbound hosts are not enforced."
              : "Cross-host placeholder replay to another inspected host is not rejected with 403 scb_placeholder_misbound (though the secret is not substituted).",
        });
        addDegradation(degradations, {
          conformanceId: "SCB-05",
          code:
            emitMisboundDenyRules && target === "vercel-sandbox-v5"
              ? "wrong_slot_misbound_partial"
              : "wrong_slot_misbound_unverified",
          severity:
            emitMisboundDenyRules && target === "vercel-sandbox-v5"
              ? "warning"
              : "high",
          grantId: grant.grant_id,
          message:
            emitMisboundDenyRules && target === "vercel-sandbox-v5"
              ? "Wrong-slot placeholder replay is blocked with 403 scb_placeholder_misbound for known inspected headers on bound hosts, but undeclared headers and query slots are not enforced."
              : "Placeholder presented in an undeclared slot on a bound host is not rejected with 403 scb_placeholder_misbound (though the secret is not substituted).",
        });
      } else {
        // ambient
        addDegradation(degradations, {
          conformanceId: "SCB-04",
          code: "ambient_no_cross_host_check",
          severity: "high",
          grantId: grant.grant_id,
          message:
            "Ambient lowering stamps headers unconditionally and does not reject cross-host placeholder replay with 403 scb_placeholder_misbound.",
        });
        addDegradation(degradations, {
          conformanceId: "SCB-05",
          code: "ambient_no_wrong_slot_check",
          severity: "high",
          grantId: grant.grant_id,
          message:
            "Ambient lowering stamps headers unconditionally and does not reject wrong-slot placeholder replay with 403 scb_placeholder_misbound.",
        });
        addDegradation(degradations, {
          conformanceId: "SCB-14",
          code: "ambient_no_multi_grant_dispatch",
          severity: "high",
          grantId: grant.grant_id,
          message:
            "Ambient lowering cannot dispatch multiple grants on overlapping (host, header slot).",
        });
        addDegradation(degradations, {
          conformanceId: "SCB-15",
          code: "ambient_stamps_unauthenticated",
          severity: "high",
          grantId: grant.grant_id,
          message:
            "Ambient lowering attaches credentials to all matching requests on the host, including unauthenticated requests without a placeholder.",
        });
      }

      addDegradation(degradations, {
        conformanceId: "SCB-06",
        code: "plaintext_http_unverified",
        severity: "high",
        grantId: grant.grant_id,
        message:
          "Declarative NetworkPolicy does not enforce 403 scb_plaintext_refused on plaintext HTTP requests carrying a placeholder.",
      });
      addDegradation(degradations, {
        conformanceId: "SCB-12",
        code: "duplicate_slot_unverified",
        severity: "high",
        grantId: grant.grant_id,
        message:
          "Declarative NetworkPolicy cannot guarantee 400 scb_duplicate_slot rejection on duplicate authentication headers.",
      });

      // Populate guestEnv and guestFiles with placeholders ONLY (never secrets).
      for (const cred of grant.profile.credentials) {
        const placeholder = resolvedPlaceholders.get(
          `${grant.grant_id}::${cred.id}`,
        );
        if (placeholder === undefined) {
          continue;
        }
        if (cred.env) {
          for (const envName of cred.env) {
            guestEnvEntries.push([envName, placeholder]);
          }
        }
        if (cred.files) {
          for (const file of cred.files) {
            guestFiles.push({
              path: file.path,
              content: file.content.replaceAll(
                "{{placeholder}}",
                () => placeholder,
              ),
              mode: file.mode ?? DEFAULT_FILE_MODE,
              grantId: grant.grant_id,
              credentialId: cred.id,
            });
          }
        }
      }
    }

    // Emit per-endpoint rules.
    for (const endpoint of grant.profile.endpoints) {
      const hasRules = Boolean(endpoint.rules && endpoint.rules.length > 0);
      const { denyRules, allowRules } = splitEndpointRules(endpoint.rules);

      if (hasRules) {
        addDegradation(degradations, {
          conformanceId: "SCB-16",
          code: "raw_path_no_canonicalization",
          severity: "high",
          grantId: grant.grant_id,
          message:
            "NetworkPolicy path matchers evaluate raw paths and do not guarantee SCB §6.3 canonicalization (dot-segment removal, %2e%2e decoding, or %2f/backslash 400 scb_malformed_path rejection).",
        });
      }

      if (
        mode === "placeholder" &&
        placeholderStrategy === "match-headers" &&
        target === "vercel-sandbox-v2" &&
        allowRules.length > 0
      ) {
        addDegradation(degradations, {
          conformanceId: "SCB-15",
          code: "allow_only_no_403_catchall",
          severity: "warning",
          grantId: grant.grant_id,
          message:
            "Target vercel-sandbox-v2 lacks response rules; placeholder-bearing requests outside allow rules skip substitution rather than returning 403 scb_endpoint_denied.",
        });
      }

      const creds = boundCredentialsForEndpoint(grant, endpoint);
      for (const cred of creds) {
        const binding = grant.bindings[cred.id]!;
        const secretValue = (binding.secret as ScbInlineSecret).value;

        for (const placement of cred.placements) {
          const headerPlacement = placement as
            | ScbAuthorizationPlacement
            | ScbHeaderPlacement;
          const outHeaderName = headerOutputNameOfPlacement(headerPlacement);
          const outHeaderValue = formatSecretHeaderValue(
            headerPlacement,
            secretValue,
          );

          if (mode === "placeholder" && placeholderStrategy === "match-headers") {
            const placeholder = resolvedPlaceholders.get(
              `${grant.grant_id}::${cred.id}`,
            )!;
            const headerMatcher = buildPlacementHeaderMatcher(
              headerPlacement,
              placeholder,
            );
            const bucket = ensureHostBucket(hostMatchHeaderRules, endpoint.host);

            if (expired) {
              // Never emit expired secret bytes; on v5 emit 403 scb_grant_expired.
              if (hasResponseRules) {
                bucket.push({
                  match: { headers: [headerMatcher] },
                  response: makeErrorResponse("scb_grant_expired"),
                });
              }
              continue;
            }

            // 1. Leading deny response rules (v5 only; v2/transform-only already failed closed).
            for (const rule of denyRules) {
              const paths = rule.paths ?? ["/**"];
              for (const glob of paths) {
                bucket.push({
                  match: buildMatchObject(
                    headerMatcher,
                    rule.methods,
                    buildPathMatcher(glob),
                  ),
                  response: makeErrorResponse("scb_endpoint_denied"),
                });
              }
            }

            // 2. Allow transform rules (or single wildcard transform if no allow rules declared).
            if (allowRules.length === 0) {
              bucket.push({
                match: { headers: [headerMatcher] },
                transform: [{ headers: { [outHeaderName]: outHeaderValue } }],
              });
            } else {
              for (const rule of allowRules) {
                const paths = rule.paths ?? ["/**"];
                for (const glob of paths) {
                  bucket.push({
                    match: buildMatchObject(
                      headerMatcher,
                      rule.methods,
                      buildPathMatcher(glob),
                    ),
                    transform: [{ headers: { [outHeaderName]: outHeaderValue } }],
                  });
                }
              }

              // 3. Trailing placeholder catch-all 403 (v5 only, preserves unauthenticated passthrough).
              if (hasResponseRules) {
                bucket.push({
                  match: { headers: [headerMatcher] },
                  response: makeErrorResponse("scb_endpoint_denied"),
                });
              }
            }
          } else {
            // mode === "inject" or placeholderStrategy === "ambient"
            if (expired) {
              // Never install expired secrets into NetworkPolicy.
              continue;
            }
            const bucket = ensureHostBucket(hostUnconditionalRules, endpoint.host);
            if (allowRules.length === 0) {
              // Merge unguarded multi-slot headers on the same host into one
              // transform rule so first-match-wins applies every bound header.
              let hdrMap = hostMergedUnguardedHeaders.get(endpoint.host);
              if (!hdrMap) {
                hdrMap = new Map<string, string>();
                hostMergedUnguardedHeaders.set(endpoint.host, hdrMap);
              }
              hdrMap.set(outHeaderName, outHeaderValue);
            } else {
              for (const rule of allowRules) {
                const paths = rule.paths ?? ["/**"];
                for (const glob of paths) {
                  const match = buildMatchObject(
                    undefined,
                    rule.methods,
                    buildPathMatcher(glob),
                  );
                  bucket.push({
                    ...(match ? { match } : {}),
                    transform: [{ headers: { [outHeaderName]: outHeaderValue } }],
                  });
                }
              }
            }
          }
        }
      }
    }
  }

  // Step 8: Optional cross-host and wrong-slot 403 scb_placeholder_misbound rules (v5 + match-headers).
  if (
    emitMisboundDenyRules &&
    target === "vercel-sandbox-v5" &&
    placeholderStrategy === "match-headers" &&
    placeholderRecords.length > 0
  ) {
    const inspectedHeaders = new Set<string>(BASE_INSPECTED_HEADERS);
    for (const grant of grants) {
      for (const cred of grant.profile.credentials) {
        for (const p of cred.placements) {
          if (p.kind === "header") {
            inspectedHeaders.add(p.name.toLowerCase());
          }
        }
      }
    }
    const sortedInspectedHeaders = [...inspectedHeaders].sort(asciiCompare);
    const sortedBoundHosts = [...boundHosts].sort(asciiCompare);

    for (const rec of placeholderRecords) {
      const authorizedSlots = new Set<string>();
      for (const p of rec.credential.placements) {
        const hp = p as ScbAuthorizationPlacement | ScbHeaderPlacement;
        authorizedSlots.add(headerSlotOfPlacement(hp));
      }

      for (const host of sortedBoundHosts) {
        const isAuthorizedOnHost = rec.grant.profile.endpoints.some((ep) => {
          if (!hostsOverlap(ep.host, host)) {
            return false;
          }
          return (
            !ep.credentials || ep.credentials.includes(rec.credential.id)
          );
        });

        if (!isAuthorizedOnHost) {
          const bucket = ensureHostBucket(hostCrossHostMisboundRules, host);
          for (const hdr of sortedInspectedHeaders) {
            bucket.push({
              match: {
                headers: [
                  {
                    key: { regex: `^(?i:${escapeRe2(hdr)})$` },
                    value: { regex: escapeRe2(rec.placeholder) },
                  },
                ],
              },
              response: makeErrorResponse("scb_placeholder_misbound"),
            });
          }
        } else {
          const bucket = ensureHostBucket(hostWrongSlotMisboundRules, host);
          for (const hdr of sortedInspectedHeaders) {
            if (authorizedSlots.has(hdr)) {
              continue;
            }
            bucket.push({
              match: {
                headers: [
                  {
                    key: { regex: `^(?i:${escapeRe2(hdr)})$` },
                    value: { regex: escapeRe2(rec.placeholder) },
                  },
                ],
              },
              response: makeErrorResponse("scb_placeholder_misbound"),
            });
          }
        }
      }
    }
  }

  // Finalize merged unguarded unconditional header transforms per host.
  for (const [host, hdrMap] of hostMergedUnguardedHeaders.entries()) {
    const mergedHeaders: Record<string, string> = {};
    for (const name of [...hdrMap.keys()].sort(asciiCompare)) {
      mergedHeaders[name] = hdrMap.get(name)!;
    }
    ensureHostBucket(hostUnconditionalRules, host).push({
      transform: [{ headers: mergedHeaders }],
    });
  }

  // Step 9: Compose final NetworkPolicy deterministically.
  const allLoweredHosts = new Set<string>([
    ...boundHosts,
    ...hostCrossHostMisboundRules.keys(),
    ...hostMatchHeaderRules.keys(),
    ...hostWrongSlotMisboundRules.keys(),
    ...hostUnconditionalRules.keys(),
  ]);

  const loweredHostRules: Record<string, NetworkPolicyRule[]> = {};
  for (const host of [...allLoweredHosts].sort(asciiCompare)) {
    const combined: NetworkPolicyRule[] = [
      ...(hostCrossHostMisboundRules.get(host) ?? []),
      ...(hostWrongSlotMisboundRules.get(host) ?? []),
      ...(hostMatchHeaderRules.get(host) ?? []),
      ...(hostUnconditionalRules.get(host) ?? []),
    ];
    loweredHostRules[host] = combined;
  }

  let networkPolicy: NetworkPolicy;
  if (basePolicy === undefined) {
    networkPolicy = { allow: loweredHostRules };
  } else if (basePolicy === "allow-all") {
    if (allLoweredHosts.size === 0) {
      networkPolicy = "allow-all";
    } else {
      networkPolicy = {
        allow: {
          "*": [],
          ...loweredHostRules,
        },
      };
    }
  } else if (basePolicy === "deny-all") {
    if (allLoweredHosts.size === 0) {
      networkPolicy = "deny-all";
    } else {
      networkPolicy = { allow: loweredHostRules };
    }
  } else {
    const baseAllow = cloneBaseAllow(basePolicy);
    const baseAllowKeys = Object.keys(baseAllow).sort(asciiCompare);
    const mergedKeys = new Set<string>([
      ...baseAllowKeys,
      ...Object.keys(loweredHostRules),
    ]);
    const composedAllow: Record<string, NetworkPolicyRule[]> = {};
    const sortedKeys = [...mergedKeys].sort((a, b) => {
      if (a === "*") return -1;
      if (b === "*") return 1;
      return asciiCompare(a, b);
    });
    for (const key of sortedKeys) {
      const scbRules = loweredHostRules[key] ?? [];
      const existingRules = baseAllow[key] ?? [];
      if (scbRules.length === 0) {
        composedAllow[key] = existingRules;
      } else {
        // Preserve existing basePolicy response (denial) rules — including
        // denials inherited from covering wildcard entries — AHEAD of lowered
        // SCB rules so credential attachment never bypasses outer L7 denials
        // (SCB §3.1).
        const outerResponseRules: NetworkPolicyRule[] = [];
        const outerNonResponseRules: NetworkPolicyRule[] = [];
        for (const rule of existingRules) {
          if ("response" in rule) {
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
            if ("response" in rule) {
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
    }

    const composed: NetworkPolicyObject = { allow: composedAllow };
    if (basePolicy.subnets) {
      composed.subnets = {
        ...(basePolicy.subnets.allow ? { allow: [...basePolicy.subnets.allow] } : {}),
        ...(basePolicy.subnets.deny ? { deny: [...basePolicy.subnets.deny] } : {}),
      };
    }
    networkPolicy = composed;
  }

  // Finalize sorted secret-free outputs.
  const guestEnv: Record<string, string> = {};
  for (const [key, val] of guestEnvEntries.sort((a, b) =>
    asciiCompare(a[0], b[0]),
  )) {
    guestEnv[key] = val;
  }

  guestFiles.sort((a, b) => asciiCompare(a.path, b.path));
  timers.sort((a, b) => {
    if (a.expiresAtMs !== b.expiresAtMs) {
      return a.expiresAtMs - b.expiresAtMs;
    }
    return asciiCompare(a.grantId, b.grantId);
  });

  const result: LowerSuccess = {
    ok: true,
    target,
    placeholderStrategy,
    networkPolicy,
    guestEnv,
    guestFiles,
    timers,
    degradations: finalizeDegradations(degradations),
    grants: summaries,
  };

  return result;
}
