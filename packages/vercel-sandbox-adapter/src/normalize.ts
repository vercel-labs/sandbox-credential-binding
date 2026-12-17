// Typed intermediate representation (IR) for validated, supportability-checked
// SCB v0.1 grants and secret-free tombstones, plus cross-grant collision and
// composition conflict checks for @vercel/sandbox@5.1.0 first-match-wins.

import {
  canonicalizeGuestFilePath,
  hostsOverlap,
  isValidHostPattern,
  isValidPlaceholderValue,
} from "../../scb-core/src/index.ts";
import {
  describeHeaderPlacement,
  splitEndpointRules,
  type HeaderSlotDescriptor,
} from "./target.ts";
import type {
  LowerTombstone,
  ScbAdmissionErrorCode,
  ScbCredentialDeclaration,
  ScbGrant,
  ScbGrantMode,
  ScbHttpRule,
} from "./types.ts";

const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const HEADER_VALUE_UNSAFE_RE = /[^\x20-\x7e]/;
const FORBIDDEN_HEADER_NAMES = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
  "authorization",
  "proxy-authorization",
]);

export type ResolvedBinding = {
  readonly grantId: string;
  readonly credential: ScbCredentialDeclaration;
  readonly secretValue: string;
  readonly slots: readonly HeaderSlotDescriptor[];
};

export type PlaceholderBinding = ResolvedBinding & {
  readonly placeholder: string;
};

export type NormalizedEndpoint<B extends ResolvedBinding = ResolvedBinding> = {
  readonly host: string;
  readonly allowRules: readonly ScbHttpRule[];
  readonly allowRulesKey: string;
  readonly bindings: readonly B[];
};

type NormalizedGrantBase = {
  readonly grantId: string;
  readonly profileId: string;
  readonly expiresAt: string | null;
  readonly expiresAtMs: number | null;
  readonly expired: boolean;
  readonly hosts: readonly string[];
};

export type NormalizedPlaceholderGrant = NormalizedGrantBase & {
  readonly mode: "placeholder";
  readonly bindings: readonly PlaceholderBinding[];
  readonly endpoints: readonly NormalizedEndpoint<PlaceholderBinding>[];
};

export type NormalizedInjectGrant = NormalizedGrantBase & {
  readonly mode: "inject";
  readonly bindings: readonly ResolvedBinding[];
  readonly endpoints: readonly NormalizedEndpoint<ResolvedBinding>[];
};

export type NormalizedGrant = NormalizedPlaceholderGrant | NormalizedInjectGrant;

export type NormalizedTombstone = {
  readonly grantId: string;
  readonly hosts: readonly string[];
  readonly placeholder: string;
  readonly slots: readonly HeaderSlotDescriptor[];
  readonly reason: "expired" | "revoked";
};

export type NormalizeResult =
  | {
      ok: true;
      grants: NormalizedGrant[];
      tombstones: NormalizedTombstone[];
      /** Hosts that will actually emit at least one NetworkPolicy rule. */
      activeHosts: Set<string>;
    }
  | { ok: false; error: ScbAdmissionErrorCode; reasons: string[] };

export function asciiCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalAllowRulesKey(allowRules: readonly ScbHttpRule[]): string {
  if (allowRules.length === 0) {
    return "UNGUARDED";
  }
  const normalized = allowRules
    .map((rule) => {
      const methods =
        rule.methods && rule.methods.length > 0
          ? [...new Set(rule.methods)].sort(asciiCompare)
          : null;
      const rawPaths =
        rule.paths && rule.paths.length > 0 ? rule.paths : ["/**"];
      const paths = [
        ...new Set(rawPaths.map((p) => (p === "/**" ? null : p))),
      ].sort((a, b) =>
        a === b ? 0 : a === null ? -1 : b === null ? 1 : asciiCompare(a, b),
      );
      return { methods, paths };
    })
    .sort((a, b) => asciiCompare(JSON.stringify(a), JSON.stringify(b)));
  return JSON.stringify(normalized);
}

function toHeaderPlacements(
  credential: ScbCredentialDeclaration,
): HeaderSlotDescriptor[] {
  const slots: HeaderSlotDescriptor[] = [];
  for (const placement of credential.placements) {
    if (placement.kind !== "authorization" && placement.kind !== "header") {
      throw new Error(
        `Unexpected non-header placement "${placement.kind}" after supportability check`,
      );
    }
    slots.push(describeHeaderPlacement(placement));
  }
  return slots;
}

function buildEndpoints<B extends ResolvedBinding>(
  grant: ScbGrant,
  grantBindings: readonly B[],
  activeHosts: Set<string>,
  emitsRules: boolean,
): {
  ok: true;
  endpoints: NormalizedEndpoint<B>[];
  hosts: string[];
} | {
  ok: false;
  reasons: string[];
} {
  const endpoints: NormalizedEndpoint<B>[] = [];
  const grantHostSet = new Set<string>();
  for (const ep of grant.profile.endpoints) {
    if (grantHostSet.has(ep.host)) {
      return {
        ok: false,
        reasons: [
          `grant "${grant.grant_id}" declares duplicate endpoint host "${ep.host}"; merge endpoint rules into one entry to avoid first-match-wins shadowing`,
        ],
      };
    }
    grantHostSet.add(ep.host);
    const { allowRules } = splitEndpointRules(ep.rules);
    const allowedIds = ep.credentials ? new Set(ep.credentials) : null;
    const endpointBindings = grantBindings.filter(
      (b) => allowedIds === null || allowedIds.has(b.credential.id),
    );
    if (emitsRules && endpointBindings.length > 0) {
      activeHosts.add(ep.host);
    }
    endpoints.push({
      host: ep.host,
      allowRules,
      allowRulesKey: canonicalAllowRulesKey(allowRules),
      bindings: endpointBindings,
    });
  }
  return { ok: true, endpoints, hosts: [...grantHostSet].sort(asciiCompare) };
}

function validateAndNormalizeTombstones(
  rawTombstones: readonly LowerTombstone[] | undefined,
  usedPlaceholders: Set<string>,
  usedGrantIds: ReadonlySet<string>,
  activeHosts: Set<string>,
):
  | { ok: true; tombstones: NormalizedTombstone[] }
  | { ok: false; error: ScbAdmissionErrorCode; reasons: string[] } {
  if (rawTombstones === undefined) {
    return { ok: true, tombstones: [] };
  }
  if (!Array.isArray(rawTombstones)) {
    return {
      ok: false,
      error: "scb_invalid_grant",
      reasons: ["tombstones option must be an array"],
    };
  }

  const normalized: NormalizedTombstone[] = [];
  for (let i = 0; i < rawTombstones.length; i += 1) {
    const raw = rawTombstones[i];
    const tPath = `tombstones[${i}]`;
    if (!raw || typeof raw !== "object") {
      return {
        ok: false,
        error: "scb_invalid_grant",
        reasons: [`${tPath}: tombstone must be an object`],
      };
    }
    if (typeof raw.grantId !== "string" || !IDENTIFIER_RE.test(raw.grantId)) {
      return {
        ok: false,
        error: "scb_invalid_grant",
        reasons: [`${tPath}.grantId: must match SCB identifier grammar`],
      };
    }
    if (usedGrantIds.has(raw.grantId)) {
      return {
        ok: false,
        error: "scb_grant_conflict",
        reasons: [
          `${tPath}.grantId: tombstone grantId "${raw.grantId}" collides with an active grant`,
        ],
      };
    }
    if (raw.reason !== "expired" && raw.reason !== "revoked") {
      return {
        ok: false,
        error: "scb_invalid_grant",
        reasons: [`${tPath}.reason: must be "expired" or "revoked"`],
      };
    }
    if (
      typeof raw.placeholder !== "string" ||
      !isValidPlaceholderValue(raw.placeholder)
    ) {
      return {
        ok: false,
        error: "scb_invalid_grant",
        reasons: [`${tPath}.placeholder: must satisfy SCB placeholder-value grammar`],
      };
    }
    if (!Array.isArray(raw.hosts) || raw.hosts.length === 0) {
      return {
        ok: false,
        error: "scb_invalid_grant",
        reasons: [`${tPath}.hosts: must be a non-empty array of SCB host patterns`],
      };
    }
    const hostSet = new Set<string>();
    for (let h = 0; h < raw.hosts.length; h += 1) {
      const host = raw.hosts[h];
      if (typeof host !== "string" || !isValidHostPattern(host)) {
        return {
          ok: false,
          error: "scb_invalid_grant",
          reasons: [`${tPath}.hosts[${h}]: invalid SCB host-pattern`],
        };
      }
      hostSet.add(host);
    }
    if (!Array.isArray(raw.placements) || raw.placements.length === 0) {
      return {
        ok: false,
        error: "scb_invalid_grant",
        reasons: [
          `${tPath}.placements: must be a non-empty array of authorization or header placements`,
        ],
      };
    }

    const slots: HeaderSlotDescriptor[] = [];
    for (let p = 0; p < raw.placements.length; p += 1) {
      const placement = raw.placements[p];
      if (!placement || typeof placement !== "object") {
        return {
          ok: false,
          error: "scb_invalid_grant",
          reasons: [`${tPath}.placements[${p}]: must be an object`],
        };
      }
      if (placement.kind === "authorization") {
        if (
          typeof placement.scheme !== "string" ||
          !HTTP_TOKEN_RE.test(placement.scheme) ||
          placement.scheme.toLowerCase() === "basic" ||
          placement.scheme.toLowerCase() === "aws4-hmac-sha256"
        ) {
          return {
            ok: false,
            error: "scb_invalid_grant",
            reasons: [
              `${tPath}.placements[${p}].scheme: must be a valid non-basic/non-sigv4 HTTP scheme token`,
            ],
          };
        }
        slots.push(describeHeaderPlacement(placement));
      } else if (placement.kind === "header") {
        if (
          typeof placement.name !== "string" ||
          placement.name.length === 0 ||
          placement.name.startsWith(":") ||
          !HTTP_TOKEN_RE.test(placement.name) ||
          FORBIDDEN_HEADER_NAMES.has(placement.name.toLowerCase())
        ) {
          return {
            ok: false,
            error: "scb_invalid_grant",
            reasons: [
              `${tPath}.placements[${p}].name: invalid or forbidden HTTP header name`,
            ],
          };
        }
        if (
          placement.prefix !== undefined &&
          (typeof placement.prefix !== "string" ||
            HEADER_VALUE_UNSAFE_RE.test(placement.prefix))
        ) {
          return {
            ok: false,
            error: "scb_invalid_grant",
            reasons: [
              `${tPath}.placements[${p}].prefix: must be printable ASCII without control bytes`,
            ],
          };
        }
        slots.push(describeHeaderPlacement(placement));
      } else {
        return {
          ok: false,
          error: "scb_invalid_grant",
          reasons: [
            `${tPath}.placements[${p}].kind: tombstone placements must be "authorization" or "header"`,
          ],
        };
      }
    }

    if (usedPlaceholders.has(raw.placeholder)) {
      return {
        ok: false,
        error: "scb_grant_conflict",
        reasons: [
          `${tPath}: tombstone placeholder collides with an active grant or another tombstone`,
        ],
      };
    }
    usedPlaceholders.add(raw.placeholder);

    const sortedHosts = [...hostSet].sort(asciiCompare);
    for (const host of sortedHosts) {
      activeHosts.add(host);
    }

    normalized.push({
      grantId: raw.grantId,
      hosts: sortedHosts,
      placeholder: raw.placeholder,
      slots,
      reason: raw.reason,
    });
  }

  normalized.sort((a, b) => {
    const byId = asciiCompare(a.grantId, b.grantId);
    return byId !== 0 ? byId : asciiCompare(a.placeholder, b.placeholder);
  });

  return { ok: true, tombstones: normalized };
}

/**
 * Checks cross-grant collisions (`placeholder`, `env`, `files`) and materializes
 * the typed `NormalizedGrant[]` + `NormalizedTombstone[]` IR without mutating or
 * minting placeholders (pure & deterministic).
 */
export function normalizeGrants(
  grants: readonly ScbGrant[],
  tombstones: readonly LowerTombstone[] | undefined,
  nowMs: number,
): NormalizeResult {
  const usedPlaceholders = new Map<string, string>();
  const usedSecrets = new Map<string, string>();
  const usedGrantIds = new Set<string>();
  const usedEnv = new Map<string, string>();
  const usedFilePaths = new Map<string, string>();
  const activeHosts = new Set<string>();
  const normalized: NormalizedGrant[] = [];

  for (const grant of grants) {
    usedGrantIds.add(grant.grant_id);
    const mode: ScbGrantMode = grant.mode ?? "placeholder";
    const expiresAtMs =
      grant.expires_at !== null ? Date.parse(grant.expires_at) : null;
    const expired = expiresAtMs !== null && nowMs >= expiresAtMs;

    if (mode === "inject") {
      const injectBindings: ResolvedBinding[] = [];
      for (const cred of grant.profile.credentials) {
        if (!Object.prototype.hasOwnProperty.call(grant.bindings, cred.id)) {
          continue;
        }
        const rawBinding = grant.bindings[cred.id];
        if (!rawBinding || rawBinding.secret.kind !== "inline") {
          throw new Error(
            `Unexpected unresolved secret for grant "${grant.grant_id}" credential "${cred.id}"`,
          );
        }
        for (const [prevPh, prevPhGrant] of usedPlaceholders.entries()) {
          if (
            prevPhGrant !== grant.grant_id &&
            (prevPh === rawBinding.secret.value ||
              rawBinding.secret.value.includes(prevPh) ||
              prevPh.includes(rawBinding.secret.value))
          ) {
            return {
              ok: false,
              error: "scb_invalid_grant",
              reasons: [
                `placeholder in grant "${prevPhGrant}" overlaps secret material from grant "${grant.grant_id}" (§3.2.1, §5.1)`,
              ],
            };
          }
        }
        usedSecrets.set(rawBinding.secret.value, grant.grant_id);
        injectBindings.push({
          grantId: grant.grant_id,
          credential: cred,
          secretValue: rawBinding.secret.value,
          slots: toHeaderPlacements(cred),
        });
      }
      // Expired inject grants emit zero rules and must NOT emit empty exact-host
      // entries into NetworkPolicy (which would shadow outer wildcard denials).
      const epRes = buildEndpoints(grant, injectBindings, activeHosts, !expired);
      if (!epRes.ok) {
        return { ok: false, error: "scb_grant_conflict", reasons: epRes.reasons };
      }
      normalized.push({
        grantId: grant.grant_id,
        profileId: grant.profile.id,
        mode: "inject",
        expiresAt: grant.expires_at,
        expiresAtMs,
        expired,
        bindings: injectBindings,
        endpoints: epRes.endpoints,
        hosts: epRes.hosts,
      });
      continue;
    }

    const placeholderBindings: PlaceholderBinding[] = [];
    for (const cred of grant.profile.credentials) {
      if (!Object.prototype.hasOwnProperty.call(grant.bindings, cred.id)) {
        continue;
      }
      const rawBinding = grant.bindings[cred.id];
      if (!rawBinding || rawBinding.secret.kind !== "inline") {
        throw new Error(
          `Unexpected unresolved secret for grant "${grant.grant_id}" credential "${cred.id}"`,
        );
      }
      if (typeof rawBinding.placeholder !== "string") {
        throw new Error(
          `Unexpected missing placeholder for grant "${grant.grant_id}" credential "${cred.id}"`,
        );
      }
      const placeholder = rawBinding.placeholder;

      if (usedPlaceholders.has(placeholder)) {
        return {
          ok: false,
          error: "scb_grant_conflict",
          reasons: [
            `duplicate placeholder across grants (grant "${grant.grant_id}", credential "${cred.id}")`,
          ],
        };
      }
      for (const [prevSecret, prevSecretGrant] of usedSecrets.entries()) {
        if (
          placeholder === prevSecret ||
          prevSecret.includes(placeholder) ||
          placeholder.includes(prevSecret)
        ) {
          return {
            ok: false,
            error: "scb_invalid_grant",
            reasons: [
              `placeholder in grant "${grant.grant_id}" overlaps secret material from grant "${prevSecretGrant}" (§3.2.1, §5.1)`,
            ],
          };
        }
      }
      for (const [prevPh, prevPhGrant] of usedPlaceholders.entries()) {
        if (
          prevPhGrant !== grant.grant_id &&
          (prevPh === rawBinding.secret.value ||
            rawBinding.secret.value.includes(prevPh) ||
            prevPh.includes(rawBinding.secret.value))
        ) {
          return {
            ok: false,
            error: "scb_invalid_grant",
            reasons: [
              `placeholder in grant "${prevPhGrant}" overlaps secret material from grant "${grant.grant_id}" (§3.2.1, §5.1)`,
            ],
          };
        }
      }
      usedPlaceholders.set(placeholder, grant.grant_id);
      usedSecrets.set(rawBinding.secret.value, grant.grant_id);

      if (cred.env) {
        for (const envName of cred.env) {
          const prevGrant = usedEnv.get(envName);
          if (prevGrant !== undefined) {
            return {
              ok: false,
              error: "scb_grant_conflict",
              reasons: [
                `environment variable "${envName}" collides between grants "${prevGrant}" and "${grant.grant_id}" (§5.3)`,
              ],
            };
          }
          usedEnv.set(envName, grant.grant_id);
        }
      }

      if (cred.files) {
        for (const file of cred.files) {
          const canonicalPath = canonicalizeGuestFilePath(file.path);
          const prevGrant = usedFilePaths.get(canonicalPath);
          if (prevGrant !== undefined) {
            return {
              ok: false,
              error: "scb_grant_conflict",
              reasons: [
                `guest file path "${file.path}" collides between grants "${prevGrant}" and "${grant.grant_id}"`,
              ],
            };
          }
          usedFilePaths.set(canonicalPath, grant.grant_id);
        }
      }

      placeholderBindings.push({
        grantId: grant.grant_id,
        credential: cred,
        secretValue: rawBinding.secret.value,
        placeholder,
        slots: toHeaderPlacements(cred),
      });
    }

    // Placeholder grants always emit either active rules or expired 403 rules.
    const epRes = buildEndpoints(grant, placeholderBindings, activeHosts, true);
    if (!epRes.ok) {
      return { ok: false, error: "scb_grant_conflict", reasons: epRes.reasons };
    }
    normalized.push({
      grantId: grant.grant_id,
      profileId: grant.profile.id,
      mode: "placeholder",
      expiresAt: grant.expires_at,
      expiresAtMs,
      expired,
      bindings: placeholderBindings,
      endpoints: epRes.endpoints,
      hosts: epRes.hosts,
    });
  }

  const tombRes = validateAndNormalizeTombstones(
    tombstones,
    new Set(usedPlaceholders.keys()),
    usedGrantIds,
    activeHosts,
  );
  if (!tombRes.ok) {
    return tombRes;
  }

  return {
    ok: true,
    grants: normalized,
    tombstones: tombRes.tombstones,
    activeHosts,
  };
}

function allowedMethodsSummary(
  allowRules: readonly ScbHttpRule[],
): Set<string> | null {
  if (allowRules.length === 0) {
    return null;
  }
  const methods = new Set<string>();
  for (const rule of allowRules) {
    if (!rule.methods || rule.methods.length === 0) {
      return null;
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

type InjectSlotClaim = {
  readonly grantId: string;
  readonly host: string;
  readonly slot: string;
  readonly methods: Set<string> | null;
  readonly allowRulesKey: string;
};

/**
 * Enforces @vercel/sandbox@5.1.0 first-match-wins and exact-host-wins safety:
 * 1. Rejects overlapping distinct host patterns (e.g. `*.example.test` + `api.example.test`)
 *    because exact keys exclusively shadow wildcards at runtime.
 * 2. Rejects mixed `placeholder` + `inject` on the same host (route to `forwardURL` polyfill).
 * 3. Rejects multiple distinct header slots for `placeholder` grants on the same host
 *    (first-match-wins would silently skip the second placeholder on a multi-header request).
 * 4. Rejects conflicting `inject` claims while permitting same-host multi-credential `inject`
 *    grants that share identical `allowRules` (merged into one multi-header transform per rule).
 */
export function checkCompositionConflicts(
  grants: readonly NormalizedGrant[],
  tombstones: readonly NormalizedTombstone[],
  activeHosts: ReadonlySet<string>,
): { ok: true } | { ok: false; reasons: string[] } {
  // 1. Overlapping distinct host patterns cannot safely coexist in `allow`.
  const sortedActiveHosts = [...activeHosts].sort(asciiCompare);
  for (let i = 0; i < sortedActiveHosts.length; i += 1) {
    for (let j = i + 1; j < sortedActiveHosts.length; j += 1) {
      const a = sortedActiveHosts[i]!;
      const b = sortedActiveHosts[j]!;
      if (hostsOverlap(a, b)) {
        return {
          ok: false,
          reasons: [
            `overlapping host patterns "${a}" and "${b}" cannot coexist in @vercel/sandbox@5.1.0 NetworkPolicy because exact host entries exclusively shadow wildcard entries`,
          ],
        };
      }
    }
  }

  // Track per-host modes, placeholder header slots, and effective wire matchers.
  const hostModes = new Map<string, Set<ScbGrantMode>>();
  const hostPlaceholderSlots = new Map<string, Map<string, string>>();
  const seenWireMatchers = new Map<string, string>();
  const injectClaims: InjectSlotClaim[] = [];

  const canonicalWireKey = (
    host: string,
    slot: HeaderSlotDescriptor,
    placeholder: string,
  ): string => {
    // Only the Authorization scheme prefix is case-insensitive; the placeholder
    // token itself is case-sensitive, so preserve placeholder casing here.
    return `${host}::${slot.canonicalName}::${slot.canonicalWirePrefix}${placeholder}`;
  };

  const recordHostMode = (host: string, mode: ScbGrantMode): void => {
    let set = hostModes.get(host);
    if (!set) {
      set = new Set();
      hostModes.set(host, set);
    }
    set.add(mode);
  };

  for (const grant of grants) {
    if (grant.mode === "inject") {
      if (grant.expired) {
        continue;
      }
      for (const endpoint of grant.endpoints) {
        if (endpoint.bindings.length === 0) {
          continue;
        }
        recordHostMode(endpoint.host, "inject");
        const methods = allowedMethodsSummary(endpoint.allowRules);
        for (const binding of endpoint.bindings) {
          for (const slot of binding.slots) {
            injectClaims.push({
              grantId: grant.grantId,
              host: endpoint.host,
              slot: slot.canonicalName,
              methods,
              allowRulesKey: endpoint.allowRulesKey,
            });
          }
        }
      }
    } else {
      for (const endpoint of grant.endpoints) {
        if (endpoint.bindings.length === 0) {
          continue;
        }
        recordHostMode(endpoint.host, "placeholder");
        let slotsByName = hostPlaceholderSlots.get(endpoint.host);
        if (!slotsByName) {
          slotsByName = new Map();
          hostPlaceholderSlots.set(endpoint.host, slotsByName);
        }
        for (const binding of endpoint.bindings) {
          for (const slot of binding.slots) {
            if (!slotsByName.has(slot.canonicalName)) {
              slotsByName.set(slot.canonicalName, grant.grantId);
            }
            const wireKey = canonicalWireKey(
              endpoint.host,
              slot,
              binding.placeholder,
            );
            const prevOwner = seenWireMatchers.get(wireKey);
            if (prevOwner !== undefined) {
              return {
                ok: false,
                reasons: [
                  `effective wire header matcher for slot "${slot.canonicalName}" on "${endpoint.host}" collides between "${prevOwner}" and "${grant.grantId}" (prefix + placeholder overlap)`,
                ],
              };
            }
            seenWireMatchers.set(wireKey, grant.grantId);
          }
        }
      }
    }
  }

  for (const tombstone of tombstones) {
    for (const host of tombstone.hosts) {
      recordHostMode(host, "placeholder");
      let slotsByName = hostPlaceholderSlots.get(host);
      if (!slotsByName) {
        slotsByName = new Map();
        hostPlaceholderSlots.set(host, slotsByName);
      }
      for (const slot of tombstone.slots) {
        if (!slotsByName.has(slot.canonicalName)) {
          slotsByName.set(slot.canonicalName, tombstone.grantId);
        }
        const wireKey = canonicalWireKey(host, slot, tombstone.placeholder);
        const prevOwner = seenWireMatchers.get(wireKey);
        if (prevOwner !== undefined) {
          return {
            ok: false,
            reasons: [
              `effective wire header matcher for slot "${slot.canonicalName}" on "${host}" collides between "${prevOwner}" and tombstone "${tombstone.grantId}" (prefix + placeholder overlap)`,
            ],
          };
        }
        seenWireMatchers.set(wireKey, tombstone.grantId);
      }
    }
  }

  // 2. Reject mixed placeholder + inject on the same host.
  for (const host of sortedActiveHosts) {
    const modes = hostModes.get(host);
    if (modes && modes.has("placeholder") && modes.has("inject")) {
      return {
        ok: false,
        reasons: [
          `host "${host}" mixes mode "placeholder" and mode "inject" grants; under first-match-wins evaluation the placeholder rule would shadow unconditional header injection (route mixed composition to a forwardURL proxy or native scb.core)`,
        ],
      };
    }
  }

  // 3. Reject multiple distinct header slots for placeholder grants on one host.
  for (const host of sortedActiveHosts) {
    const slots = hostPlaceholderSlots.get(host);
    if (slots && slots.size > 1) {
      const slotNames = [...slots.keys()].sort(asciiCompare);
      return {
        ok: false,
        reasons: [
          `host "${host}" binds multiple distinct placeholder header slots [${slotNames.join(", ")}]; under first-match-wins evaluation a request carrying both placeholders would silently skip the second slot (route multi-slot placeholder auth to a forwardURL proxy or native scb.core)`,
        ],
      };
    }
  }

  // 4. Validate same-host inject claims (permit merging identical allowRules across distinct slots).
  for (let i = 0; i < injectClaims.length; i += 1) {
    for (let j = i + 1; j < injectClaims.length; j += 1) {
      const a = injectClaims[i]!;
      const b = injectClaims[j]!;
      if (a.host !== b.host || !methodsOverlap(a.methods, b.methods)) {
        continue;
      }
      if (a.slot === b.slot) {
        return {
          ok: false,
          reasons: [
            `overlapping inject header injection for slot "${a.slot}" between "${a.grantId}" and "${b.grantId}" on "${a.host}" (§6.1 Step 5, SCB-17)`,
          ],
        };
      }
      if (a.allowRulesKey !== b.allowRulesKey) {
        return {
          ok: false,
          reasons: [
            `overlapping inject rules for slots "${a.slot}" ("${a.grantId}") and "${b.slot}" ("${b.grantId}") on "${a.host}" have differing allow rules and cannot be merged safely under first-match-wins evaluation`,
          ],
        };
      }
    }
  }

  return { ok: true };
}
