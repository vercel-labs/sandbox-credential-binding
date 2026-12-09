// Typed intermediate representation (IR) for validated, supportability-checked
// SCB grants, plus placeholder resolution and cross-grant collision checks.
//
// Once a grant enters this IR, downstream lowering stages rely on its types
// directly: secrets are inline strings, placements are narrowed to header
// placements, placeholders are resolved, and dispatch semantics ("match-headers"
// vs "unconditional") are explicit.

import { hostsOverlap } from "./glob.ts";
import {
  describeHeaderPlacement,
  isUnconditionalDispatch,
  splitEndpointRules,
  type DispatchKind,
  type HeaderSlotDescriptor,
  type LoweringConfig,
} from "./target.ts";
import type {
  LowerOptions,
  ScbAdmissionErrorCode,
  ScbCredentialDeclaration,
  ScbGrant,
  ScbGrantMode,
  ScbHttpRule,
} from "./types.ts";
import { isValidPlaceholderValue } from "./validate.ts";

const DEFAULT_PLACEHOLDER_PREFIX = "scb_ph_v1_";
const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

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
  readonly hasRules: boolean;
  readonly denyRules: readonly ScbHttpRule[];
  readonly allowRules: readonly ScbHttpRule[];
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
  readonly dispatch: DispatchKind;
  readonly bindings: readonly PlaceholderBinding[];
  readonly endpoints: readonly NormalizedEndpoint<PlaceholderBinding>[];
};

export type NormalizedInjectGrant = NormalizedGrantBase & {
  readonly mode: "inject";
  readonly dispatch: "unconditional";
  readonly bindings: readonly ResolvedBinding[];
  readonly endpoints: readonly NormalizedEndpoint<ResolvedBinding>[];
};

export type NormalizedGrant = NormalizedPlaceholderGrant | NormalizedInjectGrant;

export type NormalizeResult =
  | { ok: true; grants: NormalizedGrant[]; boundHosts: Set<string> }
  | { ok: false; error: ScbAdmissionErrorCode; reasons: string[] };

export function asciiCompare(a: string, b: string): number {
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
  boundHosts: Set<string>,
): { endpoints: NormalizedEndpoint<B>[]; hosts: string[] } {
  const endpoints: NormalizedEndpoint<B>[] = [];
  const grantHostSet = new Set<string>();
  for (const ep of grant.profile.endpoints) {
    boundHosts.add(ep.host);
    grantHostSet.add(ep.host);
    const { denyRules, allowRules } = splitEndpointRules(ep.rules);
    const allowedIds = ep.credentials ? new Set(ep.credentials) : null;
    const endpointBindings = grantBindings.filter(
      (b) => allowedIds === null || allowedIds.has(b.credential.id),
    );
    endpoints.push({
      host: ep.host,
      hasRules: Boolean(ep.rules && ep.rules.length > 0),
      denyRules,
      allowRules,
      bindings: endpointBindings,
    });
  }
  return { endpoints, hosts: [...grantHostSet].sort(asciiCompare) };
}

/**
 * Resolves placeholders, checks cross-grant collisions (`placeholder`, `env`,
 * `files`), and materializes the typed `NormalizedGrant[]` IR.
 */
export function normalizeGrants(
  grants: readonly ScbGrant[],
  config: LoweringConfig,
  nowMs: number,
  mintPlaceholder: LowerOptions["mintPlaceholder"],
): NormalizeResult {
  const usedPlaceholders = new Set<string>();
  const usedEnv = new Map<string, string>();
  const usedFilePaths = new Map<string, string>();
  const boundHosts = new Set<string>();
  const normalized: NormalizedGrant[] = [];

  for (const grant of grants) {
    const mode: ScbGrantMode = grant.mode ?? "placeholder";
    const dispatch: DispatchKind = isUnconditionalDispatch(
      mode,
      config.placeholderStrategy,
    )
      ? "unconditional"
      : "match-headers";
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
        injectBindings.push({
          grantId: grant.grant_id,
          credential: cred,
          secretValue: rawBinding.secret.value,
          slots: toHeaderPlacements(cred),
        });
      }
      const { endpoints, hosts } = buildEndpoints(
        grant,
        injectBindings,
        boundHosts,
      );
      normalized.push({
        grantId: grant.grant_id,
        profileId: grant.profile.id,
        mode: "inject",
        dispatch: "unconditional",
        expiresAt: grant.expires_at,
        expiresAtMs,
        expired,
        bindings: injectBindings,
        endpoints,
        hosts,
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

      const prefix = cred.placeholder_prefix ?? DEFAULT_PLACEHOLDER_PREFIX;
      let placeholder = rawBinding.placeholder;
      if (placeholder === undefined) {
        if (mintPlaceholder) {
          placeholder = mintPlaceholder(prefix, {
            grantId: grant.grant_id,
            credentialId: cred.id,
          });
          if (
            typeof placeholder !== "string" ||
            !isValidPlaceholderValue(placeholder, cred.placeholder_prefix)
          ) {
            return {
              ok: false,
              error: "scb_invalid_grant",
              reasons: [
                `grant "${grant.grant_id}" credential "${cred.id}": mintPlaceholder returned an invalid SCB placeholder-value`,
              ],
            };
          }
        } else {
          do {
            placeholder = defaultMintPlaceholder(prefix);
          } while (usedPlaceholders.has(placeholder));
        }
      }

      if (usedPlaceholders.has(placeholder)) {
        return {
          ok: false,
          error: "scb_grant_conflict",
          reasons: [
            `duplicate placeholder across grants (grant "${grant.grant_id}", credential "${cred.id}")`,
          ],
        };
      }
      usedPlaceholders.add(placeholder);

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
          const prevGrant = usedFilePaths.get(file.path);
          if (prevGrant !== undefined) {
            return {
              ok: false,
              error: "scb_grant_conflict",
              reasons: [
                `guest file path "${file.path}" collides between grants "${prevGrant}" and "${grant.grant_id}"`,
              ],
            };
          }
          usedFilePaths.set(file.path, grant.grant_id);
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

    const { endpoints, hosts } = buildEndpoints(
      grant,
      placeholderBindings,
      boundHosts,
    );
    normalized.push({
      grantId: grant.grant_id,
      profileId: grant.profile.id,
      mode: "placeholder",
      dispatch,
      expiresAt: grant.expires_at,
      expiresAtMs,
      expired,
      bindings: placeholderBindings,
      endpoints,
      hosts,
    });
  }

  return { ok: true, grants: normalized, boundHosts };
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

type UnconditionalSlotClaim = {
  readonly grantId: string;
  readonly host: string;
  readonly slot: string;
  readonly methods: Set<string> | null;
  readonly hasAllowRules: boolean;
};

/**
 * Rejects overlapping unconditional (`inject` / `ambient`) claims that either
 * collide on the same header slot (§6.1 Step 5, SCB-17) or target different
 * slots without being safely mergeable into a single unguarded same-host
 * multi-header transform under first-match-wins evaluation.
 */
export function checkUnconditionalConflicts(
  grants: readonly NormalizedGrant[],
): { ok: true } | { ok: false; reasons: string[] } {
  const claims: UnconditionalSlotClaim[] = [];
  for (const grant of grants) {
    if (grant.dispatch !== "unconditional") {
      continue;
    }
    for (const endpoint of grant.endpoints) {
      const methods = allowedMethodsSummary(endpoint.allowRules);
      const hasAllowRules = endpoint.allowRules.length > 0;
      for (const binding of endpoint.bindings) {
        for (const slot of binding.slots) {
          claims.push({
            grantId: grant.grantId,
            host: endpoint.host,
            slot: slot.canonicalName,
            methods,
            hasAllowRules,
          });
        }
      }
    }
  }

  for (let i = 0; i < claims.length; i += 1) {
    for (let j = i + 1; j < claims.length; j += 1) {
      const a = claims[i]!;
      const b = claims[j]!;
      if (
        !hostsOverlap(a.host, b.host) ||
        !methodsOverlap(a.methods, b.methods)
      ) {
        continue;
      }
      if (a.slot === b.slot) {
        return {
          ok: false,
          reasons: [
            `overlapping unconditional header injection for slot "${a.slot}" between "${a.grantId}" (${a.host}) and "${b.grantId}" (${b.host}) (§6.1 Step 5, SCB-17)`,
          ],
        };
      }
      // Different slots can only coexist safely under first-match-wins when
      // both target the exact same host with no L7 allow guards, letting them
      // collapse into a single multi-header transform rule.
      const canMergeSameHostUnguarded =
        a.host === b.host && !a.hasAllowRules && !b.hasAllowRules;
      if (!canMergeSameHostUnguarded) {
        return {
          ok: false,
          reasons: [
            `overlapping unconditional rules for slots "${a.slot}" ("${a.grantId}" on ${a.host}) and "${b.slot}" ("${b.grantId}" on ${b.host}) cannot be lowered safely under first-match-wins evaluation without shadowing`,
          ],
        };
      }
    }
  }

  return { ok: true };
}
