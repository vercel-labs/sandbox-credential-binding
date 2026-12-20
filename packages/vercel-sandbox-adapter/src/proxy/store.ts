// Session grant store utilities and zero-dependency AES-256-GCM envelope
// helpers for serverless Vercel Functions (RFC 0002 §4.5).

import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  validateScbGrant,
  validateScbGrantBatch,
  validateScbInPlaceRefresh,
} from "../../../scb-core/src/index.ts";
import type { ScbGrant, ScbSessionTombstone } from "../../../scb-core/src/types.ts";
import type {
  InMemorySessionGrantStore,
  ScbSandboxSessionKey,
  ScbSessionState,
  SessionEncryptionKeyInput,
  SessionMutationResult,
} from "./types.ts";

const SEAL_VERSION = "scb_seal_v1";
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const AES_256_KEY_LENGTH = 32;

/**
 * Unambiguous, length-prefixed canonical key string binding `(teamId, projectId,
 * sessionId)` for map keys and AES-256-GCM Additional Authenticated Data (AAD).
 */
export function formatSessionKey(key: ScbSandboxSessionKey): string {
  return `scb-v1|${key.teamId.length}:${key.teamId}|${key.projectId.length}:${key.projectId}|${key.sessionId.length}:${key.sessionId}`;
}

function assertValidAes256Key(key: Uint8Array, label: string): void {
  if (!(key instanceof Uint8Array) || key.byteLength !== AES_256_KEY_LENGTH) {
    throw new Error(
      `${label} must be a 32-byte Uint8Array for AES-256-GCM`,
    );
  }
}

function resolveEncryptKey(input: SessionEncryptionKeyInput): {
  kid: string;
  key: Uint8Array;
} {
  if (input instanceof Uint8Array) {
    assertValidAes256Key(input, "secretKey");
    return { kid: "default", key: input };
  }
  const key = input.keys[input.activeKid];
  if (!key) {
    throw new Error(`activeKid "${input.activeKid}" not found in key ring`);
  }
  assertValidAes256Key(key, `keys["${input.activeKid}"]`);
  return { kid: input.activeKid, key };
}

function resolveDecryptKey(
  input: SessionEncryptionKeyInput,
  kid: string,
): Uint8Array | null {
  if (input instanceof Uint8Array) {
    assertValidAes256Key(input, "secretKey");
    return kid === "default" ? input : null;
  }
  const key = Object.prototype.hasOwnProperty.call(input.keys, kid)
    ? input.keys[kid]
    : undefined;
  if (!key) {
    return null;
  }
  assertValidAes256Key(key, `keys["${kid}"]`);
  return key;
}

/**
 * Encrypts a `ScbSessionState` with AES-256-GCM and binds the ciphertext via
 * AAD to `(teamId, projectId, sessionId)`, preventing cross-session replay or
 * tampering in shared KV/Redis/Postgres backing stores.
 */
export function sealSessionState(
  key: ScbSandboxSessionKey,
  state: ScbSessionState,
  secretKey: SessionEncryptionKeyInput,
): string {
  const { kid, key: rawKey } = resolveEncryptKey(secretKey);
  const iv = randomBytes(IV_LENGTH);
  const aad = Buffer.from(formatSessionKey(key), "utf8");
  const plaintext = Buffer.from(JSON.stringify(state), "utf8");

  const cipher = createCipheriv("aes-256-gcm", rawKey, iv, {
    authTagLength: TAG_LENGTH,
  });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  return [
    SEAL_VERSION,
    Buffer.from(kid, "utf8").toString("base64url"),
    iv.toString("base64url"),
    tag.toString("base64url"),
    ciphertext.toString("base64url"),
  ].join(".");
}

/**
 * Decrypts and authenticates a sealed `ScbSessionState` produced by
 * `sealSessionState`. Throws if the envelope is malformed, uses an unknown
 * key ID, fails GCM tag verification, or was sealed for a different session.
 */
export function openSessionState(
  key: ScbSandboxSessionKey,
  sealed: string,
  secretKey: SessionEncryptionKeyInput,
): ScbSessionState {
  if (typeof sealed !== "string") {
    throw new Error("sealed session state must be a string");
  }
  const parts = sealed.split(".");
  if (parts.length !== 5 || parts[0] !== SEAL_VERSION) {
    throw new Error("invalid sealed session state envelope");
  }
  const kid = Buffer.from(parts[1]!, "base64url").toString("utf8");
  const iv = Buffer.from(parts[2]!, "base64url");
  const tag = Buffer.from(parts[3]!, "base64url");
  const ciphertext = Buffer.from(parts[4]!, "base64url");

  if (iv.byteLength !== IV_LENGTH || tag.byteLength !== TAG_LENGTH) {
    throw new Error("invalid sealed session state IV or auth tag length");
  }

  const rawKey = resolveDecryptKey(secretKey, kid);
  if (!rawKey) {
    throw new Error(`unknown session encryption key id "${kid}"`);
  }

  const aad = Buffer.from(formatSessionKey(key), "utf8");
  const decipher = createDecipheriv("aes-256-gcm", rawKey, iv, {
    authTagLength: TAG_LENGTH,
  });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  const plaintext = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);
  const parsed: unknown = JSON.parse(plaintext.toString("utf8"));
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    !Array.isArray((parsed as { grants?: unknown }).grants)
  ) {
    throw new Error("decrypted session state payload is malformed");
  }
  return parsed as ScbSessionState;
}

type StoredSessionRecord = {
  grants: ScbGrant[];
  tombstones: ScbSessionTombstone[];
  expectedSandboxName?: string;
};

function collectPlaceholders(grant: ScbGrant): string[] {
  const out: string[] = [];
  for (const binding of Object.values(grant.bindings)) {
    if (binding.placeholder) {
      out.push(binding.placeholder);
    }
  }
  return out;
}

/**
 * In-memory `ScbSessionGrantStore` for standalone Node control planes, local
 * development, and tests. Enforces SCB §7.2 no-resurrection and no-widening
 * refresh invariants and retains tombstones on revocation (§7.3).
 */
export function createInMemorySessionGrantStore(): InMemorySessionGrantStore {
  const sessions = new Map<string, StoredSessionRecord>();

  return {
    async getSessionState(
      key: ScbSandboxSessionKey,
    ): Promise<ScbSessionState | null> {
      const rec = sessions.get(formatSessionKey(key));
      if (!rec) {
        return null;
      }
      return {
        grants: [...rec.grants],
        tombstones: [...rec.tombstones],
        ...(rec.expectedSandboxName !== undefined
          ? { expectedSandboxName: rec.expectedSandboxName }
          : {}),
      };
    },

    putSessionGrants(
      key: ScbSandboxSessionKey,
      rawGrants: readonly unknown[],
      options = {},
    ): SessionMutationResult {
      const batch = validateScbGrantBatch(rawGrants, {
        allowNonExpiring: options.allowNonExpiring ?? false,
        requirePlaceholders: true,
      });
      if (!batch.ok) {
        return { ok: false, error: batch.error, reasons: batch.reasons };
      }

      const mapKey = formatSessionKey(key);
      const existing = sessions.get(mapKey);
      const prevTombstones = existing?.tombstones ?? [];
      const revokedIds = new Set(
        prevTombstones
          .filter((t) => t.reason === "revoked")
          .map((t) => t.grantId),
      );
      const tombstonedPlaceholders = new Set(
        prevTombstones.flatMap((t) => t.placeholders),
      );

      for (const nextGrant of batch.grants) {
        if (revokedIds.has(nextGrant.grant_id)) {
          return {
            ok: false,
            error: "scb_grant_conflict",
            reasons: [
              `grant "${nextGrant.grant_id}" was previously revoked and cannot be resurrected (§7.2)`,
            ],
          };
        }
        for (const ph of collectPlaceholders(nextGrant)) {
          if (tombstonedPlaceholders.has(ph)) {
            return {
              ok: false,
              error: "scb_grant_conflict",
              reasons: [
                `placeholder for grant "${nextGrant.grant_id}" collides with a tombstoned placeholder (§7.2)`,
              ],
            };
          }
        }
        const prev = existing?.grants.find(
          (g) => g.grant_id === nextGrant.grant_id,
        );
        if (prev) {
          const refresh = validateScbInPlaceRefresh(prev, nextGrant);
          if (!refresh.ok) {
            return {
              ok: false,
              error: "scb_grant_conflict",
              reasons: refresh.reasons,
            };
          }
        }
      }

      // Any previously active grant omitted from the new batch becomes revoked.
      const nextIds = new Set(batch.grants.map((g) => g.grant_id));
      const nextTombstones = [...prevTombstones];
      for (const oldGrant of existing?.grants ?? []) {
        if (!nextIds.has(oldGrant.grant_id)) {
          const placeholders = collectPlaceholders(oldGrant);
          nextTombstones.push({
            grantId: oldGrant.grant_id,
            placeholders,
            reason: "revoked",
          });
        }
      }

      sessions.set(mapKey, {
        grants: batch.grants.map((g) => structuredClone(g)),
        tombstones: nextTombstones,
        ...(options.expectedSandboxName !== undefined
          ? { expectedSandboxName: options.expectedSandboxName }
          : existing?.expectedSandboxName !== undefined
            ? { expectedSandboxName: existing.expectedSandboxName }
            : {}),
      });
      return { ok: true };
    },

    upsertSessionGrant(
      key: ScbSandboxSessionKey,
      rawGrant: unknown,
      options = {},
    ): SessionMutationResult {
      const single = validateScbGrant(rawGrant, {
        allowNonExpiring: options.allowNonExpiring ?? false,
        requirePlaceholders: true,
      });
      if (!single.ok) {
        return { ok: false, error: single.error, reasons: single.reasons };
      }
      const nextGrant = single.grant;
      const mapKey = formatSessionKey(key);
      const existing = sessions.get(mapKey);
      const prevTombstones = existing?.tombstones ?? [];

      if (
        prevTombstones.some(
          (t) => t.reason === "revoked" && t.grantId === nextGrant.grant_id,
        )
      ) {
        return {
          ok: false,
          error: "scb_grant_conflict",
          reasons: [
            `grant "${nextGrant.grant_id}" was previously revoked and cannot be resurrected (§7.2)`,
          ],
        };
      }

      const prevGrant = existing?.grants.find(
        (g) => g.grant_id === nextGrant.grant_id,
      );
      if (prevGrant) {
        const refresh = validateScbInPlaceRefresh(prevGrant, nextGrant);
        if (!refresh.ok) {
          return {
            ok: false,
            error: "scb_grant_conflict",
            reasons: refresh.reasons,
          };
        }
      } else {
        const tombstonedPlaceholders = new Set(
          prevTombstones.flatMap((t) => t.placeholders),
        );
        for (const ph of collectPlaceholders(nextGrant)) {
          if (tombstonedPlaceholders.has(ph)) {
            return {
              ok: false,
              error: "scb_grant_conflict",
              reasons: [
                `placeholder for grant "${nextGrant.grant_id}" collides with a tombstoned placeholder (§7.2)`,
              ],
            };
          }
        }
      }

      const nextList = [
        ...(existing?.grants.filter((g) => g.grant_id !== nextGrant.grant_id) ??
          []),
        structuredClone(nextGrant),
      ];
      const batch = validateScbGrantBatch(nextList, {
        allowNonExpiring: options.allowNonExpiring ?? false,
        requirePlaceholders: true,
      });
      if (!batch.ok) {
        return { ok: false, error: batch.error, reasons: batch.reasons };
      }

      sessions.set(mapKey, {
        grants: batch.grants,
        tombstones: [...prevTombstones],
        ...(existing?.expectedSandboxName !== undefined
          ? { expectedSandboxName: existing.expectedSandboxName }
          : {}),
      });
      return { ok: true };
    },

    revokeSessionGrant(key: ScbSandboxSessionKey, grantId: string): boolean {
      const rec = sessions.get(formatSessionKey(key));
      if (!rec) {
        return false;
      }
      const target = rec.grants.find((g) => g.grant_id === grantId);
      if (!target) {
        return false;
      }
      rec.tombstones.push({
        grantId: target.grant_id,
        placeholders: collectPlaceholders(target),
        reason: "revoked",
      });
      rec.grants = rec.grants.filter((g) => g.grant_id !== grantId);
      return true;
    },

    deleteSession(key: ScbSandboxSessionKey): boolean {
      return sessions.delete(formatSessionKey(key));
    },

    hasSession(key: ScbSandboxSessionKey): boolean {
      return sessions.has(formatSessionKey(key));
    },
  };
}
