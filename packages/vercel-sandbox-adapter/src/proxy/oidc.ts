// Zero-dependency RS256 Vercel Sandbox OIDC JWT verifier (RFC 0002 §4.4).

import {
  createPublicKey,
  verify as cryptoVerify,
  type JsonWebKey,
  type KeyObject,
} from "node:crypto";
import type {
  OidcVerifierOptions,
  OidcVerifyResult,
  SandboxOidcVerifier,
  SandboxOidcVerifyOptions,
  ScbSandboxSessionKey,
  VerifiedSandboxOidcClaims,
} from "./types.ts";

const DEFAULT_OIDC_ISSUER_BASE = "https://oidc.vercel.com";
const DEFAULT_CLOCK_SKEW_SEC = 5;
const DEFAULT_JWKS_TTL_MS = 300_000;
const DEFAULT_MAX_JWKS_CACHE_ENTRIES = 512;
const REFRESH_COOLDOWN_MS = 10_000;
const SAFE_TEAM_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const SAFE_CLAIM_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;

type CachedJwks = {
  fetchedAtMs: number;
  keysByKid: Map<string, KeyObject>;
};

function touchLruEntry<K, V>(
  cache: Map<K, V>,
  key: K,
  value: V,
  maxEntries: number,
): void {
  if (cache.has(key)) {
    cache.delete(key);
  }
  cache.set(key, value);
  while (cache.size > maxEntries) {
    const oldest = cache.keys().next().value;
    if (oldest === undefined) {
      break;
    }
    cache.delete(oldest);
  }
}

function decodeBase64UrlJson(segment: string): unknown {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    return null;
  }
  try {
    return JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Creates a zero-dependency RS256 OIDC verifier for `Vercel-Sandbox-Oidc-Token`.
 * Enforces `allowedTeamIds` and/or `authorizeSession` *before* fetching JWKS so
 * crafted `iss` or untrusted `team_id` values cannot trigger outbound SSRF or
 * unbounded JWKS cache growth.
 */
export function createSandboxOidcVerifier(
  options: OidcVerifierOptions,
): SandboxOidcVerifier {
  const allowedTeamIdsList = (options.allowedTeamIds ?? []).filter(
    (id) => typeof id === "string" && id.length > 0,
  );
  const allowedTeamIds =
    allowedTeamIdsList.length > 0 ? new Set(allowedTeamIdsList) : null;
  const defaultAuthorizeSession = options.authorizeSession;
  const allowPerCallAuthorization = options.allowPerCallAuthorization === true;

  if (
    allowedTeamIds === null &&
    defaultAuthorizeSession === undefined &&
    !allowPerCallAuthorization
  ) {
    throw new Error(
      "createSandboxOidcVerifier requires at least one entry in allowedTeamIds, authorizeSession, or allowPerCallAuthorization",
    );
  }

  const maxJwksCacheEntries =
    options.maxJwksCacheEntries ?? DEFAULT_MAX_JWKS_CACHE_ENTRIES;
  if (
    typeof maxJwksCacheEntries !== "number" ||
    !Number.isInteger(maxJwksCacheEntries) ||
    maxJwksCacheEntries < 1
  ) {
    throw new Error(
      "createSandboxOidcVerifier requires maxJwksCacheEntries to be a positive integer",
    );
  }

  const allowedProjectIds =
    options.allowedProjectIds && options.allowedProjectIds.length > 0
      ? new Set(options.allowedProjectIds)
      : null;
  const issuerBase = (
    options.oidcIssuerBaseUrl ?? DEFAULT_OIDC_ISSUER_BASE
  ).replace(/\/+$/, "");
  const expectedAud = options.forwardURL;
  const clockSkewSec = options.clockSkewSec ?? DEFAULT_CLOCK_SKEW_SEC;
  const jwksTtlMs = options.jwksCacheTtlMs ?? DEFAULT_JWKS_TTL_MS;
  const jwksFetch = options.jwksFetch ?? fetch;
  const nowMsFn = options.nowMs ?? Date.now;

  const jwksCache = new Map<string, CachedJwks>();
  const lastForcedRefreshMs = new Map<string, number>();

  async function loadTeamJwks(
    teamId: string,
    forceRefresh: boolean,
  ): Promise<Map<string, KeyObject> | null> {
    const now = nowMsFn();
    const cached = jwksCache.get(teamId);
    if (!forceRefresh && cached && now - cached.fetchedAtMs < jwksTtlMs) {
      touchLruEntry(jwksCache, teamId, cached, maxJwksCacheEntries);
      return cached.keysByKid;
    }
    if (forceRefresh) {
      const lastRefresh = lastForcedRefreshMs.get(teamId) ?? 0;
      if (cached && now - lastRefresh < REFRESH_COOLDOWN_MS) {
        touchLruEntry(jwksCache, teamId, cached, maxJwksCacheEntries);
        return cached.keysByKid;
      }
      touchLruEntry(lastForcedRefreshMs, teamId, now, maxJwksCacheEntries);
    }

    const jwksUrl = `${issuerBase}/${encodeURIComponent(teamId)}/.well-known/jwks.json`;
    let resp: Response;
    try {
      resp = await jwksFetch(jwksUrl, {
        method: "GET",
        headers: { accept: "application/json" },
        redirect: "error",
      });
    } catch {
      return cached?.keysByKid ?? null;
    }
    if (!resp.ok) {
      return cached?.keysByKid ?? null;
    }
    let body: unknown;
    try {
      body = await resp.json();
    } catch {
      return cached?.keysByKid ?? null;
    }
    if (!isPlainObject(body) || !Array.isArray(body.keys)) {
      return cached?.keysByKid ?? null;
    }

    const keysByKid = new Map<string, KeyObject>();
    for (const rawKey of body.keys) {
      if (
        !isPlainObject(rawKey) ||
        typeof rawKey.kid !== "string" ||
        rawKey.kid.length === 0 ||
        rawKey.kty !== "RSA"
      ) {
        continue;
      }
      try {
        const keyObj = createPublicKey({
          key: rawKey as unknown as JsonWebKey,
          format: "jwk",
        });
        keysByKid.set(rawKey.kid, keyObj);
      } catch {
        // Ignore malformed individual JWK entries.
      }
    }

    touchLruEntry(
      jwksCache,
      teamId,
      { fetchedAtMs: now, keysByKid },
      maxJwksCacheEntries,
    );
    return keysByKid;
  }

  return {
    async verify(
      token: string,
      verifyOptions?: SandboxOidcVerifyOptions,
    ): Promise<OidcVerifyResult> {
      if (typeof token !== "string" || token.length === 0) {
        return { ok: false, reason: "missing OIDC token" };
      }
      const parts = token.split(".");
      if (parts.length !== 3) {
        return { ok: false, reason: "malformed JWT structure" };
      }
      const [headerSeg, payloadSeg, sigSeg] = parts as [string, string, string];
      if (!/^[A-Za-z0-9_-]+$/.test(sigSeg)) {
        return { ok: false, reason: "malformed JWT signature encoding" };
      }

      const header = decodeBase64UrlJson(headerSeg);
      const payload = decodeBase64UrlJson(payloadSeg);
      if (!isPlainObject(header) || !isPlainObject(payload)) {
        return { ok: false, reason: "malformed JWT header or payload JSON" };
      }

      if (header.alg !== "RS256") {
        return { ok: false, reason: `unsupported JWT alg "${String(header.alg)}"` };
      }
      if (typeof header.kid !== "string" || header.kid.length === 0) {
        return { ok: false, reason: "missing JWT kid header" };
      }

      const teamId = payload.team_id;
      if (typeof teamId !== "string" || !SAFE_TEAM_ID_RE.test(teamId)) {
        return { ok: false, reason: "missing or invalid team_id claim" };
      }
      if (allowedTeamIds !== null && !allowedTeamIds.has(teamId)) {
        return { ok: false, reason: "team_id is not in allowedTeamIds" };
      }

      const expectedIss = `${issuerBase}/${teamId}`;
      if (payload.iss !== expectedIss) {
        return { ok: false, reason: "iss claim does not match expected team issuer" };
      }

      const audMatches =
        payload.aud === expectedAud ||
        (Array.isArray(payload.aud) && payload.aud.includes(expectedAud));
      if (!audMatches) {
        return { ok: false, reason: "aud claim does not match forwardURL" };
      }

      if (payload.workload_type !== "sandbox") {
        return { ok: false, reason: "workload_type must be \"sandbox\"" };
      }

      const projectId = payload.project_id;
      if (typeof projectId !== "string" || !SAFE_CLAIM_ID_RE.test(projectId)) {
        return { ok: false, reason: "missing or invalid project_id claim" };
      }
      if (allowedProjectIds && !allowedProjectIds.has(projectId)) {
        return { ok: false, reason: "project_id is not in allowedProjectIds" };
      }

      const sandboxId = payload.sandbox_id;
      if (typeof sandboxId !== "string" || !SAFE_CLAIM_ID_RE.test(sandboxId)) {
        return { ok: false, reason: "missing or invalid sandbox_id claim" };
      }

      if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
        return { ok: false, reason: "missing numeric exp claim" };
      }
      const nowSec = Math.floor(nowMsFn() / 1000);
      if (nowSec > payload.exp + clockSkewSec) {
        return { ok: false, reason: "OIDC token has expired" };
      }
      if (
        payload.nbf !== undefined &&
        (typeof payload.nbf !== "number" || nowSec + clockSkewSec < payload.nbf)
      ) {
        return { ok: false, reason: "OIDC token is not yet valid (nbf)" };
      }

      const authorizeSession =
        verifyOptions?.authorizeSession ?? defaultAuthorizeSession;
      if (allowedTeamIds === null && authorizeSession === undefined) {
        return {
          ok: false,
          reason: "no team allowlist or session authorizer available for JWKS gating",
        };
      }
      if (authorizeSession !== undefined) {
        const unverifiedKey: ScbSandboxSessionKey = {
          teamId,
          projectId,
          sessionId: sandboxId,
        };
        const authorized = await authorizeSession(unverifiedKey);
        if (!authorized) {
          return {
            ok: false,
            code: "session_unauthorized",
            reason: "session is not authorized prior to JWKS retrieval",
          };
        }
      }

      // Fetch JWKS (refreshing once if kid is missing from cache).
      let keys = await loadTeamJwks(teamId, false);
      let pubKey = keys?.get(header.kid);
      if (!pubKey) {
        keys = await loadTeamJwks(teamId, true);
        pubKey = keys?.get(header.kid);
      }
      if (!pubKey) {
        return { ok: false, reason: `unknown JWKS kid "${header.kid}"` };
      }

      const signingInput = Buffer.from(`${headerSeg}.${payloadSeg}`, "utf8");
      const signature = Buffer.from(sigSeg, "base64url");
      const valid = cryptoVerify("RSA-SHA256", signingInput, pubKey, signature);
      if (!valid) {
        return { ok: false, reason: "RS256 signature verification failed" };
      }

      const claims: VerifiedSandboxOidcClaims = {
        iss: expectedIss,
        aud: expectedAud,
        team_id: teamId,
        project_id: projectId,
        sandbox_id: sandboxId,
        workload_type: "sandbox",
        exp: payload.exp,
        ...(typeof payload.sub === "string" ? { sub: payload.sub } : {}),
        ...(typeof payload.sandbox_name === "string"
          ? { sandbox_name: payload.sandbox_name }
          : {}),
        ...(typeof payload.iat === "number" ? { iat: payload.iat } : {}),
        ...(typeof payload.nbf === "number" ? { nbf: payload.nbf } : {}),
      };
      return { ok: true, claims };
    },
  };
}
