// Node IncomingMessage/ServerResponse (primary full-conformance) and opt-in
// Web Fetch (Request => Response) handlers for Vercel Sandbox Tier 2 forwardURL
// proxying (RFC 0002).

import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import {
  DEFAULT_EVALUATOR_CAPABILITIES,
  canonicalizeRequestPath,
  evaluateScbHttpRequest,
  type ScbRawHeader,
} from "@scb/core";
import { createSandboxOidcVerifier } from "./oidc.ts";
import type {
  AuthorizeMatchedRequestDecision,
  SandboxOidcVerifier,
  ScbMatchedGrantMetadata,
  ScbProxyRequestStage,
  ScbProxyRequestSummary,
  ScbSandboxSessionKey,
  ScbSessionState,
  VercelSandboxFetchHandler,
  VercelSandboxFetchHandlerOptions,
  VercelSandboxNodeHandler,
  VercelSandboxNodeHandlerOptions,
  VercelSandboxProxyCommonOptions,
} from "./types.ts";
import {
  UpstreamSsrfBlockedError,
  createNodeHttpsUpstreamTransport,
  scrubOutboundHeaders,
} from "./upstream.ts";

type ExtractedWireEnvelope =
  | {
      readonly ok: true;
      readonly oidcToken: string;
      readonly scheme: string;
      readonly host: string;
      readonly port: number;
      readonly rawPath: string;
      readonly guestHeaders: readonly ScbRawHeader[];
    }
  | {
      readonly ok: false;
      readonly status: 400 | 401;
      readonly error: string;
      readonly message: string;
    };

const INTERNAL_HEADER_SET = new Set([
  "vercel-sandbox-oidc-token",
  "x-vercel-oidc-token",
  "vercel-forwarded-host",
  "vercel-forwarded-port",
  "vercel-forwarded-scheme",
  "vercel-forwarded-path",
]);

function getSingleHeader(
  rawHeaders: readonly ScbRawHeader[],
  targetLower: string,
): { ok: true; value: string | undefined } | { ok: false } {
  let found: string | undefined;
  let count = 0;
  for (const [name, value] of rawHeaders) {
    if (name.toLowerCase() === targetLower) {
      found = value;
      count += 1;
    }
  }
  if (count > 1) {
    return { ok: false };
  }
  return { ok: true, value: found };
}

function extractWireEnvelope(
  rawHeaders: readonly ScbRawHeader[],
): ExtractedWireEnvelope {
  const oidc = getSingleHeader(rawHeaders, "vercel-sandbox-oidc-token");
  if (!oidc.ok || !oidc.value || oidc.value.trim().length === 0) {
    return {
      ok: false,
      status: 401,
      error: "scb_oidc_unauthorized",
      message: "missing or duplicate Vercel-Sandbox-Oidc-Token header",
    };
  }

  const fwdHost = getSingleHeader(rawHeaders, "vercel-forwarded-host");
  if (!fwdHost.ok || !fwdHost.value || fwdHost.value.trim().length === 0) {
    return {
      ok: false,
      status: 400,
      error: "scb_malformed_forward",
      message: "missing or duplicate Vercel-Forwarded-Host header",
    };
  }

  const fwdScheme = getSingleHeader(rawHeaders, "vercel-forwarded-scheme");
  if (!fwdScheme.ok || !fwdScheme.value || fwdScheme.value.trim().length === 0) {
    return {
      ok: false,
      status: 400,
      error: "scb_malformed_forward",
      message: "missing or duplicate Vercel-Forwarded-Scheme header",
    };
  }

  const fwdPath = getSingleHeader(rawHeaders, "vercel-forwarded-path");
  if (!fwdPath.ok || !fwdPath.value || fwdPath.value.length === 0) {
    return {
      ok: false,
      status: 400,
      error: "scb_malformed_forward",
      message: "missing or duplicate Vercel-Forwarded-Path header",
    };
  }

  const fwdPort = getSingleHeader(rawHeaders, "vercel-forwarded-port");
  if (!fwdPort.ok) {
    return {
      ok: false,
      status: 400,
      error: "scb_malformed_forward",
      message: "duplicate Vercel-Forwarded-Port header",
    };
  }

  const scheme = fwdScheme.value.trim().toLowerCase();
  let port = scheme === "http" ? 80 : 443;
  if (fwdPort.value !== undefined && fwdPort.value.trim().length > 0) {
    const trimmedPort = fwdPort.value.trim();
    if (!/^[0-9]+$/.test(trimmedPort)) {
      return {
        ok: false,
        status: 400,
        error: "scb_malformed_forward",
        message: "invalid Vercel-Forwarded-Port header",
      };
    }
    port = Number(trimmedPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return {
        ok: false,
        status: 400,
        error: "scb_malformed_forward",
        message: "out-of-range Vercel-Forwarded-Port header",
      };
    }
  }

  const guestHeaders: ScbRawHeader[] = [];
  for (const [name, value] of rawHeaders) {
    const lower = name.toLowerCase();
    if (INTERNAL_HEADER_SET.has(lower)) {
      continue;
    }
    guestHeaders.push([name, value]);
  }

  return {
    ok: true,
    oidcToken: oidc.value.trim(),
    scheme,
    host: fwdHost.value.trim(),
    port,
    rawPath: fwdPath.value,
    guestHeaders,
  };
}

function resolveTenantMode(
  options: VercelSandboxProxyCommonOptions,
): "allowlist" | "grant-store" {
  const tenantMode = options.tenantMode ?? "allowlist";
  if (tenantMode !== "allowlist" && tenantMode !== "grant-store") {
    throw new Error(`unsupported tenantMode "${String(tenantMode)}"`);
  }
  if (
    tenantMode === "grant-store" &&
    options.onUnknownSession === "passthrough"
  ) {
    throw new Error(
      'tenantMode "grant-store" cannot be combined with onUnknownSession "passthrough"',
    );
  }
  return tenantMode;
}

function resolveVerifier(
  options: VercelSandboxProxyCommonOptions,
): SandboxOidcVerifier {
  const tenantMode = resolveTenantMode(options);
  return (
    options.oidcVerifier ??
    createSandboxOidcVerifier({
      forwardURL: options.forwardURL,
      allowedTeamIds: options.allowedTeamIds,
      allowedProjectIds: options.allowedProjectIds,
      allowPerCallAuthorization: tenantMode === "grant-store",
      oidcIssuerBaseUrl: options.oidcIssuerBaseUrl,
      clockSkewSec: options.clockSkewSec,
      jwksCacheTtlMs: options.jwksCacheTtlMs,
      maxJwksCacheEntries: options.maxJwksCacheEntries,
      jwksFetch: options.jwksFetch,
      nowMs: options.nowMs,
    })
  );
}

function emitRequestComplete(
  options: VercelSandboxProxyCommonOptions,
  summary: ScbProxyRequestSummary,
): void {
  if (!options.onRequestComplete) {
    return;
  }
  try {
    void Promise.resolve(options.onRequestComplete(summary)).catch(() => {
      // Telemetry callbacks must never interfere with proxy responses or trigger unhandled rejections.
    });
  } catch {
    // Telemetry callbacks must never interfere with proxy responses.
  }
}

const DEFAULT_MAX_HOOK_BODY_BYTES = 1_048_576;

type BufferedBodyState =
  | { kind: "unread" }
  | { kind: "buffered"; data: Uint8Array<ArrayBuffer> }
  | { kind: "exceeded" }
  | { kind: "failed" };

function normalizeMaxBodyBytes(maxBytes?: number): number {
  if (
    maxBytes !== undefined &&
    typeof maxBytes === "number" &&
    Number.isInteger(maxBytes) &&
    maxBytes >= 0
  ) {
    return maxBytes;
  }
  return DEFAULT_MAX_HOOK_BODY_BYTES;
}

function concatUint8Arrays(
  chunks: readonly Uint8Array[],
  totalBytes: number,
): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(totalBytes));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function createNodeBodyReader(req: IncomingMessage): {
  readBody: (maxBytes?: number) => Promise<Uint8Array | null>;
  getState: () => BufferedBodyState;
} {
  let state: BufferedBodyState = { kind: "unread" };
  let inFlight: Promise<Uint8Array<ArrayBuffer> | null> | null = null;
  let activeLimit = 0;

  const applyCallerLimit = (
    data: Uint8Array<ArrayBuffer> | null,
    limit: number,
  ): Uint8Array | null => {
    if (data === null) return null;
    if (data.byteLength > limit) {
      // Any readBody(maxBytes) call that rejects an oversized body fails closed
      // with 413 regardless of call order.
      state = { kind: "exceeded" };
      return null;
    }
    return data;
  };

  const readBody = (maxBytes?: number): Promise<Uint8Array | null> => {
    const limit = normalizeMaxBodyBytes(maxBytes);
    if (state.kind === "buffered") {
      return Promise.resolve(applyCallerLimit(state.data, limit));
    }
    if (state.kind === "exceeded") {
      return Promise.resolve(null);
    }
    if (state.kind === "failed") {
      return Promise.reject(new Error("request body stream previously failed"));
    }
    if (inFlight !== null) {
      if (limit > activeLimit) {
        activeLimit = limit;
      }
      return inFlight.then((data) => applyCallerLimit(data, limit));
    }
    if (req.readableAborted || req.aborted) {
      state = { kind: "failed" };
      return Promise.reject(new Error("request aborted before reading body"));
    }
    if (req.readableEnded) {
      const empty = new Uint8Array(new ArrayBuffer(0));
      state = { kind: "buffered", data: empty };
      return Promise.resolve(empty);
    }
    if (req.destroyed) {
      state = { kind: "failed" };
      return Promise.reject(new Error("request destroyed before reading body"));
    }

    activeLimit = limit;
    inFlight = new Promise<Uint8Array<ArrayBuffer> | null>((resolve, reject) => {
      const chunks: Uint8Array[] = [];
      let total = 0;
      let settled = false;

      const cleanup = () => {
        req.off("data", onData);
        req.off("end", onEnd);
        req.off("error", onError);
        req.off("aborted", onAborted);
        req.off("close", onClose);
      };

      const onData = (rawChunk: Buffer | string) => {
        if (settled) return;
        const buf = Buffer.isBuffer(rawChunk)
          ? rawChunk
          : Buffer.from(rawChunk, "utf8");
        total += buf.byteLength;
        if (total > activeLimit) {
          settled = true;
          chunks.length = 0;
          state = { kind: "exceeded" };
          inFlight = null;
          cleanup();
          // Drain remaining bytes without buffering so the HTTP response can still be written.
          req.resume();
          resolve(null);
          return;
        }
        chunks.push(buf);
      };

      const onEnd = () => {
        if (settled) return;
        settled = true;
        inFlight = null;
        cleanup();
        const combined = concatUint8Arrays(chunks, total);
        state = { kind: "buffered", data: combined };
        resolve(combined);
      };

      const onError = (err: Error) => {
        if (settled) return;
        settled = true;
        inFlight = null;
        cleanup();
        state = { kind: "failed" };
        reject(err);
      };

      const onAborted = () => {
        if (settled) return;
        settled = true;
        inFlight = null;
        cleanup();
        state = { kind: "failed" };
        reject(new Error("request aborted while reading body"));
      };

      const onClose = () => {
        if (settled || req.readableEnded) return;
        settled = true;
        inFlight = null;
        cleanup();
        state = { kind: "failed" };
        reject(new Error("request closed before body completed"));
      };

      req.on("data", onData);
      req.on("end", onEnd);
      req.on("error", onError);
      req.on("aborted", onAborted);
      req.on("close", onClose);
    });

    return inFlight.then((data) => applyCallerLimit(data, limit));
  };

  return {
    readBody,
    getState: () => state,
  };
}

function createFetchBodyReader(req: Request): {
  readBody: (maxBytes?: number) => Promise<Uint8Array | null>;
  getState: () => BufferedBodyState;
} {
  let state: BufferedBodyState = { kind: "unread" };
  let inFlight: Promise<Uint8Array<ArrayBuffer> | null> | null = null;
  let activeLimit = 0;

  const applyCallerLimit = (
    data: Uint8Array<ArrayBuffer> | null,
    limit: number,
  ): Uint8Array | null => {
    if (data === null) return null;
    if (data.byteLength > limit) {
      // Any readBody(maxBytes) call that rejects an oversized body fails closed
      // with 413 regardless of call order.
      state = { kind: "exceeded" };
      return null;
    }
    return data;
  };

  const readBody = (maxBytes?: number): Promise<Uint8Array | null> => {
    const limit = normalizeMaxBodyBytes(maxBytes);
    if (state.kind === "buffered") {
      return Promise.resolve(applyCallerLimit(state.data, limit));
    }
    if (state.kind === "exceeded") {
      return Promise.resolve(null);
    }
    if (state.kind === "failed") {
      return Promise.reject(new Error("request body stream previously failed"));
    }
    if (inFlight !== null) {
      if (limit > activeLimit) {
        activeLimit = limit;
      }
      return inFlight.then((data) => applyCallerLimit(data, limit));
    }
    if (req.body === null) {
      const empty = new Uint8Array(new ArrayBuffer(0));
      state = { kind: "buffered", data: empty };
      return Promise.resolve(empty);
    }

    activeLimit = limit;
    const stream = req.body;
    inFlight = (async (): Promise<Uint8Array<ArrayBuffer> | null> => {
      const reader = stream.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          if (value) {
            total += value.byteLength;
            if (total > activeLimit) {
              state = { kind: "exceeded" };
              chunks.length = 0;
              // Do not await reader.cancel(): on a cloned Request (WHATWG tee),
              // cancel() stalls until the unread sibling branch is also canceled.
              void reader.cancel().catch(() => {});
              return null;
            }
            chunks.push(value);
          }
        }
        const combined = concatUint8Arrays(chunks, total);
        state = { kind: "buffered", data: combined };
        return combined;
      } catch (err) {
        state = { kind: "failed" };
        throw err;
      } finally {
        inFlight = null;
        reader.releaseLock();
      }
    })();

    return inFlight.then((data) => applyCallerLimit(data, limit));
  };

  return {
    readBody,
    getState: () => state,
  };
}

type CoreEvaluationStepResult =
  | {
      readonly ok: true;
      readonly host: string;
      readonly port: number;
      readonly path: string;
      readonly headers: readonly ScbRawHeader[];
      readonly sessionKey: ScbSandboxSessionKey;
      readonly matchedGrantIds: readonly string[];
    }
  | {
      readonly ok: false;
      readonly stage: ScbProxyRequestStage;
      readonly status: number;
      readonly error: string;
      readonly message?: string;
      readonly host?: string;
      readonly port?: number;
      readonly sessionKey?: ScbSandboxSessionKey;
      readonly matchedGrantIds: readonly string[];
    };

async function evaluateForwardedRequest(
  method: string,
  rawHeaders: readonly ScbRawHeader[],
  verifier: SandboxOidcVerifier,
  options: VercelSandboxProxyCommonOptions,
  bodyReader: {
    readBody: (maxBytes?: number) => Promise<Uint8Array | null>;
    getState: () => BufferedBodyState;
  },
): Promise<CoreEvaluationStepResult> {
  const envelope = extractWireEnvelope(rawHeaders);
  if (!envelope.ok) {
    return {
      ok: false,
      stage: "envelope",
      status: envelope.status,
      error: envelope.error,
      matchedGrantIds: [],
    };
  }

  const tenantMode = options.tenantMode ?? "allowlist";
  const verified =
    tenantMode === "grant-store"
      ? await verifier.verify(envelope.oidcToken, {
          authorizeSession: async (unverifiedKey) =>
            (await options.grantStore.getSessionState({
              teamId: unverifiedKey.teamId,
              projectId: unverifiedKey.projectId,
              sessionId: unverifiedKey.sessionId,
            })) !== null,
        })
      : await verifier.verify(envelope.oidcToken);

  if (!verified.ok) {
    if (verified.code === "session_unauthorized") {
      return {
        ok: false,
        stage: "session",
        status: 403,
        error: "scb_session_unauthorized",
        host: envelope.host,
        port: envelope.port,
        matchedGrantIds: [],
      };
    }
    return {
      ok: false,
      stage: "oidc",
      status: 401,
      error: "scb_oidc_unauthorized",
      host: envelope.host,
      port: envelope.port,
      matchedGrantIds: [],
    };
  }

  const sessionKey: ScbSandboxSessionKey = {
    teamId: verified.claims.team_id,
    projectId: verified.claims.project_id,
    sessionId: verified.claims.sandbox_id,
  };

  // Never cache or reuse pre-JWKS session state: always read grantStore fresh after
  // cryptographic OIDC verification so concurrent SCB-09 revocations during JWKS
  // network retrieval are always observed.
  const storedState = await options.grantStore.getSessionState(sessionKey);
  let effectiveState: ScbSessionState;

  if (storedState === null) {
    const unknownPolicy = options.onUnknownSession ?? "deny";
    if (unknownPolicy === "deny") {
      return {
        ok: false,
        stage: "session",
        status: 403,
        error: "scb_session_unauthorized",
        host: envelope.host,
        port: envelope.port,
        sessionKey,
        matchedGrantIds: [],
      };
    }
    effectiveState = { grants: [], tombstones: [] };
  } else {
    if (
      storedState.expectedSandboxName !== undefined &&
      verified.claims.sandbox_name !== storedState.expectedSandboxName
    ) {
      return {
        ok: false,
        stage: "session",
        status: 403,
        error: "scb_session_unauthorized",
        host: envelope.host,
        port: envelope.port,
        sessionKey,
        matchedGrantIds: [],
      };
    }
    effectiveState = storedState;
  }

  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  const decision = evaluateScbHttpRequest(
    {
      method,
      scheme: envelope.scheme,
      host: envelope.host,
      port: envelope.port,
      rawPath: envelope.rawPath,
      rawHeaders: envelope.guestHeaders,
    },
    effectiveState,
    {
      nowMs,
      capabilities: options.capabilities ?? DEFAULT_EVALUATOR_CAPABILITIES,
    },
  );

  if (decision.action === "reject") {
    return {
      ok: false,
      stage: "evaluate",
      status: decision.status,
      error: decision.error,
      host: envelope.host,
      port: envelope.port,
      sessionKey,
      matchedGrantIds: [],
    };
  }

  let finalDecision = decision;
  let outPath = decision.path;

  if (options.authorizeMatchedRequest && decision.matchedGrantIds.length > 0) {
    const rawQIdx = envelope.rawPath.indexOf("?");
    const rawPathOnly =
      rawQIdx === -1 ? envelope.rawPath : envelope.rawPath.slice(0, rawQIdx);
    const rawQuery = rawQIdx === -1 ? null : envelope.rawPath.slice(rawQIdx + 1);

    const canonical = canonicalizeRequestPath(rawPathOnly);
    if (!canonical.ok) {
      return {
        ok: false,
        stage: "policy",
        status: 400,
        error: "scb_malformed_path",
        host: decision.host,
        port: decision.port,
        sessionKey,
        matchedGrantIds: decision.matchedGrantIds,
      };
    }

    const decQIdx = decision.path.indexOf("?");
    const outQuery = decQIdx === -1 ? null : decision.path.slice(decQIdx + 1);
    outPath =
      outQuery === null
        ? canonical.canonicalPath
        : `${canonical.canonicalPath}?${outQuery}`;

    const grantById = new Map(
      effectiveState.grants.map((grant) => [grant.grant_id, grant] as const),
    );
    const matchedGrants: ScbMatchedGrantMetadata[] = [];
    for (const grantId of decision.matchedGrantIds) {
      const grant = grantById.get(grantId);
      if (!grant) {
        continue;
      }
      const extensions: Record<`x-${string}`, unknown> = {};
      for (const [k, v] of Object.entries(grant)) {
        if (k.startsWith("x-")) {
          extensions[k as `x-${string}`] = v;
        }
      }
      matchedGrants.push({
        grantId: grant.grant_id,
        profileId: grant.profile.id,
        mode: grant.mode ?? "placeholder",
        expiresAt: grant.expires_at,
        profile: grant.profile,
        extensions,
      });
    }
    // Freeze an independent snapshot before invoking the async hook so in-place
    // mutations by a mutable grantStore cannot disguise authorization drift.
    const preHookSnapshot = JSON.stringify({
      matchedGrantIds: decision.matchedGrantIds,
      matchedGrants,
    });

    let hookDecision: AuthorizeMatchedRequestDecision;
    try {
      hookDecision = await options.authorizeMatchedRequest({
        method,
        host: decision.host,
        port: decision.port,
        canonicalPath: canonical.canonicalPath,
        rawPath: envelope.rawPath,
        rawQuery,
        headers: envelope.guestHeaders,
        session: sessionKey,
        claims: verified.claims,
        matchedGrantIds: decision.matchedGrantIds,
        matchedGrants,
        readBody: bodyReader.readBody,
      });
    } catch {
      return {
        ok: false,
        stage: "policy",
        status: 500,
        error: "scb_policy_error",
        host: decision.host,
        port: decision.port,
        sessionKey,
        matchedGrantIds: decision.matchedGrantIds,
      };
    }

    if (
      !hookDecision ||
      typeof hookDecision !== "object" ||
      hookDecision.allow !== true
    ) {
      const rawStatus =
        hookDecision &&
        typeof hookDecision === "object" &&
        hookDecision.allow === false
          ? hookDecision.status
          : undefined;
      const status =
        typeof rawStatus === "number" &&
        Number.isInteger(rawStatus) &&
        rawStatus >= 400 &&
        rawStatus <= 599
          ? rawStatus
          : 403;
      const rawCode =
        hookDecision &&
        typeof hookDecision === "object" &&
        hookDecision.allow === false
          ? hookDecision.code
          : undefined;
      const error =
        typeof rawCode === "string" && rawCode.trim().length > 0
          ? rawCode.trim()
          : "scb_endpoint_denied";
      const rawMessage =
        hookDecision &&
        typeof hookDecision === "object" &&
        hookDecision.allow === false
          ? hookDecision.message
          : undefined;
      const message =
        typeof rawMessage === "string" && rawMessage.length > 0
          ? rawMessage
          : undefined;
      return {
        ok: false,
        stage: "policy",
        status,
        error,
        ...(message !== undefined ? { message } : {}),
        host: decision.host,
        port: decision.port,
        sessionKey,
        matchedGrantIds: decision.matchedGrantIds,
      };
    }

    const bodyStateAfterHook = bodyReader.getState();
    if (bodyStateAfterHook.kind === "exceeded") {
      return {
        ok: false,
        stage: "policy",
        status: 413,
        error: "scb_payload_too_large",
        host: decision.host,
        port: decision.port,
        sessionKey,
        matchedGrantIds: decision.matchedGrantIds,
      };
    }
    if (bodyStateAfterHook.kind === "failed") {
      return {
        ok: false,
        stage: "policy",
        status: 400,
        error: "scb_body_read_error",
        host: decision.host,
        port: decision.port,
        sessionKey,
        matchedGrantIds: decision.matchedGrantIds,
      };
    }

    // Re-read grantStore and re-evaluate after the async hook completes so a
    // guest that delays body streaming across a concurrent revocation, expiry,
    // or session deletion cannot release pre-hook substituted credentials.
    const postHookState = await options.grantStore.getSessionState(sessionKey);
    if (
      postHookState === null ||
      (postHookState.expectedSandboxName !== undefined &&
        verified.claims.sandbox_name !== postHookState.expectedSandboxName)
    ) {
      return {
        ok: false,
        stage: "session",
        status: 403,
        error: "scb_session_unauthorized",
        host: envelope.host,
        port: envelope.port,
        sessionKey,
        matchedGrantIds: [],
      };
    }

    const postHookNowMs = options.nowMs ? options.nowMs() : Date.now();
    const postHookDecision = evaluateScbHttpRequest(
      {
        method,
        scheme: envelope.scheme,
        host: envelope.host,
        port: envelope.port,
        rawPath: envelope.rawPath,
        rawHeaders: envelope.guestHeaders,
      },
      postHookState,
      {
        nowMs: postHookNowMs,
        capabilities: options.capabilities ?? DEFAULT_EVALUATOR_CAPABILITIES,
      },
    );
    if (postHookDecision.action === "reject") {
      return {
        ok: false,
        stage: "evaluate",
        status: postHookDecision.status,
        error: postHookDecision.error,
        host: envelope.host,
        port: envelope.port,
        sessionKey,
        matchedGrantIds: [],
      };
    }

    const postGrantById = new Map(
      postHookState.grants.map((grant) => [grant.grant_id, grant] as const),
    );
    const postMatchedGrants: ScbMatchedGrantMetadata[] = [];
    for (const grantId of postHookDecision.matchedGrantIds) {
      const grant = postGrantById.get(grantId);
      if (!grant) {
        continue;
      }
      const extensions: Record<`x-${string}`, unknown> = {};
      for (const [k, v] of Object.entries(grant)) {
        if (k.startsWith("x-")) {
          extensions[k as `x-${string}`] = v;
        }
      }
      postMatchedGrants.push({
        grantId: grant.grant_id,
        profileId: grant.profile.id,
        mode: grant.mode ?? "placeholder",
        expiresAt: grant.expires_at,
        profile: grant.profile,
        extensions,
      });
    }
    const postHookSnapshot = JSON.stringify({
      matchedGrantIds: postHookDecision.matchedGrantIds,
      matchedGrants: postMatchedGrants,
    });
    if (postHookSnapshot !== preHookSnapshot) {
      return {
        ok: false,
        stage: "policy",
        status: 403,
        error: "scb_grant_conflict",
        host: postHookDecision.host,
        port: postHookDecision.port,
        sessionKey,
        matchedGrantIds: postHookDecision.matchedGrantIds,
      };
    }

    finalDecision = postHookDecision;
    const postQIdx = postHookDecision.path.indexOf("?");
    const postQuery =
      postQIdx === -1 ? null : postHookDecision.path.slice(postQIdx + 1);
    outPath =
      postQuery === null
        ? canonical.canonicalPath
        : `${canonical.canonicalPath}?${postQuery}`;
  }

  return {
    ok: true,
    host: finalDecision.host,
    port: finalDecision.port,
    path: outPath,
    headers: finalDecision.headers,
    sessionKey,
    matchedGrantIds: finalDecision.matchedGrantIds,
  };
}

function sendNodeJsonError(
  res: ServerResponse,
  status: number,
  error: string,
  message?: string,
  closeConnection = false,
): void {
  if (res.destroyed || res.headersSent) {
    return;
  }
  const payload = JSON.stringify(
    message !== undefined ? { error, message } : { error },
  );
  const headers: Record<string, string> = {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(payload)),
    "cache-control": "private, no-store",
  };
  if (closeConnection) {
    headers["connection"] = "close";
  }
  res.writeHead(status, headers);
  res.end(payload);
}

/**
 * Primary full-conformance Node `IncomingMessage`/`ServerResponse` handler for
 * Vercel Sandbox `forwardURL` egress (RFC 0002).
 *
 * Inspects `req.rawHeaders` directly before any Fetch normalization so both
 * `SCB-12` (duplicate bound custom headers) and `SCB-16` (raw
 * `Vercel-Forwarded-Path` canonicalization) hold with zero degradation.
 */
export function createVercelSandboxNodeHandler(
  options: VercelSandboxNodeHandlerOptions,
): VercelSandboxNodeHandler {
  const verifier = resolveVerifier(options);
  const transport =
    options.upstreamTransport ??
    createNodeHttpsUpstreamTransport({
      allowPrivateUpstreamHosts: options.allowPrivateUpstreamHosts,
      timeoutMs: options.upstreamTimeoutMs,
    });

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const nowFn = options.nowMs ?? Date.now;
    const startedAtMs = nowFn();
    const method = req.method ?? "GET";
    const rawPairs: ScbRawHeader[] = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      rawPairs.push([req.rawHeaders[i]!, req.rawHeaders[i + 1]!]);
    }

    const bodyReader = createNodeBodyReader(req);

    let evaluated: CoreEvaluationStepResult;
    try {
      evaluated = await evaluateForwardedRequest(
        method,
        rawPairs,
        verifier,
        options,
        bodyReader,
      );
    } catch {
      req.resume();
      const bodyKind = bodyReader.getState().kind;
      sendNodeJsonError(
        res,
        503,
        "scb_store_error",
        undefined,
        bodyKind === "exceeded" || bodyKind === "failed",
      );
      emitRequestComplete(options, {
        action: "reject",
        stage: "store",
        status: 503,
        method,
        matchedGrantIds: [],
        errorCode: "scb_store_error",
        durationMs: Math.max(0, nowFn() - startedAtMs),
      });
      return;
    }
    if (!evaluated.ok) {
      req.resume();
      const bodyKind = bodyReader.getState().kind;
      sendNodeJsonError(
        res,
        evaluated.status,
        evaluated.error,
        evaluated.message,
        bodyKind === "exceeded" || bodyKind === "failed",
      );
      emitRequestComplete(options, {
        action: "reject",
        stage: evaluated.stage,
        status: evaluated.status,
        method,
        ...(evaluated.host !== undefined ? { host: evaluated.host } : {}),
        ...(evaluated.port !== undefined ? { port: evaluated.port } : {}),
        ...(evaluated.sessionKey !== undefined
          ? { sessionKey: evaluated.sessionKey }
          : {}),
        matchedGrantIds: evaluated.matchedGrantIds,
        errorCode: evaluated.error,
        durationMs: Math.max(0, nowFn() - startedAtMs),
      });
      return;
    }

    const bodyState = bodyReader.getState();
    const upstreamBody: Readable =
      bodyState.kind === "buffered"
        ? Readable.from([Buffer.from(bodyState.data)])
        : req;

    try {
      const upstream = await transport({
        method,
        host: evaluated.host,
        port: evaluated.port,
        path: evaluated.path,
        headers: evaluated.headers,
        body: upstreamBody,
      });

      const outHeaderDict: Record<string, string | string[]> = {};
      for (const [name, value] of upstream.headers) {
        const lower = name.toLowerCase();
        const existing = Object.prototype.hasOwnProperty.call(outHeaderDict, lower)
          ? outHeaderDict[lower]
          : undefined;
        if (existing === undefined) {
          outHeaderDict[lower] = value;
        } else if (Array.isArray(existing)) {
          existing.push(value);
        } else {
          outHeaderDict[lower] = [existing, value];
        }
      }
      res.writeHead(upstream.status, outHeaderDict);
      emitRequestComplete(options, {
        action: "forward",
        stage: "upstream",
        status: upstream.status,
        method,
        host: evaluated.host,
        port: evaluated.port,
        sessionKey: evaluated.sessionKey,
        matchedGrantIds: evaluated.matchedGrantIds,
        durationMs: Math.max(0, nowFn() - startedAtMs),
      });
      upstream.body.on("error", () => {
        if (!res.destroyed) {
          res.destroy();
        }
      });
      res.on("close", () => {
        if (!upstream.body.destroyed && !upstream.body.readableEnded) {
          upstream.body.destroy();
        }
      });
      upstream.body.pipe(res);
    } catch (err) {
      req.resume();
      if (err instanceof UpstreamSsrfBlockedError) {
        sendNodeJsonError(res, 403, "scb_upstream_blocked");
        emitRequestComplete(options, {
          action: "reject",
          stage: "upstream",
          status: 403,
          method,
          host: evaluated.host,
          port: evaluated.port,
          sessionKey: evaluated.sessionKey,
          matchedGrantIds: evaluated.matchedGrantIds,
          errorCode: "scb_upstream_blocked",
          durationMs: Math.max(0, nowFn() - startedAtMs),
        });
        return;
      }
      sendNodeJsonError(res, 502, "scb_upstream_failed");
      emitRequestComplete(options, {
        action: "reject",
        stage: "upstream",
        status: 502,
        method,
        host: evaluated.host,
        port: evaluated.port,
        sessionKey: evaluated.sessionKey,
        matchedGrantIds: evaluated.matchedGrantIds,
        errorCode: "scb_upstream_failed",
        durationMs: Math.max(0, nowFn() - startedAtMs),
      });
    }
  };
}

/**
 * Opt-in Web Fetch `(Request) => Promise<Response>` adapter for Next.js App
 * Router route handlers and Web Standard Vercel Functions (RFC 0002).
 *
 * Reads `Vercel-Forwarded-Path` directly before constructing any URL so
 * `SCB-16` raw-path canonicalization holds cleanly. Note that Web Fetch
 * `Headers` joins duplicate custom headers prior to handler invocation
 * (`SCB-12` on custom headers; duplicate `Authorization` headers are rejected
 * with `400` at Vercel's edge router per Probe #3).
 */
export function createVercelSandboxFetchHandler(
  options: VercelSandboxFetchHandlerOptions,
): VercelSandboxFetchHandler {
  const verifier = resolveVerifier(options);
  const upstreamFetch = options.upstreamFetch ?? fetch;

  return async (req: Request): Promise<Response> => {
    const nowFn = options.nowMs ?? Date.now;
    const startedAtMs = nowFn();
    const rawPairs: ScbRawHeader[] = [];
    req.headers.forEach((value, name) => {
      rawPairs.push([name, value]);
    });

    const bodyReader = createFetchBodyReader(req);

    let evaluated: CoreEvaluationStepResult;
    try {
      evaluated = await evaluateForwardedRequest(
        req.method,
        rawPairs,
        verifier,
        options,
        bodyReader,
      );
    } catch {
      emitRequestComplete(options, {
        action: "reject",
        stage: "store",
        status: 503,
        method: req.method,
        matchedGrantIds: [],
        errorCode: "scb_store_error",
        durationMs: Math.max(0, nowFn() - startedAtMs),
      });
      return new Response(JSON.stringify({ error: "scb_store_error" }), {
        status: 503,
        headers: {
          "content-type": "application/json",
          "cache-control": "private, no-store",
        },
      });
    }
    if (!evaluated.ok) {
      emitRequestComplete(options, {
        action: "reject",
        stage: evaluated.stage,
        status: evaluated.status,
        method: req.method,
        ...(evaluated.host !== undefined ? { host: evaluated.host } : {}),
        ...(evaluated.port !== undefined ? { port: evaluated.port } : {}),
        ...(evaluated.sessionKey !== undefined
          ? { sessionKey: evaluated.sessionKey }
          : {}),
        matchedGrantIds: evaluated.matchedGrantIds,
        errorCode: evaluated.error,
        durationMs: Math.max(0, nowFn() - startedAtMs),
      });
      const bodyPayload =
        evaluated.message !== undefined
          ? { error: evaluated.error, message: evaluated.message }
          : { error: evaluated.error };
      return new Response(JSON.stringify(bodyPayload), {
        status: evaluated.status,
        headers: {
          "content-type": "application/json",
          "cache-control": "private, no-store",
        },
      });
    }

    const scrubbed = scrubOutboundHeaders(
      evaluated.headers,
      evaluated.host,
      evaluated.port,
    );
    const outHeaders = new Headers();
    for (const [name, value] of scrubbed) {
      if (name.toLowerCase() === "host") {
        continue;
      }
      outHeaders.append(name, value);
    }

    const authority =
      evaluated.port === 443
        ? evaluated.host
        : `${evaluated.host}:${evaluated.port}`;
    const upstreamUrl = `https://${authority}${evaluated.path}`;
    const methodUpper = req.method.toUpperCase();
    const bodyState = bodyReader.getState();
    const hasBody =
      methodUpper !== "GET" &&
      methodUpper !== "HEAD" &&
      (bodyState.kind === "buffered"
        ? bodyState.data.byteLength > 0
        : req.body !== null);

    try {
      const init: RequestInit & { duplex?: "half" } = {
        method: req.method,
        headers: outHeaders,
        redirect: "manual",
        ...(hasBody
          ? bodyState.kind === "buffered"
            ? { body: bodyState.data }
            : { body: req.body, duplex: "half" }
          : {}),
      };
      const upstreamRes = await upstreamFetch(upstreamUrl, init);
      const respHeaders = new Headers(upstreamRes.headers);
      // Fetch transparently decompresses upstream response streams (gzip/br/deflate/zstd),
      // so retaining original Content-Encoding / Content-Length breaks downstream decoding.
      if (respHeaders.has("content-encoding")) {
        respHeaders.delete("content-encoding");
        respHeaders.delete("content-length");
      }
      respHeaders.delete("transfer-encoding");
      respHeaders.delete("connection");
      emitRequestComplete(options, {
        action: "forward",
        stage: "upstream",
        status: upstreamRes.status,
        method: req.method,
        host: evaluated.host,
        port: evaluated.port,
        sessionKey: evaluated.sessionKey,
        matchedGrantIds: evaluated.matchedGrantIds,
        durationMs: Math.max(0, nowFn() - startedAtMs),
      });
      return new Response(upstreamRes.body, {
        status: upstreamRes.status,
        statusText: upstreamRes.statusText,
        headers: respHeaders,
      });
    } catch {
      emitRequestComplete(options, {
        action: "reject",
        stage: "upstream",
        status: 502,
        method: req.method,
        host: evaluated.host,
        port: evaluated.port,
        sessionKey: evaluated.sessionKey,
        matchedGrantIds: evaluated.matchedGrantIds,
        errorCode: "scb_upstream_failed",
        durationMs: Math.max(0, nowFn() - startedAtMs),
      });
      return new Response(JSON.stringify({ error: "scb_upstream_failed" }), {
        status: 502,
        headers: {
          "content-type": "application/json",
          "cache-control": "private, no-store",
        },
      });
    }
  };
}
