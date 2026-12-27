// Types for @scb/vercel-sandbox-adapter/proxy (RFC 0002).

import type { IncomingMessage, ServerResponse } from "node:http";
import type { Readable } from "node:stream";
import type {
  ScbCapability,
  ScbGrantMode,
  ScbProfile,
  ScbRawHeader,
  ScbSessionTombstone,
} from "@scb/core";
import type {
  MaybePromise,
  ScbMutableSessionGrantStore,
  ScbSandboxSessionKey,
  ScbSessionGrantStore,
  ScbSessionState,
  SessionMutationResult,
} from "../types.ts";

export type {
  ScbMutableSessionGrantStore,
  ScbRawHeader,
  ScbSandboxSessionKey,
  ScbSessionGrantStore,
  ScbSessionState,
  ScbSessionTombstone,
  SessionMutationResult,
};

export interface InMemorySessionGrantStore extends ScbMutableSessionGrantStore {
  putSessionGrants(
    key: ScbSandboxSessionKey,
    rawGrants: readonly unknown[],
    options?: {
      readonly allowNonExpiring?: boolean;
      readonly expectedSandboxName?: string;
    },
  ): SessionMutationResult;
  upsertSessionGrant(
    key: ScbSandboxSessionKey,
    rawGrant: unknown,
    options?: { readonly allowNonExpiring?: boolean },
  ): SessionMutationResult;
  revokeSessionGrant(key: ScbSandboxSessionKey, grantId: string): boolean;
  deleteSession(key: ScbSandboxSessionKey): boolean;
  hasSession(key: ScbSandboxSessionKey): boolean;
}

export type SessionEncryptionKeyRing = {
  readonly activeKid: string;
  readonly keys: Readonly<Record<string, Uint8Array>>;
};

export type SessionEncryptionKeyInput = Uint8Array | SessionEncryptionKeyRing;

export type VerifiedSandboxOidcClaims = {
  readonly iss: string;
  readonly aud: string;
  readonly sub?: string;
  readonly team_id: string;
  readonly project_id: string;
  readonly sandbox_id: string;
  readonly sandbox_name?: string;
  readonly workload_type: "sandbox";
  readonly iat?: number;
  readonly exp: number;
  readonly nbf?: number;
};

export type OidcVerifyErrorCode =
  | "oidc_unauthorized"
  | "session_unauthorized";

export type OidcVerifyResult =
  | { readonly ok: true; readonly claims: VerifiedSandboxOidcClaims }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly code?: OidcVerifyErrorCode;
    };

export type SandboxOidcVerifyOptions = {
  /**
   * Optional per-call pre-JWKS authorization gate (e.g. checking `grantStore`
   * membership before fetching team JWKS in multi-tenant mode).
   */
  readonly authorizeSession?: (
    unverified: ScbSandboxSessionKey,
  ) => MaybePromise<boolean>;
};

export type SandboxOidcVerifier = {
  verify(
    token: string,
    options?: SandboxOidcVerifyOptions,
  ): Promise<OidcVerifyResult>;
};

export type OidcVerifierOptions = {
  readonly forwardURL: string;
  /**
   * Static allowlist of Vercel team IDs permitted to trigger JWKS retrieval.
   * Required unless `authorizeSession` or `allowPerCallAuthorization: true` is configured.
   */
  readonly allowedTeamIds?: readonly string[];
  readonly allowedProjectIds?: readonly string[];
  /**
   * Pre-JWKS authorization gate invoked after JWT structure, issuer, audience,
   * workload type, and timestamp checks pass, and before fetching team JWKS.
   */
  readonly authorizeSession?: (
    unverified: ScbSandboxSessionKey,
  ) => MaybePromise<boolean>;
  /**
   * Opt-in allowing callers (such as `handler.ts` in `tenantMode: "grant-store"`)
   * to supply `authorizeSession` per `verify()` call. When `true` without
   * `allowedTeamIds` or a default `authorizeSession`, `verify()` fails closed
   * unless `options.authorizeSession` is passed on that call.
   */
  readonly allowPerCallAuthorization?: boolean;
  /** Defaults to `"https://oidc.vercel.com"`. */
  readonly oidcIssuerBaseUrl?: string;
  /** Allowed clock skew in seconds for `exp`/`nbf` checks. Defaults to `5`. */
  readonly clockSkewSec?: number;
  /** JWKS cache TTL in milliseconds. Defaults to `300_000` (5 minutes). */
  readonly jwksCacheTtlMs?: number;
  /** Maximum number of teams retained in the LRU JWKS cache. Defaults to `512`. */
  readonly maxJwksCacheEntries?: number;
  /** Optional custom `fetch` implementation for JWKS retrieval (e.g. tests). */
  readonly jwksFetch?: typeof fetch;
  /** Optional clock provider in epoch milliseconds (defaults to `Date.now`). */
  readonly nowMs?: () => number;
};

export type VercelSandboxTenantMode = "allowlist" | "grant-store";

export type ScbProxyRequestStage =
  | "envelope"
  | "oidc"
  | "session"
  | "evaluate"
  | "policy"
  | "upstream"
  | "store";

/**
 * Secret-free request completion summary aligned with SCB v0.1 §8.2(1).
 * Never contains raw credentials, substituted headers, paths, or query values.
 */
export type ScbProxyRequestSummary = {
  readonly action: "forward" | "reject";
  readonly stage: ScbProxyRequestStage;
  readonly status: number;
  readonly method: string;
  readonly host?: string;
  readonly port?: number;
  readonly sessionKey?: ScbSandboxSessionKey;
  readonly matchedGrantIds: readonly string[];
  readonly errorCode?: string;
  readonly durationMs: number;
};

export type ProxyRequestCompleteHook = (
  summary: ScbProxyRequestSummary,
) => void;

export type UpstreamNodeRequest = {
  readonly method: string;
  readonly host: string;
  readonly port: number;
  readonly path: string;
  readonly headers: readonly ScbRawHeader[];
  readonly body: Readable;
};

export type UpstreamNodeResponse = {
  readonly status: number;
  readonly headers: readonly ScbRawHeader[];
  readonly body: Readable;
};

export type UpstreamNodeTransport = (
  request: UpstreamNodeRequest,
) => Promise<UpstreamNodeResponse>;

export type UnknownSessionPolicy = "deny" | "passthrough";

export type ScbMatchedGrantMetadata = {
  readonly grantId: string;
  readonly profileId: string;
  readonly mode: ScbGrantMode;
  readonly expiresAt: string | null;
  readonly profile: ScbProfile;
  /** Any `x-*` extension fields carried on the matched grant (never includes `bindings` or secret bytes). */
  readonly extensions: Readonly<Record<`x-${string}`, unknown>>;
};

export type AuthorizeMatchedRequestContext = {
  readonly method: string;
  readonly host: string;
  readonly port: number;
  /** Strictly canonicalized RFC 3986 path (excluding query string). */
  readonly canonicalPath: string;
  /** Guest request-target path plus optional `?query` prior to credential substitution. */
  readonly rawPath: string;
  /** Guest query string without leading `?`, or `null` when absent (prior to credential substitution). */
  readonly rawQuery: string | null;
  /** Guest request headers prior to credential substitution (never contains substituted secrets). */
  readonly headers: readonly ScbRawHeader[];
  readonly session: ScbSandboxSessionKey;
  readonly claims: VerifiedSandboxOidcClaims;
  readonly matchedGrantIds: readonly string[];
  readonly matchedGrants: readonly ScbMatchedGrantMetadata[];
  /**
   * Opt-in bounded reader for the raw request body. When never called, the
   * request body continues streaming directly to upstream without buffering.
   * Returns `null` if the body exceeds `maxBytes` (default `1_048_576` bytes).
   */
  readonly readBody: (maxBytes?: number) => Promise<Uint8Array | null>;
};

export type AuthorizeMatchedRequestDecision =
  | { readonly allow: true }
  | {
      readonly allow: false;
      readonly status?: number;
      readonly code?: string;
      readonly message?: string;
    };

export type AuthorizeMatchedRequestHook = (
  ctx: AuthorizeMatchedRequestContext,
) => MaybePromise<AuthorizeMatchedRequestDecision>;

export type VercelSandboxProxyCommonOptions = {
  readonly forwardURL: string;
  /**
   * Tenant admission mode for OIDC JWKS verification:
   * - `"allowlist"` (default): requires a non-empty `allowedTeamIds` allowlist.
   * - `"grant-store"`: multi-tenant mode that requires an active `(teamId, projectId, sessionId)`
   *   entry in `grantStore` before fetching team JWKS (requires `onUnknownSession: "deny"`).
   */
  readonly tenantMode?: VercelSandboxTenantMode;
  readonly allowedTeamIds?: readonly string[];
  readonly allowedProjectIds?: readonly string[];
  readonly grantStore: ScbSessionGrantStore;
  /** Behavior when `grantStore.getSessionState` returns `null`. Defaults to `"deny"`. */
  readonly onUnknownSession?: UnknownSessionPolicy;
  /** Capabilities advertised by the evaluator. Defaults to `DEFAULT_EVALUATOR_CAPABILITIES`. */
  readonly capabilities?: readonly ScbCapability[];
  /**
   * Optional provider-agnostic L7 policy hook invoked after OIDC verification
   * and SCB grant evaluation whenever at least one grant matches the request
   * (`matchedGrantIds.length > 0`), before forwarding upstream.
   */
  readonly authorizeMatchedRequest?: AuthorizeMatchedRequestHook;
  /**
   * Optional secret-free telemetry hook invoked on every handled request
   * (forward or reject) with stage, HTTP status, matched grant IDs, and error code.
   */
  readonly onRequestComplete?: ProxyRequestCompleteHook;
  /** Optional pre-built OIDC verifier (overrides `oidcIssuerBaseUrl` / `jwksFetch`). */
  readonly oidcVerifier?: SandboxOidcVerifier;
  readonly oidcIssuerBaseUrl?: string;
  readonly clockSkewSec?: number;
  readonly jwksCacheTtlMs?: number;
  readonly maxJwksCacheEntries?: number;
  readonly jwksFetch?: typeof fetch;
  readonly nowMs?: () => number;
};

export type VercelSandboxNodeHandlerOptions = VercelSandboxProxyCommonOptions & {
  /**
   * Host patterns explicitly permitted to resolve to private/loopback IPs
   * (e.g. corporate internal APIs or local test upstreams). Empty by default.
   */
  readonly allowPrivateUpstreamHosts?: readonly string[];
  /** Optional upstream request timeout in ms (default `30_000`). */
  readonly upstreamTimeoutMs?: number;
  /** Optional custom Node upstream transport (overrides built-in DNS-pinned HTTPS client). */
  readonly upstreamTransport?: UpstreamNodeTransport;
};

export type VercelSandboxFetchHandlerOptions = VercelSandboxProxyCommonOptions & {
  /** Optional custom `fetch` implementation for upstream requests. */
  readonly upstreamFetch?: typeof fetch;
};

export type VercelSandboxNodeHandler = (
  req: IncomingMessage,
  res: ServerResponse,
) => Promise<void>;

export type VercelSandboxFetchHandler = (req: Request) => Promise<Response>;
