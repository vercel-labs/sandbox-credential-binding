// Types for @scb/vercel-sandbox-adapter/proxy (RFC 0002).

import type { IncomingMessage, ServerResponse } from "node:http";
import type { Readable } from "node:stream";
import type {
  ScbCapability,
  ScbGrant,
  ScbRawHeader,
  ScbSessionTombstone,
} from "../../../scb-core/src/types.ts";

export type { ScbRawHeader, ScbSessionTombstone };

export type ScbSandboxSessionKey = {
  readonly teamId: string;
  readonly projectId: string;
  /** Ephemeral runtime session ID (`claims.sandbox_id`, `sandbox.currentSession().sessionId`). */
  readonly sessionId: string;
};

export type ScbSessionState = {
  readonly grants: readonly ScbGrant[];
  readonly tombstones?: readonly ScbSessionTombstone[];
  /**
   * Optional defense-in-depth assertion against `claims.sandbox_name`.
   * Session lookup always keys on `(teamId, projectId, sessionId)` alone.
   */
  readonly expectedSandboxName?: string;
};

export interface ScbSessionGrantStore {
  getSessionState(key: ScbSandboxSessionKey): Promise<ScbSessionState | null>;
}

export type SessionMutationResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly error: "scb_invalid_grant" | "scb_grant_conflict";
      readonly reasons: readonly string[];
    };

export interface InMemorySessionGrantStore extends ScbSessionGrantStore {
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

export type OidcVerifyResult =
  | { readonly ok: true; readonly claims: VerifiedSandboxOidcClaims }
  | { readonly ok: false; readonly reason: string };

export type SandboxOidcVerifier = {
  verify(token: string): Promise<OidcVerifyResult>;
};

export type OidcVerifierOptions = {
  readonly forwardURL: string;
  readonly allowedTeamIds: readonly string[];
  readonly allowedProjectIds?: readonly string[];
  /** Defaults to `"https://oidc.vercel.com"`. */
  readonly oidcIssuerBaseUrl?: string;
  /** Allowed clock skew in seconds for `exp`/`nbf` checks. Defaults to `5`. */
  readonly clockSkewSec?: number;
  /** JWKS cache TTL in milliseconds. Defaults to `300_000` (5 minutes). */
  readonly jwksCacheTtlMs?: number;
  /** Optional custom `fetch` implementation for JWKS retrieval (e.g. tests). */
  readonly jwksFetch?: typeof fetch;
  /** Optional clock provider in epoch milliseconds (defaults to `Date.now`). */
  readonly nowMs?: () => number;
};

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

export type VercelSandboxProxyCommonOptions = {
  readonly forwardURL: string;
  readonly allowedTeamIds: readonly string[];
  readonly allowedProjectIds?: readonly string[];
  readonly grantStore: ScbSessionGrantStore;
  /** Behavior when `grantStore.getSessionState` returns `null`. Defaults to `"deny"`. */
  readonly onUnknownSession?: UnknownSessionPolicy;
  /** Capabilities advertised by the evaluator. Defaults to `DEFAULT_EVALUATOR_CAPABILITIES`. */
  readonly capabilities?: readonly ScbCapability[];
  /** Optional pre-built OIDC verifier (overrides `oidcIssuerBaseUrl` / `jwksFetch`). */
  readonly oidcVerifier?: SandboxOidcVerifier;
  readonly oidcIssuerBaseUrl?: string;
  readonly clockSkewSec?: number;
  readonly jwksCacheTtlMs?: number;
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
