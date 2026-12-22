// Runtime-agnostic SCB v0.1 session binder contract and secret-free guest
// artifact renderer shared across native (embedded MITM) and forwarded
// (hosted egress proxy) sandbox substrates.

import type {
  ScbAdmissionErrorCode,
  ScbCapability,
  ScbGrant,
  ScbGrantMode,
} from "./types.ts";

const DEFAULT_GUEST_FILE_MODE = 0o600;

function asciiCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export type ScbSubstrateKind = "native" | "forwarded";

/**
 * Runtime-agnostic session key passed to `ScbSessionBinder` lifecycle calls.
 * - Native local runtimes identify a sandbox session by `sessionId`.
 * - Hosted cloud substrates scope sessions by `(teamId, projectId, sessionId)`,
 *   which may be supplied per-call or defaulted on the binder at startup.
 */
export type ScbSessionKey = {
  readonly sessionId: string;
  readonly teamId?: string;
  readonly projectId?: string;
};

export type ScbGuestFile = {
  readonly path: string;
  readonly content: string;
  readonly mode: number;
  readonly grantId: string;
  readonly credentialId: string;
};

export type ScbGrantSummary = {
  readonly grantId: string;
  readonly profileId: string;
  readonly mode: ScbGrantMode;
  readonly hosts: readonly string[];
  readonly expiresAt: string | null;
  readonly expiresAtMs: number | null;
  readonly ttlMs: number | null;
  readonly expired: boolean;
};

export type ScbGuestArtifacts = {
  readonly guestEnv: Readonly<Record<string, string>>;
  readonly guestFiles: readonly ScbGuestFile[];
  readonly grants: readonly ScbGrantSummary[];
  readonly hosts: readonly string[];
  readonly nextExpiryMs: number | null;
};

export type ScbPrepareOptions = {
  readonly allowNonExpiring?: boolean;
  readonly nowMs?: number;
};

export type ScbPreparedSession<TNetworkConfig = undefined> = ScbGuestArtifacts & {
  readonly ok: true;
  readonly substrate: ScbSubstrateKind;
  readonly networkConfig: TNetworkConfig;
};

export type ScbBinderFailure = {
  readonly ok: false;
  readonly error: ScbAdmissionErrorCode;
  readonly missing_capabilities: readonly ScbCapability[];
  readonly reasons: readonly string[];
};

export type ScbPrepareResult<TNetworkConfig = undefined> =
  | ScbPreparedSession<TNetworkConfig>
  | ScbBinderFailure;

export type ScbBindSessionOptions = {
  readonly allowNonExpiring?: boolean;
  /** Optional defense-in-depth assertion for substrates carrying a durable sandbox name. */
  readonly expectedSandboxName?: string;
};

export type ScbRefreshGrantOptions = {
  readonly allowNonExpiring?: boolean;
};

export type ScbBinderMutationResult = { readonly ok: true } | ScbBinderFailure;

/**
 * Runtime-agnostic session binder contract implemented by both:
 * - `"native"` substrates (embedded MITM egress proxy inside a local sandbox runtime), and
 * - `"forwarded"` substrates (hosted egress forwarding such as Vercel Sandbox `forwardURL` + `/api/scb-proxy`).
 *
 * Applications configure a single `ScbSessionBinder` at startup and share
 * identical grant preparation and lifecycle call sites across dev and prod.
 */
export interface ScbSessionBinder<TNetworkConfig = unknown> {
  readonly substrate: ScbSubstrateKind;
  readonly capabilities: readonly ScbCapability[];

  /**
   * Validates grants against this substrate's capabilities and renders
   * secret-free guest artifacts (`guestEnv`, `guestFiles`, `hosts`,
   * `nextExpiryMs`) plus any substrate-specific sandbox network configuration.
   * Pure with respect to active session state; safe to call before the sandbox
   * session ID exists.
   */
  prepare(
    grants: readonly ScbGrant[],
    options?: ScbPrepareOptions,
  ): Promise<ScbPrepareResult<TNetworkConfig>>;

  /**
   * Authenticated Owner Replace (§7.2): binds initial grants to a running
   * session or atomically replaces its active grant set while retaining
   * permanent placeholder tombstones and enforcing refresh monotonicity.
   */
  replaceGrants(
    session: ScbSessionKey,
    grants: readonly ScbGrant[],
    options?: ScbBindSessionOptions,
  ): Promise<ScbBinderMutationResult>;

  /**
   * Automated in-place refresh (§7.2) or single-grant upsert for an active
   * session, enforcing placeholder immutability, non-widening scope, and
   * no-resurrection of revoked grants.
   */
  refreshGrant(
    session: ScbSessionKey,
    grant: ScbGrant,
    options?: ScbRefreshGrantOptions,
  ): Promise<ScbBinderMutationResult>;

  /**
   * Explicit per-grant revocation (§7.3): removes the grant from the session
   * and records a permanent tombstone so subsequent requests presenting its
   * placeholder fail closed with `403 scb_grant_revoked`.
   */
  revokeGrant(session: ScbSessionKey, grantId: string): Promise<boolean>;

  /**
   * Tears down stored SCB grant state for a stopped or discarded session.
   */
  unbindSession(session: ScbSessionKey): Promise<boolean>;
}

/**
 * Pure, secret-free renderer of guest placeholder env vars, templated files,
 * host list, grant summaries, and earliest expiry timestamp from validated
 * SCB v0.1 grants. Never emits raw secret bytes.
 */
export function renderScbGuestArtifacts(
  grants: readonly ScbGrant[],
  nowMs: number = Date.now(),
): ScbGuestArtifacts {
  const sortedGrants = [...grants].sort((a, b) =>
    asciiCompare(a.grant_id, b.grant_id),
  );
  const envEntries: Array<[string, string]> = [];
  const guestFiles: ScbGuestFile[] = [];
  const summaries: ScbGrantSummary[] = [];
  const allHosts = new Set<string>();
  let nextExpiryMs: number | null = null;

  for (const grant of sortedGrants) {
    const mode: ScbGrantMode = grant.mode ?? "placeholder";
    const expiresAtMs =
      grant.expires_at === null ? null : Date.parse(grant.expires_at);
    const expired = expiresAtMs !== null && nowMs >= expiresAtMs;
    const ttlMs =
      expiresAtMs !== null ? Math.max(0, expiresAtMs - nowMs) : null;
    if (expiresAtMs !== null && !expired) {
      if (nextExpiryMs === null || expiresAtMs < nextExpiryMs) {
        nextExpiryMs = expiresAtMs;
      }
    }

    const hosts = [...new Set(grant.profile.endpoints.map((ep) => ep.host))].sort(
      asciiCompare,
    );
    for (const host of hosts) {
      allHosts.add(host);
    }

    summaries.push({
      grantId: grant.grant_id,
      profileId: grant.profile.id,
      mode,
      hosts,
      expiresAt: grant.expires_at,
      expiresAtMs,
      ttlMs,
      expired,
    });

    if (mode !== "placeholder") {
      continue;
    }

    for (const cred of grant.profile.credentials) {
      const binding = grant.bindings[cred.id];
      if (!binding || !binding.placeholder) {
        continue;
      }
      const placeholder = binding.placeholder;
      if (cred.env) {
        for (const envName of cred.env) {
          envEntries.push([envName, placeholder]);
        }
      }
      if (cred.files) {
        for (const file of cred.files) {
          guestFiles.push({
            path: file.path,
            content: file.content.replaceAll("{{placeholder}}", () => placeholder),
            mode: file.mode ?? DEFAULT_GUEST_FILE_MODE,
            grantId: grant.grant_id,
            credentialId: cred.id,
          });
        }
      }
    }
  }

  const guestEnv = Object.fromEntries(
    envEntries.sort((a, b) => asciiCompare(a[0], b[0])),
  );
  guestFiles.sort((a, b) => asciiCompare(a.path, b.path));

  return {
    guestEnv,
    guestFiles,
    grants: summaries,
    hosts: [...allHosts].sort(asciiCompare),
    nextExpiryMs,
  };
}
