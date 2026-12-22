// Production `forwarded` ScbSessionBinder implementation for Vercel Sandbox
// (`forwardURL` + session-scoped `/api/scb-proxy`, RFC 0002).

import {
  DEFAULT_EVALUATOR_CAPABILITIES,
  computeRequiredCapabilities,
  hostsOverlap,
  sortCapabilities,
  validateScbGrant,
} from "@scb/core";
import {
  lowerScbGrantsToForwardPolicy,
  validateForwardUrl,
} from "./forward.ts";
import { validateBasePolicyOption } from "./policy-compose.ts";
import type {
  ForwardedNetworkConfig,
  ForwardedScbBinderOptions,
  ScbBindSessionOptions,
  ScbBinderMutationResult,
  ScbCapability,
  ScbGrant,
  ScbPrepareOptions,
  ScbPrepareResult,
  ScbRefreshGrantOptions,
  ScbSandboxSessionKey,
  ScbSessionBinder,
  ScbSessionKey,
} from "./types.ts";

function resolveSandboxSessionKey(
  session: ScbSessionKey,
  defaultTeamId: string | undefined,
  defaultProjectId: string | undefined,
):
  | { readonly ok: true; readonly key: ScbSandboxSessionKey }
  | { readonly ok: false; readonly reason: string } {
  const sessionId = session?.sessionId;
  if (typeof sessionId !== "string" || sessionId.length === 0) {
    return { ok: false, reason: "session.sessionId must be a non-empty string" };
  }
  const teamId = session.teamId ?? defaultTeamId;
  if (typeof teamId !== "string" || teamId.length === 0) {
    return {
      ok: false,
      reason:
        "teamId is required for Vercel Sandbox sessions (pass session.teamId or configure default teamId on createForwardedScbBinder)",
    };
  }
  const projectId = session.projectId ?? defaultProjectId;
  if (typeof projectId !== "string" || projectId.length === 0) {
    return {
      ok: false,
      reason:
        "projectId is required for Vercel Sandbox sessions (pass session.projectId or configure default projectId on createForwardedScbBinder)",
    };
  }
  return { ok: true, key: { teamId, projectId, sessionId } };
}

/**
 * Creates a `forwarded` `ScbSessionBinder` backed by Vercel Sandbox
 * `forwardURL` policy compilation and a mutable `ScbSessionGrantStore`
 * (RFC 0002).
 *
 * Applications configure this binder once at startup for production and share
 * identical `prepare` / `replaceGrants` / `refreshGrant` / `revokeGrant` /
 * `unbindSession` call sites with a local `native` binder in development.
 */
export function createForwardedScbBinder(
  options: ForwardedScbBinderOptions,
): ScbSessionBinder<ForwardedNetworkConfig> {
  if (!options || typeof options !== "object") {
    throw new Error("createForwardedScbBinder requires an options object");
  }
  const urlCheck = validateForwardUrl(options.forwardURL);
  if (!urlCheck.ok) {
    throw new Error(`createForwardedScbBinder: ${urlCheck.reason}`);
  }
  const basePolicyCheck = validateBasePolicyOption(options.basePolicy);
  if (!basePolicyCheck.ok) {
    throw new Error(
      `createForwardedScbBinder: ${basePolicyCheck.reasons.join("; ")}`,
    );
  }
  if (!options.grantStore || typeof options.grantStore !== "object") {
    throw new Error("createForwardedScbBinder requires a grantStore");
  }

  const capabilities: readonly ScbCapability[] = Object.freeze([
    ...(options.capabilities ?? DEFAULT_EVALUATOR_CAPABILITIES),
  ]);
  const advertisedCaps = new Set<ScbCapability>(capabilities);
  const proxyHost = urlCheck.proxyHost;
  const forwardURL = urlCheck.normalizedUrl;
  const grantStore = options.grantStore;

  return {
    substrate: "forwarded",
    capabilities,

    async prepare(
      grants: readonly ScbGrant[],
      prepareOptions?: ScbPrepareOptions,
    ): Promise<ScbPrepareResult<ForwardedNetworkConfig>> {
      const compiled = lowerScbGrantsToForwardPolicy(grants, {
        forwardURL,
        basePolicy: options.basePolicy,
        widenOuterPolicy: options.widenOuterPolicy,
        allowDirectProxyHost: options.allowDirectProxyHost,
        allowNonExpiring:
          prepareOptions?.allowNonExpiring ?? options.allowNonExpiring,
        capabilities,
        nowMs: prepareOptions?.nowMs,
      });
      if (!compiled.ok) {
        return {
          ok: false,
          error: compiled.error,
          missing_capabilities: compiled.missing_capabilities,
          reasons: compiled.reasons,
        };
      }
      return {
        ok: true,
        substrate: "forwarded",
        guestEnv: compiled.guestEnv,
        guestFiles: compiled.guestFiles,
        grants: compiled.grants,
        hosts: compiled.forwardedHosts,
        nextExpiryMs: compiled.nextExpiryMs,
        networkConfig: {
          forwardURL: compiled.forwardURL,
          networkPolicy: compiled.networkPolicy,
          degradations: compiled.degradations,
        },
      };
    },

    async replaceGrants(
      session: ScbSessionKey,
      grants: readonly ScbGrant[],
      bindOptions?: ScbBindSessionOptions,
    ): Promise<ScbBinderMutationResult> {
      const resolvedKey = resolveSandboxSessionKey(
        session,
        options.teamId,
        options.projectId,
      );
      if (!resolvedKey.ok) {
        return {
          ok: false,
          error: "scb_invalid_grant",
          missing_capabilities: [],
          reasons: [resolvedKey.reason],
        };
      }

      const allowNonExpiring =
        bindOptions?.allowNonExpiring ?? options.allowNonExpiring ?? false;

      // Enforce full batch validation, capability admission, proxy-host loop
      // prevention, and outer policy invariants before mutating the store.
      const compiled = lowerScbGrantsToForwardPolicy(grants, {
        forwardURL,
        basePolicy: options.basePolicy,
        widenOuterPolicy: options.widenOuterPolicy,
        allowDirectProxyHost: options.allowDirectProxyHost,
        allowNonExpiring,
        capabilities,
      });
      if (!compiled.ok) {
        return {
          ok: false,
          error: compiled.error,
          missing_capabilities: compiled.missing_capabilities,
          reasons: compiled.reasons,
        };
      }

      const putRes = await grantStore.putSessionGrants(resolvedKey.key, grants, {
        allowNonExpiring,
        ...(bindOptions?.expectedSandboxName !== undefined
          ? { expectedSandboxName: bindOptions.expectedSandboxName }
          : {}),
      });
      if (!putRes.ok) {
        return {
          ok: false,
          error: putRes.error,
          missing_capabilities: [],
          reasons: putRes.reasons,
        };
      }
      return { ok: true };
    },

    async refreshGrant(
      session: ScbSessionKey,
      grant: ScbGrant,
      refreshOptions?: ScbRefreshGrantOptions,
    ): Promise<ScbBinderMutationResult> {
      const resolvedKey = resolveSandboxSessionKey(
        session,
        options.teamId,
        options.projectId,
      );
      if (!resolvedKey.ok) {
        return {
          ok: false,
          error: "scb_invalid_grant",
          missing_capabilities: [],
          reasons: [resolvedKey.reason],
        };
      }

      const allowNonExpiring =
        refreshOptions?.allowNonExpiring ?? options.allowNonExpiring ?? false;

      const validated = validateScbGrant(grant, {
        allowNonExpiring,
        requirePlaceholders: true,
      });
      if (!validated.ok) {
        return {
          ok: false,
          error: validated.error,
          missing_capabilities: [],
          reasons: validated.reasons,
        };
      }

      const missingCaps = computeRequiredCapabilities(validated.grant).filter(
        (cap) => !advertisedCaps.has(cap),
      );
      if (missingCaps.length > 0) {
        return {
          ok: false,
          error: "scb_unsupported",
          missing_capabilities: sortCapabilities(missingCaps),
          reasons: missingCaps.map(
            (cap) =>
              `grant "${validated.grant.grant_id}" requires capability "${cap}", which is not advertised by the configured SCB proxy`,
          ),
        };
      }

      for (const ep of validated.grant.profile.endpoints) {
        if (hostsOverlap(ep.host, proxyHost)) {
          return {
            ok: false,
            error: "scb_grant_conflict",
            missing_capabilities: [],
            reasons: [
              `bound grant host "${ep.host}" overlaps forwardURL proxy host "${proxyHost}", which would create a forwarding loop`,
            ],
          };
        }
      }

      const upsertRes = await grantStore.upsertSessionGrant(
        resolvedKey.key,
        validated.grant,
        { allowNonExpiring },
      );
      if (!upsertRes.ok) {
        return {
          ok: false,
          error: upsertRes.error,
          missing_capabilities: [],
          reasons: upsertRes.reasons,
        };
      }
      return { ok: true };
    },

    async revokeGrant(
      session: ScbSessionKey,
      grantId: string,
    ): Promise<boolean> {
      const resolvedKey = resolveSandboxSessionKey(
        session,
        options.teamId,
        options.projectId,
      );
      if (!resolvedKey.ok) {
        throw new Error(resolvedKey.reason);
      }
      return Boolean(
        await grantStore.revokeSessionGrant(resolvedKey.key, grantId),
      );
    },

    async unbindSession(session: ScbSessionKey): Promise<boolean> {
      const resolvedKey = resolveSandboxSessionKey(
        session,
        options.teamId,
        options.projectId,
      );
      if (!resolvedKey.ok) {
        throw new Error(resolvedKey.reason);
      }
      return Boolean(await grantStore.deleteSession(resolvedKey.key));
    },
  };
}
