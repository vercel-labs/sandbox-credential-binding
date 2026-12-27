// Structural parity with @vercel/sandbox@5.1.0 NetworkPolicy types and
// RFC 0002 forwarded (`forwardURL`) compiler & binder contracts (zero runtime deps).

import type {
  ScbAdmissionErrorCode,
  ScbCapability,
  ScbGrant,
  ScbGrantSummary,
  ScbGuestFile,
  ScbSessionTombstone,
} from "@scb/core";

export type {
  ScbAdmissionErrorCode,
  ScbAuthorizationPlacement,
  ScbAwsSigv4Placement,
  ScbBasicPasswordPlacement,
  ScbBasicUsernamePlacement,
  ScbBindSessionOptions,
  ScbBinderFailure,
  ScbBinderMutationResult,
  ScbBindingEntry,
  ScbCapability,
  ScbCredentialDeclaration,
  ScbEndpointDeclaration,
  ScbFileTemplate,
  ScbGrant,
  ScbGrantMode,
  ScbGrantSummary,
  ScbGuestArtifacts,
  ScbGuestFile,
  ScbHeaderLikePlacement,
  ScbHeaderPlacement,
  ScbHttpRule,
  ScbInlineSecret,
  ScbPathTemplatePlacement,
  ScbPlacement,
  ScbPrepareOptions,
  ScbPrepareResult,
  ScbPreparedSession,
  ScbProfile,
  ScbQueryPlacement,
  ScbRawHeader,
  ScbRefSecret,
  ScbRefreshGrantOptions,
  ScbSecretDescriptor,
  ScbSessionBinder,
  ScbSessionKey,
  ScbSessionTombstone,
  ScbSubstrateKind,
  ValidateGrantBatchResult,
  ValidateGrantBatchSuccess,
  ValidateGrantFailure,
  ValidateGrantOptions,
  ValidateGrantResult,
  ValidateGrantSuccess,
} from "@scb/core";

export type NetworkTransformer = {
  headers?: Record<string, string>;
};

export type NetworkPolicyMatcher =
  | { exact?: string }
  | { startsWith?: string }
  | { regex?: string };

export type NetworkPolicyKeyValueMatcher = {
  key?: NetworkPolicyMatcher;
  value?: NetworkPolicyMatcher;
};

export type NetworkPolicyMatch = {
  path?: NetworkPolicyMatcher;
  method?: string[];
  queryString?: NetworkPolicyKeyValueMatcher[];
  headers?: NetworkPolicyKeyValueMatcher[];
};

export type NetworkPolicyResponse = {
  statusCode: number;
  headers?: Record<string, string>;
  body?: string;
  contentType?: string;
};

export type NetworkPolicyRule = {
  match?: NetworkPolicyMatch;
} & (
  | {
      transform: NetworkTransformer[];
      forwardURL?: never;
      response?: never;
    }
  | {
      forwardURL: string;
      transform?: never;
      response?: never;
    }
  | {
      response: NetworkPolicyResponse;
      transform?: never;
      forwardURL?: never;
    }
);

export type NetworkPolicyObject = {
  allow?: string[] | Record<string, NetworkPolicyRule[]>;
  subnets?: {
    allow?: string[];
    deny?: string[];
  };
};

export type NetworkPolicy = "allow-all" | "deny-all" | NetworkPolicyObject;

// Forwarded (`forwardURL`) compiler types (RFC 0002).

export type ForwardNoticeCode =
  | "forward_http1_alpn_only"
  | "proxy_host_wildcard_reachable";

export type ForwardNotice = {
  conformanceId: string;
  code: ForwardNoticeCode;
  severity: "warning";
  confidentiality: "preserved";
  grantIds: string[];
  message: string;
};

export type ForwardLowerOptions = {
  forwardURL: string;
  basePolicy?: NetworkPolicy;
  widenOuterPolicy?: boolean;
  allowNonExpiring?: boolean;
  /**
   * Capabilities advertised by the SCB proxy.
   * Defaults to `DEFAULT_EVALUATOR_CAPABILITIES` (`scb.core`, `scb.l7_rules`,
   * `scb.inject`, `scb.companion`, `scb.basic_username`, `scb.query`).
   */
  capabilities?: readonly ScbCapability[];
  /**
   * When false (default), fails closed if `basePolicy` explicitly allows the
   * proxy's own hostname for direct guest egress.
   */
  allowDirectProxyHost?: boolean;
  nowMs?: number;
};

export type ForwardLowerSuccess = {
  ok: true;
  forwardURL: string;
  networkPolicy: NetworkPolicy;
  guestEnv: Readonly<Record<string, string>>;
  guestFiles: readonly ScbGuestFile[];
  nextExpiryMs: number | null;
  degradations: ForwardNotice[];
  grants: readonly ScbGrantSummary[];
  forwardedHosts: string[];
};

export type ForwardLowerFailure = {
  ok: false;
  error: ScbAdmissionErrorCode;
  missing_capabilities: ScbCapability[];
  reasons: string[];
};

export type ForwardLowerResult = ForwardLowerSuccess | ForwardLowerFailure;

// Session store & forwarded ScbSessionBinder contracts (runtime-agnostic).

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

export type MaybePromise<T> = T | Promise<T>;

/**
 * Writable session grant store contract consumed by `createForwardedScbBinder`.
 * Implemented directly by `createInMemorySessionGrantStore()` (sync) and by
 * async KV / Redis / Postgres backing stores using `sealSessionState`.
 */
export interface ScbMutableSessionGrantStore extends ScbSessionGrantStore {
  putSessionGrants(
    key: ScbSandboxSessionKey,
    rawGrants: readonly unknown[],
    options?: {
      readonly allowNonExpiring?: boolean;
      readonly expectedSandboxName?: string;
    },
  ): MaybePromise<SessionMutationResult>;
  upsertSessionGrant(
    key: ScbSandboxSessionKey,
    rawGrant: unknown,
    options?: { readonly allowNonExpiring?: boolean },
  ): MaybePromise<SessionMutationResult>;
  revokeSessionGrant(
    key: ScbSandboxSessionKey,
    grantId: string,
  ): MaybePromise<boolean>;
  deleteSession(key: ScbSandboxSessionKey): MaybePromise<boolean>;
}

export type ForwardedNetworkConfig = {
  readonly forwardURL: string;
  readonly networkPolicy: NetworkPolicy;
  readonly degradations: readonly ForwardNotice[];
};

export type ForwardedScbBinderOptions = {
  readonly forwardURL: string;
  readonly grantStore: ScbMutableSessionGrantStore;
  /** Default Vercel team ID used when `session.teamId` is omitted on lifecycle calls. */
  readonly teamId?: string;
  /** Default Vercel project ID used when `session.projectId` is omitted on lifecycle calls. */
  readonly projectId?: string;
  readonly basePolicy?: NetworkPolicy;
  readonly widenOuterPolicy?: boolean;
  readonly allowDirectProxyHost?: boolean;
  readonly allowNonExpiring?: boolean;
  /**
   * Capabilities advertised by the backing SCB proxy.
   * Defaults to `DEFAULT_EVALUATOR_CAPABILITIES`.
   */
  readonly capabilities?: readonly ScbCapability[];
};
