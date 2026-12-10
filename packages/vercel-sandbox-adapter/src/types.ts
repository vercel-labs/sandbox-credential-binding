// Structural parity with @vercel/sandbox@5.1.0 NetworkPolicy types (zero runtime deps).

import type {
  ScbAdmissionErrorCode,
  ScbCapability,
  ScbGrantMode,
  ScbHeaderLikePlacement,
} from "../../scb-core/src/types.ts";

export type {
  ScbAdmissionErrorCode,
  ScbAuthorizationPlacement,
  ScbAwsSigv4Placement,
  ScbBasicPasswordPlacement,
  ScbBasicUsernamePlacement,
  ScbBindingEntry,
  ScbCapability,
  ScbCredentialDeclaration,
  ScbEndpointDeclaration,
  ScbFileTemplate,
  ScbGrant,
  ScbGrantMode,
  ScbHeaderLikePlacement,
  ScbHeaderPlacement,
  ScbHttpRule,
  ScbInlineSecret,
  ScbPathTemplatePlacement,
  ScbPlacement,
  ScbProfile,
  ScbQueryPlacement,
  ScbRefSecret,
  ScbSecretDescriptor,
  ValidateGrantBatchResult,
  ValidateGrantBatchSuccess,
  ValidateGrantFailure,
  ValidateGrantOptions,
  ValidateGrantResult,
  ValidateGrantSuccess,
} from "../../scb-core/src/types.ts";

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

// Lowering types (targets @vercel/sandbox@5.1.0 exclusively).

export type PlaceholderStrategy = "fail-closed" | "match-headers";

/**
 * Secret-free tombstone for emitting `403 scb_grant_expired` or
 * `403 scb_grant_revoked` rules on new connections after the host control
 * plane has zeroized the original secret (§7.3).
 */
export type LowerTombstone = {
  grantId: string;
  hosts: string[];
  placeholder: string;
  placements: ScbHeaderLikePlacement[];
  reason: "expired" | "revoked";
};

export type LowerOptions = {
  placeholderStrategy?: PlaceholderStrategy;
  basePolicy?: NetworkPolicy;
  widenOuterPolicy?: boolean;
  allowNonExpiring?: boolean;
  nowMs?: number;
  tombstones?: readonly LowerTombstone[];
};

export type LoweredGuestFile = {
  path: string;
  content: string;
  mode: number;
  grantId: string;
  credentialId: string;
};

export type LoweredDegradationCode =
  | "scheme_casing_normalized"
  | "cross_host_misbound_no_403"
  | "wrong_slot_misbound_no_403"
  | "plaintext_http_no_403"
  | "sni_host_non_scb_error"
  | "ttl_expiry_timer_based"
  | "revocation_policy_rewrite"
  | "rotation_policy_rewrite"
  | "duplicate_slot_no_400"
  | "raw_path_no_canonicalization"
  | "persistent_fork_secret_residency";

export type LoweredDegradation = {
  conformanceId: string;
  code: LoweredDegradationCode;
  severity: "warning" | "high";
  confidentiality: "preserved" | "degraded";
  grantIds: string[];
  message: string;
};

export type LoweredGrantSummary = {
  grantId: string;
  profileId: string;
  mode: ScbGrantMode;
  hosts: string[];
  expiresAt: string | null;
  expiresAtMs: number | null;
  ttlMs: number | null;
  expired: boolean;
};

export type LowerSuccess = {
  ok: true;
  placeholderStrategy: PlaceholderStrategy;
  networkPolicy: NetworkPolicy;
  guestEnv: Record<string, string>;
  guestFiles: LoweredGuestFile[];
  /** Earliest future grant expiry (ms since epoch) as a control-plane reconciliation hint, or null. */
  nextExpiryMs: number | null;
  degradations: LoweredDegradation[];
  grants: LoweredGrantSummary[];
};

export type LowerFailure = {
  ok: false;
  placeholderStrategy: PlaceholderStrategy | string;
  error: ScbAdmissionErrorCode;
  missing_capabilities: ScbCapability[];
  reasons: string[];
};

export type LowerResult = LowerSuccess | LowerFailure;
