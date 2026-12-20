// Structural parity with @vercel/sandbox@5.1.0 NetworkPolicy types (zero runtime deps).

import type {
  ScbAdmissionErrorCode,
  ScbCapability,
  ScbGrant,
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
  | "persistent_fork_secret_residency"
  | "forward_http1_alpn_only"
  | "proxy_host_wildcard_reachable";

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

// Tier 2 (`forwardURL`) and hybrid Tier 1 + Tier 2 compiler types (RFC 0002).

export type ForwardLowerOptions = {
  forwardURL: string;
  basePolicy?: NetworkPolicy;
  widenOuterPolicy?: boolean;
  allowNonExpiring?: boolean;
  /**
   * Capabilities advertised by the Tier 2 SCB proxy.
   * Defaults to `DEFAULT_EVALUATOR_CAPABILITIES` (`scb.core`, `scb.l7_rules`,
   * `scb.inject`, `scb.basic_username`, `scb.query`).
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
  guestEnv: Record<string, string>;
  guestFiles: LoweredGuestFile[];
  nextExpiryMs: number | null;
  degradations: LoweredDegradation[];
  grants: LoweredGrantSummary[];
  forwardedHosts: string[];
};

export type ForwardLowerFailure = {
  ok: false;
  error: ScbAdmissionErrorCode;
  missing_capabilities: ScbCapability[];
  reasons: string[];
};

export type ForwardLowerResult = ForwardLowerSuccess | ForwardLowerFailure;

export type HybridTierRoute = "tier1" | "tier2" | "auto";

export type HybridCompileOptions = {
  tier1?: Omit<LowerOptions, "basePolicy" | "widenOuterPolicy" | "allowNonExpiring" | "nowMs">;
  tier2: Omit<ForwardLowerOptions, "basePolicy" | "widenOuterPolicy" | "allowNonExpiring" | "nowMs">;
  basePolicy?: NetworkPolicy;
  widenOuterPolicy?: boolean;
  allowNonExpiring?: boolean;
  nowMs?: number;
  /**
   * Optional per-grant tier selector. Defaults to `"auto"`, which places a
   * grant on Tier 1 when `tier1` supports it within `maxTier1DegradationSeverity`
   * and routes everything else to Tier 2.
   */
  route?: (grant: ScbGrant) => HybridTierRoute;
  /**
   * Under `route: "auto"`, maximum allowed Tier 1 degradation severity before
   * falling back to Tier 2. Defaults to `"high"` (so unsupported Tier 1 grants
   * fall back to Tier 2; pass `"warning"` to route any grant with a `high`
   * Tier 1 degradation such as `SCB-7.4` or `SCB-08` to Tier 2 automatically).
   */
  maxTier1DegradationSeverity?: "warning" | "high";
};

export type HybridCompileSuccess = {
  ok: true;
  networkPolicy: NetworkPolicy;
  guestEnv: Record<string, string>;
  guestFiles: LoweredGuestFile[];
  nextExpiryMs: number | null;
  degradations: LoweredDegradation[];
  grants: LoweredGrantSummary[];
  tier1Grants: ScbGrant[];
  tier2Grants: ScbGrant[];
  forwardedHosts: string[];
};

export type HybridCompileFailure = {
  ok: false;
  error: ScbAdmissionErrorCode;
  missing_capabilities: ScbCapability[];
  reasons: string[];
};

export type HybridCompileResult = HybridCompileSuccess | HybridCompileFailure;
