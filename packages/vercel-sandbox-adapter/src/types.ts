// Structural parity with @vercel/sandbox@5.1.0 NetworkPolicy types (zero runtime deps).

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

// SCB v0.1 data model types.

export type ScbCapability =
  | "scb.core"
  | "scb.l7_rules"
  | "scb.inject"
  | "scb.basic_username"
  | "scb.query"
  | "scb.path_template"
  | "scb.aws_sigv4";

export type ScbAdmissionErrorCode =
  | "scb_invalid_grant"
  | "scb_unsupported"
  | "scb_grant_conflict";

export type ScbFileTemplate = {
  path: string;
  content: string;
  mode?: number;
  [extension: `x-${string}`]: unknown;
};

export type ScbAuthorizationPlacement = {
  kind: "authorization";
  scheme: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbBasicPasswordPlacement = {
  kind: "authorization_basic_password";
  [extension: `x-${string}`]: unknown;
};

export type ScbHeaderPlacement = {
  kind: "header";
  name: string;
  prefix?: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbBasicUsernamePlacement = {
  kind: "authorization_basic_username";
  [extension: `x-${string}`]: unknown;
};

export type ScbQueryPlacement = {
  kind: "query";
  param: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbPathTemplatePlacement = {
  kind: "path_template";
  pattern: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbAwsSigv4Placement = {
  kind: "aws_sigv4";
  service: string;
  region: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbPlacement =
  | ScbAuthorizationPlacement
  | ScbBasicPasswordPlacement
  | ScbHeaderPlacement
  | ScbBasicUsernamePlacement
  | ScbQueryPlacement
  | ScbPathTemplatePlacement
  | ScbAwsSigv4Placement;

export type ScbHeaderLikePlacement =
  | ScbAuthorizationPlacement
  | ScbHeaderPlacement;

export type ScbCredentialDeclaration = {
  id: string;
  env?: string[];
  placeholder_prefix?: string;
  files?: ScbFileTemplate[];
  placements: ScbPlacement[];
  required?: boolean;
  [extension: `x-${string}`]: unknown;
};

export type ScbHttpRule = {
  action?: "allow" | "deny";
  methods?: string[];
  paths?: string[];
  [extension: `x-${string}`]: unknown;
};

export type ScbEndpointDeclaration = {
  host: string;
  port?: number;
  credentials?: string[];
  rules?: ScbHttpRule[];
  [extension: `x-${string}`]: unknown;
};

export type ScbProfile = {
  spec_version: "0.1";
  id: string;
  display_name?: string;
  description?: string;
  credentials: ScbCredentialDeclaration[];
  endpoints: ScbEndpointDeclaration[];
  [extension: `x-${string}`]: unknown;
};

export type ScbInlineSecret = {
  kind: "inline";
  value: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbRefSecret = {
  kind: "ref";
  uri: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbSecretDescriptor = ScbInlineSecret | ScbRefSecret;

export type ScbBindingEntry = {
  placeholder?: string;
  secret: ScbSecretDescriptor;
  [extension: `x-${string}`]: unknown;
};

export type ScbGrantMode = "placeholder" | "inject";

export type ScbGrant = {
  spec_version: "0.1";
  grant_id: string;
  profile: ScbProfile;
  mode?: ScbGrantMode;
  expires_at: string | null;
  bindings: Record<string, ScbBindingEntry>;
  [extension: `x-${string}`]: unknown;
};

// Validation and lowering types (targets @vercel/sandbox@5.1.0 exclusively).

export type ValidateGrantOptions = {
  allowNonExpiring?: boolean;
  /** Defaults to `true` per SCB §4.4.2 (Resolved Proxy Grant). Pass `false` for pre-minted grants. */
  requirePlaceholders?: boolean;
};

export type ValidateGrantSuccess = {
  ok: true;
  grant: ScbGrant;
  required_capabilities: ScbCapability[];
};

export type ValidateGrantFailure = {
  ok: false;
  error: "scb_invalid_grant" | "scb_grant_conflict";
  reasons: string[];
};

export type ValidateGrantResult = ValidateGrantSuccess | ValidateGrantFailure;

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
  | "plaintext_http_unverified"
  | "sni_host_reconciliation_unverified"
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
