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
  | { transform: NetworkTransformer[] }
  | { forwardURL: string }
  | { response: NetworkPolicyResponse }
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

// Validation and lowering types.

export type ValidateGrantOptions = {
  allowNonExpiring?: boolean;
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

export type LowerTarget =
  | "vercel-sandbox-v5"
  | "vercel-sandbox-v2"
  | "transform-only";

export type PlaceholderStrategy =
  | "fail-closed"
  | "match-headers"
  | "ambient";

export type MintPlaceholderContext = {
  grantId: string;
  credentialId: string;
};

export type LowerOptions = {
  target?: LowerTarget;
  placeholderStrategy?: PlaceholderStrategy;
  basePolicy?: NetworkPolicy;
  widenOuterPolicy?: boolean;
  allowNonExpiring?: boolean;
  nowMs?: number;
  mintPlaceholder?: (prefix: string, context: MintPlaceholderContext) => string;
  emitMisboundDenyRules?: boolean;
};

export type LoweredGuestFile = {
  path: string;
  content: string;
  mode: number;
  grantId: string;
  credentialId: string;
};

export type LoweredGrantTimer = {
  grantId: string;
  expiresAt: string;
  expiresAtMs: number;
  ttlMs: number;
  expired: boolean;
};

export type LoweredDegradation = {
  conformanceId: string;
  code: string;
  severity: "warning" | "high";
  grantIds: string[];
  message: string;
};

export type LoweredGrantSummary = {
  grantId: string;
  profileId: string;
  mode: ScbGrantMode;
  hosts: string[];
  expiresAt: string | null;
  expired: boolean;
};

export type LowerSuccess = {
  ok: true;
  target: LowerTarget;
  placeholderStrategy: PlaceholderStrategy;
  networkPolicy: NetworkPolicy;
  guestEnv: Record<string, string>;
  guestFiles: LoweredGuestFile[];
  timers: LoweredGrantTimer[];
  degradations: LoweredDegradation[];
  grants: LoweredGrantSummary[];
};

export type LowerFailure = {
  ok: false;
  target: LowerTarget;
  placeholderStrategy: PlaceholderStrategy;
  error: ScbAdmissionErrorCode;
  missing_capabilities: ScbCapability[];
  reasons: string[];
};

export type LowerResult = LowerSuccess | LowerFailure;
