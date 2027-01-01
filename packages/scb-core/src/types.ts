// Canonical Sandbox Credential Binding (SCB) v0.1 data model and validation types.

export type ScbCapability =
  | "scb.core"
  | "scb.l7_rules"
  | "scb.inject"
  | "scb.companion"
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
  /**
   * When `true` on a `mode: "placeholder"` grant, this credential carries no
   * guest placeholder and attaches its declared `header` placement only on
   * requests where another placeholder credential in the same grant matched
   * (e.g. `x-vercel-ai-gateway-team`, `OpenAI-Organization`, `Stripe-Account`).
   */
  companion?: boolean;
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

export type ValidateGrantBatchSuccess = {
  ok: true;
  grants: ScbGrant[];
  required_capabilities: ScbCapability[];
};

export type ValidateGrantBatchResult =
  | ValidateGrantBatchSuccess
  | ValidateGrantFailure;

export type ScbHttpErrorCode =
  | "scb_authority_mismatch"
  | "scb_plaintext_refused"
  | "scb_malformed_path"
  | "scb_duplicate_slot"
  | "scb_placeholder_misbound"
  | "scb_endpoint_denied"
  | "scb_grant_expired"
  | "scb_grant_revoked"
  | "scb_grant_conflict";

export type ScbUpstreamErrorCode = "scb_upstream_failed";

export type ScbErrorCode =
  | ScbAdmissionErrorCode
  | ScbHttpErrorCode
  | ScbUpstreamErrorCode;

export type ValidateInPlaceRefreshOptions = {
  readonly tombstones?: readonly ScbSessionTombstone[];
};

export type ValidateInPlaceRefreshResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly error: "scb_grant_conflict";
      readonly reasons: string[];
    };

export type ValidateOwnerReplaceResult =
  | {
      readonly ok: true;
      readonly newlyTombstoned: ScbSessionTombstone[];
      readonly retireGrantIds: string[];
    }
  | {
      readonly ok: false;
      readonly error: "scb_grant_conflict";
      readonly reasons: string[];
    };

export type ScbRawHeader = readonly [name: string, value: string];

export type ScbSessionTombstone = {
  readonly grantId: string;
  readonly placeholders: readonly string[];
  /** `header` placements the grant declared; still inspected (§6.5 Step 2). */
  readonly headers?: readonly { readonly name: string; readonly prefix?: string }[];
  /** `query` params the grant declared; still inspected (§6.5 Step 2). */
  readonly queryParams?: readonly string[];
  readonly reason: "expired" | "revoked";
  readonly expiresAtMs?: number;
};

export type ScbEvalSessionState = {
  readonly grants: readonly ScbGrant[];
  readonly tombstones?: readonly ScbSessionTombstone[];
};

export type ScbHttpEvalRequest = {
  readonly method: string;
  readonly scheme: string;
  readonly host: string;
  /** Target transport port (defaults to 443 for https, 80 for http). */
  readonly port?: number;
  /** Optional TLS ClientHello SNI hostname for §6.2 authority reconciliation. */
  readonly sni?: string;
  /** Raw request-target path plus optional `?query` string before URL normalization. */
  readonly rawPath: string;
  readonly rawHeaders: readonly ScbRawHeader[];
};

export type ScbHttpEvalOptions = {
  readonly nowMs?: number;
  readonly capabilities?: readonly ScbCapability[];
};

export type ScbHttpEvalForwardDecision = {
  readonly action: "forward";
  readonly host: string;
  readonly port: number;
  readonly path: string;
  readonly headers: readonly ScbRawHeader[];
  readonly matchedGrantIds: readonly string[];
};

export type ScbHttpEvalRejectDecision = {
  readonly action: "reject";
  readonly status: 400 | 403;
  readonly error: ScbHttpErrorCode;
  readonly message: string;
};

export type ScbHttpEvalDecision =
  | ScbHttpEvalForwardDecision
  | ScbHttpEvalRejectDecision;
