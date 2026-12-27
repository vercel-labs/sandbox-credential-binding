import { hostsOverlap, isValidHostPattern, isValidPathGlob } from "./glob.ts";
import type {
  ScbBindingEntry,
  ScbCapability,
  ScbCredentialDeclaration,
  ScbEndpointDeclaration,
  ScbErrorCode,
  ScbGrant,
  ScbGrantMode,
  ScbHttpRule,
  ScbPlacement,
  ScbProfile,
  ValidateGrantBatchResult,
  ValidateGrantOptions,
  ValidateGrantResult,
} from "./types.ts";

export const DEFAULT_PLACEHOLDER_PREFIX = "scb_ph_v1_";

/**
 * Canonical SCB v0.1 error-code registry (§8.1).
 */
export const SCB_ERROR_CODES: readonly ScbErrorCode[] = [
  "scb_invalid_grant",
  "scb_unsupported",
  "scb_grant_conflict",
  "scb_authority_mismatch",
  "scb_malformed_path",
  "scb_duplicate_slot",
  "scb_plaintext_refused",
  "scb_grant_expired",
  "scb_grant_revoked",
  "scb_placeholder_misbound",
  "scb_endpoint_denied",
  "scb_upstream_failed",
];
const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const PROFILE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PLACEHOLDER_PREFIX_RE = /^[A-Za-z0-9_-]{1,32}$/;
const PLACEHOLDER_VALUE_RE = /^[A-Za-z0-9_-]{23,160}$/;
const HTTP_METHOD_RE = /^[A-Z0-9_-]+$/;
const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const HEADER_VALUE_UNSAFE_RE = /[^\x20-\x7e]/;
const CONTROL_BYTE_RE = /[\x00-\x1f\x7f]/;
const QUERY_PARAM_UNSAFE_RE = /[&=?#%\s\x00-\x1f\x7f]|[^\x21-\x7e]/;
const QUERY_PARAM_MAX_LENGTH = 128;
const AWS_SERVICE_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const AWS_REGION_RE = /^(?:\*|[a-z0-9][a-z0-9-]{0,63})$/;
const RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;

const FORBIDDEN_HEADER_NAMES = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
  "authorization",
  "proxy-authorization",
]);

const GRANT_KEYS = new Set([
  "spec_version",
  "grant_id",
  "profile",
  "mode",
  "expires_at",
  "bindings",
]);

const PROFILE_KEYS = new Set([
  "spec_version",
  "id",
  "display_name",
  "description",
  "credentials",
  "endpoints",
]);

const CREDENTIAL_KEYS = new Set([
  "id",
  "env",
  "placeholder_prefix",
  "files",
  "placements",
  "required",
  "companion",
]);

const FILE_KEYS = new Set(["path", "content", "mode"]);
const ENDPOINT_KEYS = new Set(["host", "port", "credentials", "rules"]);
const RULE_KEYS = new Set(["action", "methods", "paths"]);
const BINDING_KEYS = new Set(["placeholder", "secret"]);
const INLINE_SECRET_KEYS = new Set(["kind", "value"]);
const REF_SECRET_KEYS = new Set(["kind", "uri"]);

const PLACEMENT_KEYS: Record<ScbPlacement["kind"], Set<string>> = {
  authorization: new Set(["kind", "scheme"]),
  authorization_basic_password: new Set(["kind"]),
  header: new Set(["kind", "name", "prefix"]),
  authorization_basic_username: new Set(["kind"]),
  query: new Set(["kind", "param"]),
  path_template: new Set(["kind", "pattern"]),
  aws_sigv4: new Set(["kind", "service", "region"]),
};

const CAPABILITY_ORDER: ScbCapability[] = [
  "scb.core",
  "scb.l7_rules",
  "scb.inject",
  "scb.companion",
  "scb.basic_username",
  "scb.query",
  "scb.path_template",
  "scb.aws_sigv4",
];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  );
}

function checkUnknownKeys(
  obj: Record<string, unknown>,
  allowed: Set<string>,
  path: string,
  reasons: string[],
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key) && !key.startsWith("x-")) {
      reasons.push(`${path}: unknown non-extension key "${key}"`);
    }
  }
}

export function isValidRfc3339Timestamp(value: string): boolean {
  const match = RFC3339_RE.exec(value);
  if (!match) {
    return false;
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const offsetHour = match[8] !== undefined ? Number(match[8]) : 0;
  const offsetMinute = match[9] !== undefined ? Number(match[9]) : 0;

  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 60 ||
    offsetHour > 23 ||
    offsetMinute > 59
  ) {
    return false;
  }

  // Verify calendar date (reject e.g. 2026-02-31).
  const check = new Date(Date.UTC(year, month - 1, day));
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    return false;
  }

  return Number.isFinite(Date.parse(value));
}

function encodeBase64Url24(bytes: Uint8Array): string {
  // Encodes 24 bytes (192 bits, multiple of 3) into 32 unpadded base64url chars.
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    out += BASE64URL_ALPHABET[(b0 >> 2) & 0x3f] ?? "";
    out += BASE64URL_ALPHABET[((b0 & 0x03) << 4) | ((b1 >> 4) & 0x0f)] ?? "";
    out += BASE64URL_ALPHABET[((b1 & 0x0f) << 2) | ((b2 >> 6) & 0x03)] ?? "";
    out += BASE64URL_ALPHABET[b2 & 0x3f] ?? "";
  }
  return out;
}

/**
 * Mints a cryptographically random SCB v0.1 placeholder (192-bit base64url body)
 * for host-side grant admission (§5.1). Call this once during admission and persist
 * the minted placeholder across rotations, expiry re-lowering, and resume.
 */
export function mintScbPlaceholder(
  prefix: string = DEFAULT_PLACEHOLDER_PREFIX,
): string {
  if (typeof prefix !== "string" || !PLACEHOLDER_PREFIX_RE.test(prefix)) {
    throw new RangeError(
      "placeholder_prefix must match SCB placeholder-prefix grammar (1..32 ASCII alphanumeric/_/-)",
    );
  }
  const bytes = new Uint8Array(24);
  globalThis.crypto.getRandomValues(bytes);
  return `${prefix}${encodeBase64Url24(bytes)}`;
}

export function isValidPlaceholderValue(
  value: string,
  expectedPrefix?: string,
): boolean {
  if (!PLACEHOLDER_VALUE_RE.test(value)) {
    return false;
  }
  if (expectedPrefix !== undefined) {
    if (!value.startsWith(expectedPrefix)) {
      return false;
    }
    const bodyLen = value.length - expectedPrefix.length;
    return bodyLen >= 22 && bodyLen <= 128;
  }
  return true;
}

export function isValidGuestFilePath(filePath: string): boolean {
  if (typeof filePath !== "string" || filePath.length === 0) {
    return false;
  }
  if (CONTROL_BYTE_RE.test(filePath) || filePath.includes("\\")) {
    return false;
  }
  if (filePath.endsWith("/")) {
    return false;
  }
  const segments = filePath.split("/");
  if (segments.some((seg) => seg === ".." || seg === ".")) {
    return false;
  }
  return canonicalizeGuestFilePath(filePath).length > 0;
}

/**
 * Normalizes a validated guest file path for collision detection (collapsing
 * redundant `/` separators so `/root/.npmrc` and `/root///.npmrc` collide).
 */
export function canonicalizeGuestFilePath(filePath: string): string {
  const isAbsolute = filePath.startsWith("/");
  const parts = filePath.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  return isAbsolute ? `/${parts.join("/")}` : parts.join("/");
}

function canonicalPlacementKey(placement: ScbPlacement): string {
  switch (placement.kind) {
    case "authorization":
      return `authorization:${placement.scheme.toLowerCase()}`;
    case "authorization_basic_password":
      return "authorization_basic_password";
    case "authorization_basic_username":
      return "authorization_basic_username";
    case "header":
      return `header:${placement.name.toLowerCase()}:${placement.prefix ?? ""}`;
    case "query":
      return `query:${placement.param}`;
    case "path_template":
      return `path_template:${placement.pattern}`;
    case "aws_sigv4":
      return `aws_sigv4:${placement.service}:${placement.region}`;
  }
}

export function isHeaderBasedPlacement(placement: ScbPlacement): boolean {
  return (
    placement.kind === "authorization" ||
    placement.kind === "header" ||
    placement.kind === "authorization_basic_password" ||
    placement.kind === "authorization_basic_username"
  );
}

export function sortCapabilities(caps: Iterable<ScbCapability>): ScbCapability[] {
  const unique = new Set(caps);
  return CAPABILITY_ORDER.filter((cap) => unique.has(cap));
}

export function computeRequiredCapabilities(grant: ScbGrant): ScbCapability[] {
  const caps = new Set<ScbCapability>(["scb.core"]);
  if (grant.mode === "inject") {
    caps.add("scb.inject");
  }
  for (const endpoint of grant.profile.endpoints) {
    if (endpoint.rules && endpoint.rules.length > 0) {
      caps.add("scb.l7_rules");
    }
  }
  for (const cred of grant.profile.credentials) {
    if (cred.companion === true) {
      caps.add("scb.companion");
    }
    for (const placement of cred.placements) {
      switch (placement.kind) {
        case "authorization_basic_username":
          caps.add("scb.basic_username");
          break;
        case "query":
          caps.add("scb.query");
          break;
        case "path_template":
          caps.add("scb.path_template");
          break;
        case "aws_sigv4":
          caps.add("scb.aws_sigv4");
          break;
        case "authorization":
        case "authorization_basic_password":
        case "header":
          break;
      }
    }
  }
  return sortCapabilities(caps);
}

function validatePlacement(
  raw: unknown,
  path: string,
  reasons: string[],
): ScbPlacement | null {
  if (!isPlainObject(raw)) {
    reasons.push(`${path}: placement must be an object`);
    return null;
  }
  const kind = raw.kind;
  if (
    typeof kind !== "string" ||
    !Object.prototype.hasOwnProperty.call(PLACEMENT_KEYS, kind)
  ) {
    reasons.push(`${path}.kind: unsupported or missing placement kind`);
    return null;
  }

  const typedKind = kind as ScbPlacement["kind"];
  checkUnknownKeys(raw, PLACEMENT_KEYS[typedKind], path, reasons);

  switch (typedKind) {
    case "authorization": {
      if (typeof raw.scheme !== "string" || !HTTP_TOKEN_RE.test(raw.scheme)) {
        reasons.push(`${path}.scheme: must be a valid RFC 9110 scheme token`);
        return null;
      }
      const lower = raw.scheme.toLowerCase();
      if (lower === "basic") {
        reasons.push(
          `${path}.scheme: "basic" is forbidden in authorization placement; use authorization_basic_password or authorization_basic_username`,
        );
        return null;
      }
      if (lower === "aws4-hmac-sha256") {
        reasons.push(
          `${path}.scheme: "aws4-hmac-sha256" is forbidden in authorization placement; use aws_sigv4`,
        );
        return null;
      }
      return raw as ScbPlacement;
    }
    case "authorization_basic_password":
    case "authorization_basic_username":
      return raw as ScbPlacement;
    case "header": {
      if (typeof raw.name !== "string" || raw.name.length === 0) {
        reasons.push(`${path}.name: must be a non-empty HTTP header name`);
        return null;
      }
      if (raw.name.startsWith(":") || !HTTP_TOKEN_RE.test(raw.name)) {
        reasons.push(
          `${path}.name: "${raw.name}" is not a valid RFC 9110 header field name`,
        );
        return null;
      }
      if (FORBIDDEN_HEADER_NAMES.has(raw.name.toLowerCase())) {
        reasons.push(
          `${path}.name: header "${raw.name}" is forbidden by SCB §4.3.3`,
        );
        return null;
      }
      if (raw.prefix !== undefined) {
        if (typeof raw.prefix !== "string" || HEADER_VALUE_UNSAFE_RE.test(raw.prefix)) {
          reasons.push(
            `${path}.prefix: must be printable ASCII without control bytes`,
          );
          return null;
        }
      }
      return raw as ScbPlacement;
    }
    case "query": {
      if (
        typeof raw.param !== "string" ||
        raw.param.length === 0 ||
        raw.param.length > QUERY_PARAM_MAX_LENGTH ||
        QUERY_PARAM_UNSAFE_RE.test(raw.param)
      ) {
        reasons.push(
          `${path}.param: must be a non-empty printable ASCII query parameter name (1..128 chars) without delimiters, "%", or control bytes`,
        );
        return null;
      }
      return raw as ScbPlacement;
    }
    case "path_template": {
      if (typeof raw.pattern !== "string") {
        reasons.push(`${path}.pattern: must be a string`);
        return null;
      }
      const token = "{credential}";
      const firstIdx = raw.pattern.indexOf(token);
      if (firstIdx === -1 || raw.pattern.indexOf(token, firstIdx + 1) !== -1) {
        reasons.push(
          `${path}.pattern: must contain exactly one "{credential}" token`,
        );
        return null;
      }
      const rawSegments = raw.pattern.slice(1).split("/");
      const tokenSegment = rawSegments.find((seg) => seg.includes(token));
      if (tokenSegment && tokenSegment.includes("*")) {
        reasons.push(
          `${path}.pattern: "{credential}" segment must not contain "*" wildcards`,
        );
        return null;
      }
      if (rawSegments.some((seg) => seg === "." || seg === "..")) {
        reasons.push(
          `${path}.pattern: must not contain "." or ".." path segments`,
        );
        return null;
      }
      const substituted = raw.pattern.replace(token, "credential");
      if (!isValidPathGlob(substituted)) {
        reasons.push(`${path}.pattern: invalid path-glob syntax`);
        return null;
      }
      return raw as ScbPlacement;
    }
    case "aws_sigv4": {
      if (typeof raw.service !== "string" || !AWS_SERVICE_RE.test(raw.service)) {
        reasons.push(
          `${path}.service: must be a valid lowercase AWS service identifier`,
        );
        return null;
      }
      if (typeof raw.region !== "string" || !AWS_REGION_RE.test(raw.region)) {
        reasons.push(
          `${path}.region: must be a valid lowercase AWS region identifier or "*"`,
        );
        return null;
      }
      return raw as ScbPlacement;
    }
  }
}

function validateCredential(
  raw: unknown,
  path: string,
  mode: ScbGrantMode,
  reasons: string[],
): ScbCredentialDeclaration | null {
  if (!isPlainObject(raw)) {
    reasons.push(`${path}: credential declaration must be an object`);
    return null;
  }
  checkUnknownKeys(raw, CREDENTIAL_KEYS, path, reasons);

  if (typeof raw.id !== "string" || !IDENTIFIER_RE.test(raw.id)) {
    reasons.push(`${path}.id: must match SCB identifier grammar`);
  }

  if (raw.env !== undefined) {
    if (!Array.isArray(raw.env) || raw.env.length === 0) {
      reasons.push(`${path}.env: must be a non-empty array of POSIX env names`);
    } else {
      const seenEnv = new Set<string>();
      for (let i = 0; i < raw.env.length; i += 1) {
        const name = raw.env[i];
        if (typeof name !== "string" || !ENV_NAME_RE.test(name)) {
          reasons.push(`${path}.env[${i}]: invalid POSIX environment variable name`);
        } else if (seenEnv.has(name)) {
          reasons.push(`${path}.env[${i}]: duplicate environment variable "${name}"`);
        } else {
          seenEnv.add(name);
        }
      }
    }
  }

  if (raw.placeholder_prefix !== undefined) {
    if (
      typeof raw.placeholder_prefix !== "string" ||
      !PLACEHOLDER_PREFIX_RE.test(raw.placeholder_prefix)
    ) {
      reasons.push(
        `${path}.placeholder_prefix: must match placeholder-prefix grammar (1..32 ASCII alphanumeric/_/-)`,
      );
    }
  }

  if (raw.files !== undefined) {
    if (!Array.isArray(raw.files)) {
      reasons.push(`${path}.files: must be an array`);
    } else {
      for (let i = 0; i < raw.files.length; i += 1) {
        const file = raw.files[i];
        const filePath = `${path}.files[${i}]`;
        if (!isPlainObject(file)) {
          reasons.push(`${filePath}: file template must be an object`);
          continue;
        }
        checkUnknownKeys(file, FILE_KEYS, filePath, reasons);
        if (typeof file.path !== "string" || !isValidGuestFilePath(file.path)) {
          reasons.push(
            `${filePath}.path: must be a non-empty path without NUL bytes or ".." traversal segments`,
          );
        }
        if (typeof file.content !== "string") {
          reasons.push(`${filePath}.content: must be a string`);
        }
        if (file.mode !== undefined) {
          if (
            typeof file.mode !== "number" ||
            !Number.isInteger(file.mode) ||
            file.mode < 0 ||
            file.mode > 0o777
          ) {
            reasons.push(`${filePath}.mode: must be an integer file mode (0..0o777)`);
          }
        }
      }
    }
  }

  if (raw.required !== undefined && typeof raw.required !== "boolean") {
    reasons.push(`${path}.required: must be a boolean`);
  }

  if (raw.companion !== undefined && typeof raw.companion !== "boolean") {
    reasons.push(`${path}.companion: must be a boolean`);
  }
  const isCompanion = raw.companion === true;
  if (isCompanion) {
    if (mode === "inject") {
      reasons.push(
        `${path}.companion: companion credentials are only valid in mode "placeholder" grants`,
      );
    }
    if (raw.env !== undefined) {
      reasons.push(`${path}.env: companion credentials must not declare env`);
    }
    if (raw.files !== undefined) {
      reasons.push(`${path}.files: companion credentials must not declare files`);
    }
    if (raw.placeholder_prefix !== undefined) {
      reasons.push(
        `${path}.placeholder_prefix: companion credentials must not declare placeholder_prefix`,
      );
    }
  }

  if (!Array.isArray(raw.placements) || raw.placements.length === 0) {
    reasons.push(`${path}.placements: must be a non-empty array`);
  } else {
    const seenPlacements = new Set<string>();
    const validPlacements: ScbPlacement[] = [];
    for (let i = 0; i < raw.placements.length; i += 1) {
      const p = validatePlacement(raw.placements[i], `${path}.placements[${i}]`, reasons);
      if (p) {
        const key = canonicalPlacementKey(p);
        if (seenPlacements.has(key)) {
          reasons.push(`${path}.placements[${i}]: duplicate placement definition`);
        } else {
          seenPlacements.add(key);
          validPlacements.push(p);
        }
      }
    }

    if (isCompanion) {
      if (raw.placements.length !== 1) {
        reasons.push(
          `${path}.placements: companion credentials require exactly one header placement`,
        );
      } else if (validPlacements.length === 1 && validPlacements[0]!.kind !== "header") {
        reasons.push(
          `${path}.placements[0]: companion credentials only support placement kind "header"`,
        );
      }
    } else if (mode === "inject") {
      if (raw.placements.length !== 1) {
        reasons.push(
          `${path}.placements: mode "inject" requires exactly one placement per credential (§6.1 Step 5)`,
        );
      } else if (validPlacements.length === 1) {
        const only = validPlacements[0]!;
        if (
          only.kind !== "authorization" &&
          only.kind !== "header" &&
          only.kind !== "query"
        ) {
          reasons.push(
            `${path}.placements[0]: placement kind "${only.kind}" is not valid in mode "inject" (§6.1 Step 5)`,
          );
        }
      }
    }
  }

  return raw as ScbCredentialDeclaration;
}

function validateRule(
  raw: unknown,
  path: string,
  reasons: string[],
): ScbHttpRule | null {
  if (!isPlainObject(raw)) {
    reasons.push(`${path}: rule must be an object`);
    return null;
  }
  checkUnknownKeys(raw, RULE_KEYS, path, reasons);

  if (raw.action !== undefined && raw.action !== "allow" && raw.action !== "deny") {
    reasons.push(`${path}.action: must be "allow" or "deny"`);
  }

  if (raw.methods !== undefined) {
    if (!Array.isArray(raw.methods) || raw.methods.length === 0) {
      reasons.push(`${path}.methods: must be a non-empty array of uppercase HTTP methods`);
    } else {
      for (let i = 0; i < raw.methods.length; i += 1) {
        const method = raw.methods[i];
        if (typeof method !== "string" || !HTTP_METHOD_RE.test(method)) {
          reasons.push(`${path}.methods[${i}]: invalid uppercase HTTP method`);
        }
      }
    }
  }

  if (raw.paths !== undefined) {
    if (!Array.isArray(raw.paths) || raw.paths.length === 0) {
      reasons.push(`${path}.paths: must be a non-empty array of SCB path-globs`);
    } else {
      for (let i = 0; i < raw.paths.length; i += 1) {
        const pattern = raw.paths[i];
        if (typeof pattern !== "string" || !isValidPathGlob(pattern)) {
          reasons.push(`${path}.paths[${i}]: invalid SCB path-glob`);
        }
      }
    }
  }

  return raw as ScbHttpRule;
}

function validateEndpoint(
  raw: unknown,
  path: string,
  credentialIds: Set<string>,
  reasons: string[],
): ScbEndpointDeclaration | null {
  if (!isPlainObject(raw)) {
    reasons.push(`${path}: endpoint must be an object`);
    return null;
  }
  checkUnknownKeys(raw, ENDPOINT_KEYS, path, reasons);

  if (typeof raw.host !== "string" || !isValidHostPattern(raw.host)) {
    reasons.push(
      `${path}.host: invalid SCB host-pattern (must be lowercase DNS host or *.label.label wildcard without trailing dot)`,
    );
  }

  if (raw.port !== undefined) {
    if (
      typeof raw.port !== "number" ||
      !Number.isInteger(raw.port) ||
      raw.port < 1 ||
      raw.port > 65535
    ) {
      reasons.push(`${path}.port: must be an integer in 1..65535`);
    }
  }

  if (raw.credentials !== undefined) {
    if (!Array.isArray(raw.credentials) || raw.credentials.length === 0) {
      reasons.push(`${path}.credentials: must be a non-empty array of credential IDs`);
    } else {
      for (let i = 0; i < raw.credentials.length; i += 1) {
        const cid = raw.credentials[i];
        if (typeof cid !== "string" || !credentialIds.has(cid)) {
          reasons.push(
            `${path}.credentials[${i}]: references unknown credential id`,
          );
        }
      }
    }
  }

  if (raw.rules !== undefined) {
    if (!Array.isArray(raw.rules)) {
      reasons.push(`${path}.rules: must be an array`);
    } else {
      for (let i = 0; i < raw.rules.length; i += 1) {
        validateRule(raw.rules[i], `${path}.rules[${i}]`, reasons);
      }
    }
  }

  return raw as ScbEndpointDeclaration;
}

function validateProfile(
  rawProfile: unknown,
  mode: ScbGrantMode,
  reasons: string[],
): Map<string, ScbCredentialDeclaration> {
  const credMap = new Map<string, ScbCredentialDeclaration>();
  if (!isPlainObject(rawProfile)) {
    reasons.push(
      "grant.profile: Resolved Proxy Grant must contain an inline Profile object (§4.4.1)",
    );
    return credMap;
  }

  checkUnknownKeys(rawProfile, PROFILE_KEYS, "grant.profile", reasons);

  if (rawProfile.spec_version !== "0.1") {
    reasons.push('grant.profile.spec_version: must equal "0.1"');
  }
  if (typeof rawProfile.id !== "string" || !PROFILE_ID_RE.test(rawProfile.id)) {
    reasons.push("grant.profile.id: must match SCB profile-id grammar");
  }
  if (
    rawProfile.display_name !== undefined &&
    typeof rawProfile.display_name !== "string"
  ) {
    reasons.push("grant.profile.display_name: must be a string");
  }
  if (
    rawProfile.description !== undefined &&
    typeof rawProfile.description !== "string"
  ) {
    reasons.push("grant.profile.description: must be a string");
  }

  if (
    !Array.isArray(rawProfile.credentials) ||
    rawProfile.credentials.length === 0
  ) {
    reasons.push("grant.profile.credentials: must be a non-empty array");
  } else {
    for (let i = 0; i < rawProfile.credentials.length; i += 1) {
      const cred = validateCredential(
        rawProfile.credentials[i],
        `grant.profile.credentials[${i}]`,
        mode,
        reasons,
      );
      if (cred && typeof cred.id === "string") {
        if (credMap.has(cred.id)) {
          reasons.push(
            `grant.profile.credentials[${i}].id: duplicate credential id "${cred.id}"`,
          );
        } else {
          credMap.set(cred.id, cred);
        }
      }
    }
  }

  const credIds = new Set(credMap.keys());
  if (!Array.isArray(rawProfile.endpoints) || rawProfile.endpoints.length === 0) {
    reasons.push("grant.profile.endpoints: must be a non-empty array");
  } else {
    const parsedEndpoints: Array<{
      index: number;
      host: string;
      port: number;
      creds: Set<string>;
    }> = [];
    for (let i = 0; i < rawProfile.endpoints.length; i += 1) {
      const ep = validateEndpoint(
        rawProfile.endpoints[i],
        `grant.profile.endpoints[${i}]`,
        credIds,
        reasons,
      );
      if (
        ep &&
        typeof ep.host === "string" &&
        isValidHostPattern(ep.host) &&
        (ep.port === undefined ||
          (typeof ep.port === "number" &&
            Number.isInteger(ep.port) &&
            ep.port >= 1 &&
            ep.port <= 65535))
      ) {
        const port = ep.port ?? 443;
        const epCreds =
          ep.credentials === undefined
            ? credIds
            : Array.isArray(ep.credentials)
              ? new Set(
                  ep.credentials.filter(
                    (cid) => typeof cid === "string" && credIds.has(cid),
                  ),
                )
              : new Set<string>();
        const hasCompanionOnEndpoint = [...epCreds].some(
          (cid) => credMap.get(cid)?.companion === true,
        );
        const hasNonCompanionOnEndpoint = [...epCreds].some(
          (cid) => credMap.get(cid)?.companion !== true,
        );
        if (hasCompanionOnEndpoint && !hasNonCompanionOnEndpoint) {
          reasons.push(
            `grant.profile.endpoints[${i}]: endpoint "${ep.host}:${port}" authorizes companion credential(s) without any placeholder credential to trigger them`,
          );
        }
        for (const prev of parsedEndpoints) {
          if (prev.port !== port || !hostsOverlap(prev.host, ep.host)) {
            continue;
          }
          const shared: string[] = [];
          for (const cid of epCreds) {
            if (prev.creds.has(cid)) {
              shared.push(cid);
            }
          }
          if (shared.length > 0) {
            reasons.push(
              `grant.profile.endpoints[${i}]: endpoint "${ep.host}:${port}" overlaps earlier endpoint "${prev.host}:${prev.port}" for credential(s) ${shared.map((c) => `"${c}"`).join(", ")} (§4.2.3)`,
            );
          }
        }
        parsedEndpoints.push({ index: i, host: ep.host, port, creds: epCreds });
      }
    }
  }

  return credMap;
}

function validateBindings(
  rawBindings: unknown,
  credMap: ReadonlyMap<string, ScbCredentialDeclaration>,
  mode: ScbGrantMode,
  requirePlaceholders: boolean,
  reasons: string[],
): void {
  if (!isPlainObject(rawBindings)) {
    reasons.push(
      "grant.bindings: must be an object mapping credential_id to binding",
    );
    return;
  }

  const seenPlaceholders = new Set<string>();

  for (const credId of Object.keys(rawBindings)) {
    const cred = credMap.get(credId);
    if (!cred) {
      reasons.push(
        `grant.bindings.${credId}: unknown credential_id not declared in profile.credentials`,
      );
      continue;
    }

    const binding = rawBindings[credId];
    const bPath = `grant.bindings.${credId}`;

    if (!isPlainObject(binding)) {
      reasons.push(`${bPath}: binding entry must be an object`);
      continue;
    }
    checkUnknownKeys(binding, BINDING_KEYS, bPath, reasons);

    const expectedPrefix =
      typeof cred.placeholder_prefix === "string" &&
      PLACEHOLDER_PREFIX_RE.test(cred.placeholder_prefix)
        ? cred.placeholder_prefix
        : DEFAULT_PLACEHOLDER_PREFIX;
    if (mode === "inject" || cred.companion === true) {
      if (binding.placeholder !== undefined) {
        reasons.push(
          cred.companion === true
            ? `${bPath}.placeholder: must be omitted for companion credentials`
            : `${bPath}.placeholder: must be omitted when mode is "inject" (§4.4.2)`,
        );
      }
    } else if (binding.placeholder === undefined) {
      if (requirePlaceholders) {
        reasons.push(
          `${bPath}.placeholder: required in Resolved Proxy Grant for mode "placeholder" (§4.4.2)`,
        );
      }
    } else if (typeof binding.placeholder !== "string") {
      reasons.push(`${bPath}.placeholder: must be a string`);
    } else if (
      !isValidPlaceholderValue(binding.placeholder, expectedPrefix)
    ) {
      reasons.push(
        `${bPath}.placeholder: must satisfy SCB placeholder-value grammar with prefix "${expectedPrefix}" (§4.1, §4.2.2, §5.1)`,
      );
    } else if (seenPlaceholders.has(binding.placeholder)) {
      reasons.push(`${bPath}.placeholder: duplicate placeholder within grant`);
    } else {
      seenPlaceholders.add(binding.placeholder);
    }

    // Secret descriptor checks (never include secret.value or secret.uri in reasons).
    const secret = binding.secret;
    if (!isPlainObject(secret)) {
      reasons.push(`${bPath}.secret: must be an object`);
      continue;
    }
    if (secret.kind === "ref") {
      checkUnknownKeys(secret, REF_SECRET_KEYS, `${bPath}.secret`, reasons);
      reasons.push(
        `${bPath}.secret: unresolved secret.kind "ref" is forbidden in Resolved Proxy Grants (§4.4.2, SCB-13)`,
      );
      continue;
    }
    if (secret.kind !== "inline") {
      reasons.push(`${bPath}.secret.kind: must be "inline"`);
      continue;
    }
    checkUnknownKeys(secret, INLINE_SECRET_KEYS, `${bPath}.secret`, reasons);
    if (typeof secret.value !== "string" || secret.value.length === 0) {
      reasons.push(`${bPath}.secret.value: must be a non-empty string`);
      continue;
    }

    if (
      mode === "placeholder" &&
      typeof binding.placeholder === "string" &&
      (binding.placeholder === secret.value ||
        secret.value.includes(binding.placeholder) ||
        binding.placeholder.includes(secret.value))
    ) {
      reasons.push(
        `${bPath}.placeholder: must be distinct from secret material (§3.2.1, §5.1)`,
      );
    }

    const placements = Array.isArray(cred.placements)
      ? cred.placements.filter((p): p is ScbPlacement => isPlainObject(p))
      : [];
    const hasRawHeaderPlacement = placements.some(
      (p) =>
        p.kind === "authorization" ||
        p.kind === "header" ||
        p.kind === "aws_sigv4",
    );
    const hasBasicPlacement = placements.some(
      (p) =>
        p.kind === "authorization_basic_password" ||
        p.kind === "authorization_basic_username",
    );
    const hasBasicUsernamePlacement = placements.some(
      (p) => p.kind === "authorization_basic_username",
    );

    if (secret.value.includes("\x00")) {
      reasons.push(`${bPath}.secret.value: must not contain NUL bytes (§6.1)`);
    } else if (hasRawHeaderPlacement && HEADER_VALUE_UNSAFE_RE.test(secret.value)) {
      reasons.push(
        `${bPath}.secret.value: must be printable ASCII without control bytes for header-based placements (§5.2, §6.1)`,
      );
    } else if (hasBasicPlacement && /[\r\n\x00]/.test(secret.value)) {
      reasons.push(
        `${bPath}.secret.value: must not contain CR, LF, or NUL bytes for Basic auth placements (§6.1)`,
      );
    }

    if (hasBasicUsernamePlacement && secret.value.includes(":")) {
      reasons.push(
        `${bPath}.secret.value: must not contain ":" for authorization_basic_username (§4.3.4, RFC 7617)`,
      );
    }
  }

  // Cross-credential secret/placeholder distinctness within the same grant.
  if (mode === "placeholder") {
    const boundEntries: Array<{
      credId: string;
      placeholder: string | undefined;
      secretValue: string | undefined;
    }> = [];
    for (const credId of Object.keys(rawBindings)) {
      const b = rawBindings[credId];
      if (!isPlainObject(b)) continue;
      const placeholder =
        typeof b.placeholder === "string" ? b.placeholder : undefined;
      const secretValue =
        isPlainObject(b.secret) &&
        b.secret.kind === "inline" &&
        typeof b.secret.value === "string" &&
        b.secret.value.length > 0
          ? b.secret.value
          : undefined;
      boundEntries.push({ credId, placeholder, secretValue });
    }
    for (const a of boundEntries) {
      if (!a.placeholder) continue;
      for (const b of boundEntries) {
        if (a.credId === b.credId || !b.secretValue) continue;
        if (
          a.placeholder === b.secretValue ||
          b.secretValue.includes(a.placeholder) ||
          a.placeholder.includes(b.secretValue)
        ) {
          reasons.push(
            `grant.bindings.${a.credId}.placeholder: must be distinct from secret material (§3.2.1, §5.1)`,
          );
          break;
        }
      }
    }
  }

  for (const [credId, cred] of credMap.entries()) {
    const isRequired = cred.required !== false;
    if (isRequired && !Object.prototype.hasOwnProperty.call(rawBindings, credId)) {
      reasons.push(
        `grant.bindings: missing required credential binding "${credId}"`,
      );
    }
  }
}

function findIntraGrantCollision(
  grant: ScbGrant,
  mode: ScbGrantMode,
): string | null {
  if (mode === "inject") {
    const claims: BatchInjectClaim[] = [];
    for (const endpoint of grant.profile.endpoints) {
      const port = endpoint.port ?? 443;
      const allowedCredIds = endpoint.credentials
        ? new Set(endpoint.credentials)
        : null;
      const methods = endpointAllowMethods(endpoint.rules);
      for (const cred of grant.profile.credentials) {
        if (
          !Object.prototype.hasOwnProperty.call(grant.bindings, cred.id) ||
          (allowedCredIds !== null && !allowedCredIds.has(cred.id))
        ) {
          continue;
        }
        for (const placement of cred.placements) {
          const slot = injectPlacementSlotKey(placement);
          if (!slot) continue;
          for (const existing of claims) {
            if (existing.credId === cred.id) continue;
            if (
              existing.port === port &&
              existing.slot === slot &&
              hostsOverlap(existing.host, endpoint.host) &&
              methodSetsOverlap(existing.methods, methods)
            ) {
              return `grant "${grant.grant_id}": overlapping inject binding for slot "${slot}" between credentials "${existing.credId}" and "${cred.id}" on "${endpoint.host}:${port}" (§6.1 Step 5, SCB-17)`;
            }
          }
          claims.push({
            grantId: grant.grant_id,
            credId: cred.id,
            host: endpoint.host,
            port,
            slot,
            methods,
          });
        }
      }
    }
    return null;
  }
  const seenEnv = new Set<string>();
  const seenFilePaths = new Set<string>();
  for (const cred of grant.profile.credentials) {
    if (!Object.prototype.hasOwnProperty.call(grant.bindings, cred.id)) {
      continue;
    }
    if (cred.env) {
      for (const envName of cred.env) {
        if (seenEnv.has(envName)) {
          return `grant "${grant.grant_id}": colliding environment variable "${envName}" across credentials (§5.3)`;
        }
        seenEnv.add(envName);
      }
    }
    if (cred.files) {
      for (const file of cred.files) {
        const canonicalPath = canonicalizeGuestFilePath(file.path);
        if (seenFilePaths.has(canonicalPath)) {
          return `grant "${grant.grant_id}": colliding file template path "${file.path}" across credentials`;
        }
        seenFilePaths.add(canonicalPath);
      }
    }
  }

  // Companion header slots must not collide with another companion credential
  // or a placeholder header placement on overlapping endpoints of the same grant.
  const placeholderHeaderClaims: Array<{
    credId: string;
    host: string;
    port: number;
    headerLower: string;
  }> = [];
  const companionClaims: Array<{
    credId: string;
    host: string;
    port: number;
    headerLower: string;
    wireName: string;
  }> = [];
  for (const endpoint of grant.profile.endpoints) {
    const port = endpoint.port ?? 443;
    const allowedCredIds = endpoint.credentials
      ? new Set(endpoint.credentials)
      : null;
    for (const cred of grant.profile.credentials) {
      if (
        !Object.prototype.hasOwnProperty.call(grant.bindings, cred.id) ||
        (allowedCredIds !== null && !allowedCredIds.has(cred.id))
      ) {
        continue;
      }
      if (cred.companion === true) {
        const p = cred.placements[0];
        if (!p || p.kind !== "header") continue;
        companionClaims.push({
          credId: cred.id,
          host: endpoint.host,
          port,
          headerLower: p.name.toLowerCase(),
          wireName: p.name,
        });
      } else {
        for (const p of cred.placements) {
          if (p.kind === "header") {
            placeholderHeaderClaims.push({
              credId: cred.id,
              host: endpoint.host,
              port,
              headerLower: p.name.toLowerCase(),
            });
          }
        }
      }
    }
  }
  for (let i = 0; i < companionClaims.length; i += 1) {
    const comp = companionClaims[i]!;
    for (const ph of placeholderHeaderClaims) {
      if (
        ph.port === comp.port &&
        ph.headerLower === comp.headerLower &&
        hostsOverlap(ph.host, comp.host)
      ) {
        return `grant "${grant.grant_id}": companion credential "${comp.credId}" collides with placeholder header credential "${ph.credId}" on header "${comp.wireName}" for "${comp.host}:${comp.port}"`;
      }
    }
    for (let j = i + 1; j < companionClaims.length; j += 1) {
      const other = companionClaims[j]!;
      if (other.credId === comp.credId) continue;
      if (
        other.port === comp.port &&
        other.headerLower === comp.headerLower &&
        hostsOverlap(other.host, comp.host)
      ) {
        return `grant "${grant.grant_id}": overlapping companion header "${comp.wireName}" between credentials "${comp.credId}" and "${other.credId}" on "${other.host}:${other.port}"`;
      }
    }
  }
  return null;
}

/**
 * Validates a single SCB v0.1 Resolved Proxy Grant (spec §4.2, §4.3, §4.4, §5.3, §6.1).
 * Never includes secret bytes or external secret URIs in returned `reasons`.
 */
export function validateScbGrant(
  input: unknown,
  options: ValidateGrantOptions = {},
): ValidateGrantResult {
  const reasons: string[] = [];
  const allowNonExpiring = options.allowNonExpiring ?? false;
  const requirePlaceholders = options.requirePlaceholders ?? true;

  if (!isPlainObject(input)) {
    return {
      ok: false,
      error: "scb_invalid_grant",
      reasons: ["grant must be a JSON object"],
    };
  }

  checkUnknownKeys(input, GRANT_KEYS, "grant", reasons);

  if (input.spec_version !== "0.1") {
    reasons.push('grant.spec_version: must equal "0.1"');
  }

  if (typeof input.grant_id !== "string" || !IDENTIFIER_RE.test(input.grant_id)) {
    reasons.push("grant.grant_id: must match SCB identifier grammar");
  }

  let mode: ScbGrantMode = "placeholder";
  if (input.mode !== undefined) {
    if (input.mode !== "placeholder" && input.mode !== "inject") {
      reasons.push('grant.mode: must be "placeholder" or "inject"');
    } else {
      mode = input.mode;
    }
  }

  // §4.4.1: Omitting expires_at key MUST be rejected.
  if (!Object.prototype.hasOwnProperty.call(input, "expires_at")) {
    reasons.push("grant.expires_at: required key is missing (§4.4.1)");
  } else if (input.expires_at === null) {
    if (!allowNonExpiring) {
      reasons.push(
        "grant.expires_at: null is rejected unless allowNonExpiring is enabled (§4.4.1)",
      );
    }
  } else if (
    typeof input.expires_at !== "string" ||
    !isValidRfc3339Timestamp(input.expires_at)
  ) {
    reasons.push(
      "grant.expires_at: must be an RFC 3339 timestamp with explicit UTC/offset or null",
    );
  }

  const credMap = validateProfile(input.profile, mode, reasons);
  validateBindings(
    input.bindings,
    credMap,
    mode,
    requirePlaceholders,
    reasons,
  );

  if (reasons.length > 0) {
    return {
      ok: false,
      error: "scb_invalid_grant",
      reasons,
    };
  }

  const grant = input as unknown as ScbGrant;
  if (mode === "placeholder") {
    for (let i = 0; i < grant.profile.endpoints.length; i += 1) {
      const ep = grant.profile.endpoints[i]!;
      const allowed = ep.credentials
        ? new Set(ep.credentials)
        : new Set(grant.profile.credentials.map((c) => c.id));
      let hasBoundCompanion = false;
      let hasBoundPlaceholder = false;
      for (const cred of grant.profile.credentials) {
        if (
          !allowed.has(cred.id) ||
          !Object.prototype.hasOwnProperty.call(grant.bindings, cred.id)
        ) {
          continue;
        }
        if (cred.companion === true) {
          hasBoundCompanion = true;
        } else {
          hasBoundPlaceholder = true;
        }
      }
      if (hasBoundCompanion && !hasBoundPlaceholder) {
        reasons.push(
          `grant.profile.endpoints[${i}]: endpoint "${ep.host}:${ep.port ?? 443}" authorizes bound companion credential(s) without any bound placeholder credential to trigger them`,
        );
      }
    }
    if (reasons.length > 0) {
      return {
        ok: false,
        error: "scb_invalid_grant",
        reasons,
      };
    }
  }

  const collision = findIntraGrantCollision(grant, mode);
  if (collision !== null) {
    return {
      ok: false,
      error: "scb_grant_conflict",
      reasons: [collision],
    };
  }

  return {
    ok: true,
    grant,
    required_capabilities: computeRequiredCapabilities(grant),
  };
}

function injectPlacementSlotKey(placement: ScbPlacement): string | null {
  if (placement.kind === "authorization") {
    return "header:authorization";
  }
  if (placement.kind === "header") {
    return `header:${placement.name.toLowerCase()}`;
  }
  if (placement.kind === "query") {
    return `query:${placement.param}`;
  }
  return null;
}

function endpointAllowMethods(
  rules: readonly ScbHttpRule[] | undefined,
): Set<string> | null {
  const allowRules = (rules ?? []).filter(
    (r) => (r.action ?? "allow") === "allow",
  );
  if (allowRules.length === 0) {
    return null;
  }
  const methods = new Set<string>();
  for (const rule of allowRules) {
    if (!rule.methods || rule.methods.length === 0) {
      return null;
    }
    for (const m of rule.methods) {
      methods.add(m);
    }
  }
  return methods;
}

function methodSetsOverlap(
  a: Set<string> | null,
  b: Set<string> | null,
): boolean {
  if (a === null || b === null) {
    return true;
  }
  for (const m of a) {
    if (b.has(m)) {
      return true;
    }
  }
  return false;
}

type BatchInjectClaim = {
  grantId: string;
  credId: string;
  host: string;
  port: number;
  slot: string;
  methods: Set<string> | null;
};

/**
 * Validates a batch of SCB v0.1 Resolved Proxy Grants atomically, enforcing
 * per-grant schema/semantic rules and cross-grant conflict invariants
 * (duplicate `grant_id`, duplicate `placeholder`, colliding `env[]`,
 * colliding `files[].path`, and overlapping `mode: "inject"` `(host, port, slot)`
 * claims per §6.1 Step 5). Never includes secret bytes or URIs in diagnostics.
 */
export function validateScbGrantBatch(
  inputs: readonly unknown[],
  options: ValidateGrantOptions = {},
): ValidateGrantBatchResult {
  if (!Array.isArray(inputs)) {
    return {
      ok: false,
      error: "scb_invalid_grant",
      reasons: ["grants must be an array"],
    };
  }

  const grants: ScbGrant[] = [];
  const capabilities = new Set<ScbCapability>();
  const seenGrantIds = new Set<string>();
  const seenPlaceholders = new Map<string, string>();
  const seenSecrets = new Map<string, string>();
  const seenEnv = new Map<string, string>();
  const seenFilePaths = new Map<string, string>();
  const injectClaims: BatchInjectClaim[] = [];

  for (let i = 0; i < inputs.length; i += 1) {
    const res = validateScbGrant(inputs[i], options);
    if (!res.ok) {
      return {
        ok: false,
        error: res.error,
        reasons: res.reasons.map((r) => `grants[${i}]: ${r}`),
      };
    }

    const grant = res.grant;
    for (const cap of res.required_capabilities) {
      capabilities.add(cap);
    }

    if (seenGrantIds.has(grant.grant_id)) {
      return {
        ok: false,
        error: "scb_grant_conflict",
        reasons: [`duplicate grant_id "${grant.grant_id}" in batch (§4.4.1)`],
      };
    }
    seenGrantIds.add(grant.grant_id);

    const mode: ScbGrantMode = grant.mode ?? "placeholder";
    if (mode === "placeholder") {
      for (const cred of grant.profile.credentials) {
        if (!Object.prototype.hasOwnProperty.call(grant.bindings, cred.id)) {
          continue;
        }
        const binding = grant.bindings[cred.id];
        if (!binding) {
          continue;
        }
        if (typeof binding.placeholder === "string") {
          const prevGrant = seenPlaceholders.get(binding.placeholder);
          if (prevGrant !== undefined) {
            return {
              ok: false,
              error: "scb_grant_conflict",
              reasons: [
                `duplicate placeholder across grants "${prevGrant}" and "${grant.grant_id}" (§6.1 Step 4)`,
              ],
            };
          }
          for (const [prevSecret, prevSecretGrant] of seenSecrets.entries()) {
            if (
              binding.placeholder === prevSecret ||
              prevSecret.includes(binding.placeholder) ||
              binding.placeholder.includes(prevSecret)
            ) {
              return {
                ok: false,
                error: "scb_invalid_grant",
                reasons: [
                  `placeholder in grant "${grant.grant_id}" overlaps secret material from grant "${prevSecretGrant}" (§3.2.1, §5.1)`,
                ],
              };
            }
          }
          seenPlaceholders.set(binding.placeholder, grant.grant_id);
        }
        if (binding.secret.kind === "inline") {
          for (const [prevPlaceholder, prevPlaceholderGrant] of seenPlaceholders.entries()) {
            if (
              prevPlaceholderGrant !== grant.grant_id &&
              (prevPlaceholder === binding.secret.value ||
                binding.secret.value.includes(prevPlaceholder) ||
                prevPlaceholder.includes(binding.secret.value))
            ) {
              return {
                ok: false,
                error: "scb_invalid_grant",
                reasons: [
                  `placeholder in grant "${prevPlaceholderGrant}" overlaps secret material from grant "${grant.grant_id}" (§3.2.1, §5.1)`,
                ],
              };
            }
          }
          seenSecrets.set(binding.secret.value, grant.grant_id);
        }
        if (cred.env) {
          for (const envName of cred.env) {
            const prevGrant = seenEnv.get(envName);
            if (prevGrant !== undefined) {
              return {
                ok: false,
                error: "scb_grant_conflict",
                reasons: [
                  `environment variable "${envName}" collides between grants "${prevGrant}" and "${grant.grant_id}" (§5.3)`,
                ],
              };
            }
            seenEnv.set(envName, grant.grant_id);
          }
        }
        if (cred.files) {
          for (const file of cred.files) {
            const canonicalPath = canonicalizeGuestFilePath(file.path);
            const prevGrant = seenFilePaths.get(canonicalPath);
            if (prevGrant !== undefined) {
              return {
                ok: false,
                error: "scb_grant_conflict",
                reasons: [
                  `guest file path "${file.path}" collides between grants "${prevGrant}" and "${grant.grant_id}"`,
                ],
              };
            }
            seenFilePaths.set(canonicalPath, grant.grant_id);
          }
        }
      }
    } else {
      // Check inject secrets against already-seen placeholders and record them
      // so mixed inject/placeholder batches cannot leak an inject secret inside
      // another grant's placeholder.
      for (const cred of grant.profile.credentials) {
        if (!Object.prototype.hasOwnProperty.call(grant.bindings, cred.id)) {
          continue;
        }
        const binding = grant.bindings[cred.id];
        if (binding && binding.secret.kind === "inline") {
          for (const [prevPlaceholder, prevPlaceholderGrant] of seenPlaceholders.entries()) {
            if (
              prevPlaceholderGrant !== grant.grant_id &&
              (prevPlaceholder === binding.secret.value ||
                binding.secret.value.includes(prevPlaceholder) ||
                prevPlaceholder.includes(binding.secret.value))
            ) {
              return {
                ok: false,
                error: "scb_invalid_grant",
                reasons: [
                  `placeholder in grant "${prevPlaceholderGrant}" overlaps secret material from grant "${grant.grant_id}" (§3.2.1, §5.1)`,
                ],
              };
            }
          }
          seenSecrets.set(binding.secret.value, grant.grant_id);
        }
      }
      // §6.1 Step 5: reject overlapping inject grants targeting the same (host, port, slot)
      // unless disjoint HTTP methods make them mutually exclusive.
      for (const endpoint of grant.profile.endpoints) {
        const port = endpoint.port ?? 443;
        const allowedCredIds = endpoint.credentials
          ? new Set(endpoint.credentials)
          : null;
        const methods = endpointAllowMethods(endpoint.rules);
        for (const cred of grant.profile.credentials) {
          if (
            !Object.prototype.hasOwnProperty.call(grant.bindings, cred.id) ||
            (allowedCredIds !== null && !allowedCredIds.has(cred.id))
          ) {
            continue;
          }
          for (const placement of cred.placements) {
            const slot = injectPlacementSlotKey(placement);
            if (!slot) {
              continue;
            }
            for (const existing of injectClaims) {
              if (
                existing.grantId === grant.grant_id &&
                existing.credId === cred.id
              ) {
                continue;
              }
              if (
                existing.port === port &&
                existing.slot === slot &&
                hostsOverlap(existing.host, endpoint.host) &&
                methodSetsOverlap(existing.methods, methods)
              ) {
                return {
                  ok: false,
                  error: "scb_grant_conflict",
                  reasons: [
                    `overlapping inject binding for slot "${slot}" on "${existing.host}:${existing.port}" ("${existing.grantId}") and "${endpoint.host}:${port}" ("${grant.grant_id}") (§6.1 Step 5, SCB-17)`,
                  ],
                };
              }
            }
            injectClaims.push({
              grantId: grant.grant_id,
              credId: cred.id,
              host: endpoint.host,
              port,
              slot,
              methods,
            });
          }
        }
      }
    }

    grants.push(grant);
  }

  return {
    ok: true,
    grants,
    required_capabilities: sortCapabilities(capabilities),
  };
}
