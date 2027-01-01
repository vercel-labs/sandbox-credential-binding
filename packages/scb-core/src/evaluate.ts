// Transport-neutral SCB v0.1 HTTP request evaluator (§6.2–§6.5, §7.2–§7.3).
// Zero runtime dependencies; operates on raw header pairs and raw request
// target paths before any URL normalization or Fetch Headers joining.

import {
  hostMatchesPattern,
  hostPatternCovers,
  hostsOverlap,
  isValidPathGlob,
} from "./glob.ts";
import type {
  ScbCapability,
  ScbCredentialDeclaration,
  ScbEndpointDeclaration,
  ScbEvalSessionState,
  ScbGrant,
  ScbHttpErrorCode,
  ScbHttpEvalDecision,
  ScbHttpEvalOptions,
  ScbHttpEvalRequest,
  ScbHttpRule,
  ScbPlacement,
  ScbRawHeader,
  ScbSessionTombstone,
  ValidateInPlaceRefreshOptions,
  ValidateInPlaceRefreshResult,
  ValidateOwnerReplaceResult,
} from "./types.ts";

export const DEFAULT_EVALUATOR_CAPABILITIES: readonly ScbCapability[] = [
  "scb.core",
  "scb.l7_rules",
  "scb.inject",
  "scb.companion",
  "scb.basic_username",
  "scb.query",
];

const STANDARD_API_KEY_HEADERS = new Set(["x-api-key", "api-key"]);
const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const BASE64_DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64_ALPHABET.length; i += 1) {
  BASE64_DECODE_TABLE[BASE64_ALPHABET.charCodeAt(i)] = i;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function reject(
  status: 400 | 403,
  error: ScbHttpErrorCode,
  message: string,
): ScbHttpEvalDecision {
  return { action: "reject", status, error, message };
}

/**
 * Constant-time UTF-8 string equality for placeholder comparisons (§6.5 Step 3).
 */
function constantTimeEqual(a: string, b: string): boolean {
  const bytesA = textEncoder.encode(a);
  const bytesB = textEncoder.encode(b);
  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (bytesA[i] ?? 0) ^ (bytesB[i] ?? 0);
  }
  return diff === 0;
}

function encodeBase64Bytes(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const hasB1 = i + 1 < bytes.length;
    const hasB2 = i + 2 < bytes.length;
    const b1 = hasB1 ? bytes[i + 1]! : 0;
    const b2 = hasB2 ? bytes[i + 2]! : 0;

    out += BASE64_ALPHABET[b0 >> 2]!;
    out += BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]!;
    out += hasB1 ? BASE64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]! : "=";
    out += hasB2 ? BASE64_ALPHABET[b2 & 0x3f]! : "=";
  }
  return out;
}

/**
 * Strict RFC 4648 §4 Base64 decoder (rejects whitespace, non-alphabet chars,
 * non-zero unused trailing bits, and invalid padding).
 */
function decodeStrictBase64Utf8(encoded: string): string | null {
  if (
    encoded.length === 0 ||
    encoded.length % 4 !== 0 ||
    !STRICT_BASE64_RE.test(encoded)
  ) {
    return null;
  }
  const padLen = encoded.endsWith("==") ? 2 : encoded.endsWith("=") ? 1 : 0;
  const outLen = (encoded.length / 4) * 3 - padLen;
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  for (let i = 0; i < encoded.length; i += 4) {
    const c0 = encoded.charCodeAt(i);
    const c1 = encoded.charCodeAt(i + 1);
    const c2 = encoded.charCodeAt(i + 2);
    const c3 = encoded.charCodeAt(i + 3);

    const v0 = c0 < 128 ? BASE64_DECODE_TABLE[c0]! : -1;
    const v1 = c1 < 128 ? BASE64_DECODE_TABLE[c1]! : -1;
    const v2 = c2 === 0x3d ? 0 : c2 < 128 ? BASE64_DECODE_TABLE[c2]! : -1;
    const v3 = c3 === 0x3d ? 0 : c3 < 128 ? BASE64_DECODE_TABLE[c3]! : -1;

    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      return null;
    }

    const isLast = i + 4 === encoded.length;
    if (!isLast && (c2 === 0x3d || c3 === 0x3d)) {
      return null;
    }
    if (c2 === 0x3d && c3 !== 0x3d) {
      return null;
    }
    // Enforce canonical zeroed trailing pad bits per RFC 4648 §3.5.
    if (c2 === 0x3d && (v1 & 0x0f) !== 0) {
      return null;
    }
    if (c3 === 0x3d && c2 !== 0x3d && (v2 & 0x03) !== 0) {
      return null;
    }

    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outIdx++] = (triple >> 16) & 0xff;
    if (c2 !== 0x3d) {
      out[outIdx++] = (triple >> 8) & 0xff;
    }
    if (c3 !== 0x3d) {
      out[outIdx++] = triple & 0xff;
    }
  }

  try {
    return textDecoder.decode(out);
  } catch {
    return null;
  }
}

function isHexDigit(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function hexValue(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  return code - 0x61 + 10;
}

function isRfc3986Unreserved(byte: number): boolean {
  return (
    (byte >= 0x41 && byte <= 0x5a) || // A-Z
    (byte >= 0x61 && byte <= 0x7a) || // a-z
    (byte >= 0x30 && byte <= 0x39) || // 0-9
    byte === 0x2d || // -
    byte === 0x2e || // .
    byte === 0x5f || // _
    byte === 0x7e // ~
  );
}

function toUpperHexByte(byte: number): string {
  return `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
}

/**
 * RFC 3986 strict percent-encoding for `query` secret substitution (§4.3.5):
 * encodes every byte outside `ALPHA / DIGIT / "-" / "." / "_" / "~"`.
 */
export function rfc3986PercentEncode(value: string): string {
  const bytes = textEncoder.encode(value);
  let out = "";
  for (const byte of bytes) {
    if (isRfc3986Unreserved(byte)) {
      out += String.fromCharCode(byte);
    } else {
      out += toUpperHexByte(byte);
    }
  }
  return out;
}

/**
 * RFC 3986 percent-decoding keeping `+` literal (per SCB §4.3.5).
 * Returns `null` on malformed percent-encoding or invalid UTF-8.
 */
function percentDecodeStrict(raw: string): string | null {
  const bytes: number[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code >= 0x80) {
      return null;
    }
    if (code === 0x25) {
      if (i + 2 >= raw.length) {
        return null;
      }
      const h1 = raw.charCodeAt(i + 1);
      const h2 = raw.charCodeAt(i + 2);
      if (!isHexDigit(h1) || !isHexDigit(h2)) {
        return null;
      }
      bytes.push((hexValue(h1) << 4) | hexValue(h2));
      i += 2;
    } else {
      bytes.push(code);
    }
  }
  try {
    return textDecoder.decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
}

function removeDotSegments(path: string): string {
  const hadTrailingSlash = path.endsWith("/");
  const parts = path.split("/");
  const stack: string[] = [];
  let endsWithDot = false;

  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i]!;
    if (seg === "" || seg === ".") {
      if (seg === "." && i === parts.length - 1) {
        endsWithDot = true;
      }
      continue;
    }
    if (seg === "..") {
      if (stack.length > 0) {
        stack.pop();
      }
      if (i === parts.length - 1) {
        endsWithDot = true;
      }
      continue;
    }
    stack.push(seg);
  }

  if (stack.length === 0) {
    return "/";
  }
  const joined = `/${stack.join("/")}`;
  return hadTrailingSlash || endsWithDot ? `${joined}/` : joined;
}

export type CanonicalizePathResult =
  | { readonly ok: true; readonly canonicalPath: string }
  | { readonly ok: false; readonly reason: string };

/**
 * Canonicalizes a raw HTTP request-target path component per SCB v0.1 §6.3.
 */
export function canonicalizeRequestPath(rawPath: string): CanonicalizePathResult {
  if (typeof rawPath !== "string" || rawPath.length === 0 || !rawPath.startsWith("/")) {
    return { ok: false, reason: "request path must be non-empty and begin with '/'" };
  }
  if (rawPath.includes("#")) {
    return { ok: false, reason: "request path must not contain a fragment delimiter '#'" };
  }

  let normalized = "";
  for (let i = 0; i < rawPath.length; i += 1) {
    const code = rawPath.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || code >= 0x80 || code === 0x5c) {
      return {
        ok: false,
        reason: "request path contains forbidden control, non-ASCII, or backslash byte",
      };
    }
    if (code === 0x25) {
      if (i + 2 >= rawPath.length) {
        return { ok: false, reason: "request path contains truncated percent-encoding" };
      }
      const h1 = rawPath.charCodeAt(i + 1);
      const h2 = rawPath.charCodeAt(i + 2);
      if (!isHexDigit(h1) || !isHexDigit(h2)) {
        return { ok: false, reason: "request path contains invalid percent-encoding hex digits" };
      }
      const byte = (hexValue(h1) << 4) | hexValue(h2);
      if (
        byte <= 0x1f ||
        byte === 0x7f ||
        byte === 0x5c || // %5C backslash
        byte === 0x2f || // %2F encoded slash
        byte === 0x3f || // %3F encoded ?
        byte === 0x23 // %23 encoded #
      ) {
        return {
          ok: false,
          reason: `request path contains forbidden percent-encoded byte ${toUpperHexByte(byte)}`,
        };
      }
      if (isRfc3986Unreserved(byte)) {
        normalized += String.fromCharCode(byte);
      } else {
        normalized += toUpperHexByte(byte);
      }
      i += 2;
      continue;
    }
    normalized += rawPath[i]!;
  }

  // Reject semicolon path-parameter dot segments like `/v1/..;foo=bar/admin` (§6.3 Step 3).
  for (const seg of normalized.split("/")) {
    const semiIdx = seg.indexOf(";");
    if (semiIdx !== -1) {
      const prefix = seg.slice(0, semiIdx);
      if (prefix === "." || prefix === "..") {
        return {
          ok: false,
          reason: "request path contains semicolon-parameterized dot segment",
        };
      }
    }
  }

  // Collapse consecutive slashes (§6.3 Step 4) and resolve dot segments (§6.3 Step 5).
  const collapsed = normalized.replace(/\/{2,}/g, "/");
  const canonicalPath = removeDotSegments(collapsed);
  return { ok: true, canonicalPath };
}

function matchSingleSegment(seg: string, pattern: string): boolean {
  if (!pattern.includes("*")) {
    return seg === pattern;
  }
  // A segment made solely of "*" matches one non-empty path segment (§6.4).
  let onlyStars = true;
  for (let i = 0; i < pattern.length; i += 1) {
    if (pattern.charCodeAt(i) !== 42) {
      onlyStars = false;
      break;
    }
  }
  if (onlyStars) {
    return seg.length > 0;
  }

  let s = 0;
  let p = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (s < seg.length) {
    if (p < pattern.length && pattern.charCodeAt(p) === 42) {
      while (p < pattern.length && pattern.charCodeAt(p) === 42) {
        p += 1;
      }
      starIdx = p - 1;
      matchIdx = s;
    } else if (
      p < pattern.length &&
      pattern.charCodeAt(p) === seg.charCodeAt(s)
    ) {
      p += 1;
      s += 1;
    } else if (starIdx !== -1) {
      p = starIdx + 1;
      matchIdx += 1;
      s = matchIdx;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern.charCodeAt(p) === 42) {
    p += 1;
  }
  return p === pattern.length;
}

/**
 * Non-backtracking matcher for an SCB v0.1 `path-glob` (§6.4).
 *
 * Uses bounded segment-level dynamic programming and linear-time two-pointer
 * single-segment matching instead of JavaScript `RegExp` so adversarial
 * near-matching paths cannot trigger catastrophic backtracking.
 */
export function matchPathGlob(canonicalPath: string, glob: string): boolean {
  if (!isValidPathGlob(glob)) {
    throw new Error(`Invalid SCB path-glob: ${JSON.stringify(glob)}`);
  }
  if (!canonicalPath.startsWith("/")) {
    return false;
  }
  if (glob === "/") {
    return canonicalPath === "/";
  }

  const hasTrailingSlash = glob.endsWith("/");
  const body = hasTrailingSlash ? glob.slice(1, -1) : glob.slice(1);
  const globSegments: string[] = [];
  for (const seg of body.split("/")) {
    if (seg === "**" && globSegments[globSegments.length - 1] === "**") {
      continue;
    }
    globSegments.push(seg);
  }

  const pathEndsWithSlash = canonicalPath.endsWith("/");
  if (globSegments.length === 1 && globSegments[0] === "**") {
    return hasTrailingSlash ? pathEndsWithSlash : true;
  }

  const lastIsGlobstar = globSegments[globSegments.length - 1] === "**";
  if (lastIsGlobstar) {
    if (hasTrailingSlash && !pathEndsWithSlash) {
      return false;
    }
  } else if (hasTrailingSlash !== pathEndsWithSlash) {
    return false;
  }

  const pathSegments =
    canonicalPath === "/"
      ? []
      : pathEndsWithSlash
        ? canonicalPath.slice(1, -1).split("/")
        : canonicalPath.slice(1).split("/");

  const P = pathSegments.length;
  let dp = new Array<boolean>(P + 1).fill(false);
  dp[0] = true;

  for (let i = 0; i < globSegments.length; i += 1) {
    const gSeg = globSegments[i]!;
    const isLast = i === globSegments.length - 1;
    if (gSeg === "**") {
      for (let j = 1; j <= P; j += 1) {
        if (dp[j - 1] && (isLast || pathSegments[j - 1]!.length > 0)) {
          dp[j] = true;
        }
      }
    } else {
      const next = new Array<boolean>(P + 1).fill(false);
      for (let j = 0; j < P; j += 1) {
        if (dp[j] && matchSingleSegment(pathSegments[j]!, gSeg)) {
          next[j + 1] = true;
        }
      }
      dp = next;
    }
  }

  return dp[P] === true;
}

/**
 * Evaluates SCB v0.1 endpoint L7 rules (`deny`-before-`allow`) per §6.4.
 */
export function evaluateEndpointRules(
  rules: readonly ScbHttpRule[] | undefined,
  method: string,
  canonicalPath: string,
): boolean {
  if (!rules || rules.length === 0) {
    return true;
  }

  const ruleMatches = (rule: ScbHttpRule): boolean => {
    if (rule.methods && rule.methods.length > 0 && !rule.methods.includes(method)) {
      return false;
    }
    const paths = rule.paths && rule.paths.length > 0 ? rule.paths : ["/**"];
    return paths.some((glob) => matchPathGlob(canonicalPath, glob));
  };

  for (const rule of rules) {
    if (rule.action === "deny" && ruleMatches(rule)) {
      return false;
    }
  }

  const allowRules = rules.filter((r) => (r.action ?? "allow") === "allow");
  if (allowRules.length === 0) {
    return true;
  }
  return allowRules.some(ruleMatches);
}

function normalizeHostname(raw: string): string | null {
  let host = raw.toLowerCase();
  if (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  if (host.length === 0 || host.length > 253 || host.includes(":")) {
    return null;
  }
  const labels = host.split(".");
  if (!labels.every((l) => HOST_LABEL_RE.test(l))) {
    return null;
  }
  return host;
}

function parseAuthority(
  rawHost: string,
  defaultPort: number,
): { host: string; port: number } | null {
  if (typeof rawHost !== "string" || rawHost.length === 0) {
    return null;
  }
  const colonIdx = rawHost.indexOf(":");
  if (colonIdx === -1) {
    const host = normalizeHostname(rawHost);
    return host ? { host, port: defaultPort } : null;
  }
  // Reject IPv6 brackets or multiple colons (not valid SCB DNS hostnames).
  if (rawHost.indexOf(":", colonIdx + 1) !== -1) {
    return null;
  }
  const hostPart = rawHost.slice(0, colonIdx);
  const portPart = rawHost.slice(colonIdx + 1);
  if (!/^[0-9]+$/.test(portPart)) {
    return null;
  }
  const port = Number(portPart);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  const host = normalizeHostname(hostPart);
  return host ? { host, port } : null;
}

type PlaceholderOwner =
  | {
      readonly status: "active";
      readonly placeholder: string;
      readonly grant: ScbGrant;
      readonly credential: ScbCredentialDeclaration;
      readonly secretValue: string;
      readonly expiresAtMs: number | null;
    }
  | {
      readonly status: "tombstoned";
      readonly placeholder: string;
      readonly grantId: string;
      readonly reason: "expired" | "revoked";
    };

type ExtractedCandidate =
  | {
      readonly kind: "authorization";
      readonly headerIndex: number;
      readonly schemeLower: string;
      readonly rawScheme: string;
      readonly value: string;
      readonly nonCanonicalWhitespace: boolean;
    }
  | {
      readonly kind: "authorization_basic_username";
      readonly headerIndex: number;
      readonly value: string;
      readonly otherPart: string;
    }
  | {
      readonly kind: "authorization_basic_password";
      readonly headerIndex: number;
      readonly value: string;
      readonly otherPart: string;
    }
  | {
      readonly kind: "header";
      readonly headerIndex: number;
      readonly headerNameLower: string;
      readonly rawHeaderName: string;
      readonly prefix: string;
      readonly value: string;
    }
  | {
      readonly kind: "query";
      readonly segmentIndex: number;
      readonly param: string;
      readonly value: string;
    };

type ScheduledHeaderSub = {
  readonly headerIndex: number;
  readonly headerName: string;
  readonly newValue: string;
  readonly grantId: string;
};

type ScheduledQuerySub = {
  readonly segmentIndex: number;
  readonly param: string;
  readonly encodedValue: string;
  readonly grantId: string;
};

function trimOws(value: string): string {
  return value.replace(/^[ \t]+|[ \t]+$/g, "");
}

function endpointMatchesRequest(
  endpoint: ScbEndpointDeclaration,
  reqHost: string,
  reqPort: number,
): boolean {
  const port = endpoint.port ?? 443;
  return port === reqPort && hostMatchesPattern(reqHost, endpoint.host);
}

function endpointAuthorizesCredential(
  endpoint: ScbEndpointDeclaration,
  credId: string,
): boolean {
  return (
    endpoint.credentials === undefined || endpoint.credentials.includes(credId)
  );
}

function findPlaceholderOwner(
  owners: readonly PlaceholderOwner[],
  candidateValue: string,
): PlaceholderOwner | null {
  let matched: PlaceholderOwner | null = null;
  for (const owner of owners) {
    if (constantTimeEqual(owner.placeholder, candidateValue)) {
      // Keep scanning to avoid short-circuit timing side-channel.
      if (matched === null) {
        matched = owner;
      }
    }
  }
  return matched;
}

function placementMatchesCandidate(
  placement: ScbPlacement,
  candidate: ExtractedCandidate,
): boolean {
  switch (candidate.kind) {
    case "authorization":
      return (
        !candidate.nonCanonicalWhitespace &&
        placement.kind === "authorization" &&
        placement.scheme.toLowerCase() === candidate.schemeLower
      );
    case "authorization_basic_username":
      return placement.kind === "authorization_basic_username";
    case "authorization_basic_password":
      return placement.kind === "authorization_basic_password";
    case "header":
      return (
        placement.kind === "header" &&
        placement.name.toLowerCase() === candidate.headerNameLower &&
        (placement.prefix ?? "") === candidate.prefix
      );
    case "query":
      return placement.kind === "query" && placement.param === candidate.param;
  }
}

/**
 * Pure, transport-neutral SCB v0.1 HTTP request evaluator (§6.2–§6.5).
 *
 * Evaluates a single raw HTTP request against a sandbox session's active grants
 * and tombstones, enforcing authority reconciliation, strict RFC 3986 path
 * canonicalization, duplicate-slot detection, constant-time placeholder
 * matching, lifecycle expiry/revocation, L7 rules, and atomic substitution.
 */
export function evaluateScbHttpRequest(
  request: ScbHttpEvalRequest,
  sessionState: ScbEvalSessionState,
  options: ScbHttpEvalOptions = {},
): ScbHttpEvalDecision {
  const nowMs = options.nowMs === undefined ? Date.now() : options.nowMs;
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
    return reject(400, "scb_malformed_path", "invalid evaluation timestamp");
  }
  const caps = new Set<ScbCapability>(
    options.capabilities ?? DEFAULT_EVALUATOR_CAPABILITIES,
  );
  const scheme = request.scheme.toLowerCase();
  if (scheme !== "https" && scheme !== "http") {
    return reject(400, "scb_malformed_path", `unsupported scheme "${request.scheme}"`);
  }
  const defaultPort = scheme === "https" ? 443 : 80;
  const targetPort = request.port ?? defaultPort;
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    return reject(400, "scb_malformed_path", "invalid target port");
  }

  // Step 1a: Resolve and verify request authority (§6.2).
  const parsedAuth = parseAuthority(request.host, targetPort);
  if (!parsedAuth) {
    return reject(400, "scb_malformed_path", "malformed request host authority");
  }
  const reqHost = parsedAuth.host;
  const reqPort = parsedAuth.port;

  if (reqPort !== targetPort) {
    return reject(
      403,
      "scb_authority_mismatch",
      `request authority port ${reqPort} does not match transport port ${targetPort}`,
    );
  }
  if (scheme === "https" && request.sni !== undefined) {
    const normalizedSni = normalizeHostname(request.sni);
    if (!normalizedSni || normalizedSni !== reqHost) {
      return reject(
        403,
        "scb_authority_mismatch",
        "TLS SNI hostname does not match HTTP Host authority",
      );
    }
  }

  // Split rawPath into path component and optional raw query string.
  if (
    typeof request.rawPath !== "string" ||
    request.rawPath.length === 0 ||
    !request.rawPath.startsWith("/")
  ) {
    return reject(400, "scb_malformed_path", "request target must begin with '/'");
  }
  const hashIdx = request.rawPath.indexOf("#");
  if (hashIdx !== -1) {
    return reject(400, "scb_malformed_path", "request target must not contain '#'");
  }
  const qIdx = request.rawPath.indexOf("?");
  const rawPathOnly = qIdx === -1 ? request.rawPath : request.rawPath.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? null : request.rawPath.slice(qIdx + 1);

  // Build placeholder registry & inspected slot metadata from session state.
  const placeholderOwners: PlaceholderOwner[] = [];
  const allDeclaredHeaderNames = new Set<string>(STANDARD_API_KEY_HEADERS);
  const headerPrefixesByName = new Map<string, Set<string>>();
  const activeMatchingHeaderNames = new Set<string>();
  const allDeclaredQueryParams = new Set<string>();
  const activeMatchingQueryParams = new Set<string>();
  let needsPathCanonicalization = false;
  let hasBasicPlacementOnMatchingHost = false;

  const declareHeader = (name: string, prefix: string) => {
    allDeclaredHeaderNames.add(name);
    let prefixes = headerPrefixesByName.get(name);
    if (!prefixes) {
      prefixes = new Set<string>();
      headerPrefixesByName.set(name, prefixes);
    }
    prefixes.add(prefix);
  };

  // Register tombstoned placeholders before active owners so revocation always
  // fails closed (403 scb_grant_revoked) even if an external store supplies
  // conflicting state.
  for (const tombstone of sessionState.tombstones ?? []) {
    for (const ph of tombstone.placeholders) {
      placeholderOwners.push({
        status: "tombstoned",
        placeholder: ph,
        grantId: tombstone.grantId,
        reason: tombstone.reason,
      });
    }
    for (const header of tombstone.headers ?? []) {
      declareHeader(header.name.toLowerCase(), header.prefix ?? "");
    }
    if (caps.has("scb.query")) {
      for (const param of tombstone.queryParams ?? []) {
        allDeclaredQueryParams.add(param);
      }
    }
  }

  const activeGrants = sessionState.grants;
  for (const grant of activeGrants) {
    const mode = grant.mode ?? "placeholder";
    const expiresAtMs =
      grant.expires_at === null ? null : Date.parse(grant.expires_at);
    const matchingEndpoints = grant.profile.endpoints.filter((ep) =>
      endpointMatchesRequest(ep, reqHost, reqPort),
    );
    const matchesThisTarget = matchingEndpoints.length > 0;

    if (
      matchesThisTarget &&
      matchingEndpoints.some((ep) => ep.rules && ep.rules.length > 0)
    ) {
      needsPathCanonicalization = true;
    }

    for (const cred of grant.profile.credentials) {
      const binding = grant.bindings[cred.id];
      if (!binding) continue;

      for (const p of cred.placements) {
        if (p.kind === "header") {
          const lower = p.name.toLowerCase();
          declareHeader(lower, p.prefix ?? "");
          if (matchesThisTarget) {
            activeMatchingHeaderNames.add(lower);
          }
        } else if (p.kind === "query" && caps.has("scb.query")) {
          allDeclaredQueryParams.add(p.param);
          if (matchesThisTarget) {
            activeMatchingQueryParams.add(p.param);
          }
        } else if (
          matchesThisTarget &&
          (p.kind === "authorization_basic_password" ||
            p.kind === "authorization_basic_username")
        ) {
          hasBasicPlacementOnMatchingHost = true;
        }
      }

      if (
        mode === "placeholder" &&
        binding.placeholder &&
        binding.secret.kind === "inline"
      ) {
        placeholderOwners.push({
          status: "active",
          placeholder: binding.placeholder,
          grant,
          credential: cred,
          secretValue: binding.secret.value,
          expiresAtMs,
        });
      }
    }
  }

  // Step 1b: Canonicalize path when any matching active grant uses L7 rules (§6.3).
  let canonicalPath = rawPathOnly;
  if (needsPathCanonicalization) {
    const canon = canonicalizeRequestPath(rawPathOnly);
    if (!canon.ok) {
      return reject(400, "scb_malformed_path", canon.reason);
    }
    canonicalPath = canon.canonicalPath;
  }

  // Step 2: Extract inspected slots and enforce duplicate-slot rules (§6.5 Step 2).
  const headerCounts = new Map<string, number>();
  for (const [rawName] of request.rawHeaders) {
    const lower = rawName.toLowerCase();
    headerCounts.set(lower, (headerCounts.get(lower) ?? 0) + 1);
  }
  if ((headerCounts.get("authorization") ?? 0) > 1) {
    return reject(400, "scb_duplicate_slot", "duplicate Authorization header");
  }
  if ((headerCounts.get("proxy-authorization") ?? 0) > 1) {
    return reject(
      400,
      "scb_duplicate_slot",
      "duplicate Proxy-Authorization header",
    );
  }
  for (const boundHeader of activeMatchingHeaderNames) {
    if ((headerCounts.get(boundHeader) ?? 0) > 1) {
      return reject(
        400,
        "scb_duplicate_slot",
        `duplicate bound header "${boundHeader}"`,
      );
    }
  }

  const candidates: ExtractedCandidate[] = [];

  for (let i = 0; i < request.rawHeaders.length; i += 1) {
    const [rawName, rawValue] = request.rawHeaders[i]!;
    const lower = rawName.toLowerCase();

    if (lower === "authorization" || lower === "proxy-authorization") {
      const trimmed = trimOws(rawValue);
      const firstWs = trimmed.search(/[ \t]/);
      if (firstWs > 0) {
        const rawScheme = trimmed.slice(0, firstWs);
        const afterScheme = trimmed.slice(firstWs);
        const singleSpace =
          afterScheme.startsWith(" ") &&
          afterScheme.length > 1 &&
          afterScheme[1] !== " " &&
          afterScheme[1] !== "\t";
        const credentials = afterScheme.replace(/^[ \t]+/, "");
        const schemeLower = rawScheme.toLowerCase();

        if (lower === "authorization" && schemeLower === "basic") {
          if (!singleSpace) {
            // Still check raw credentials in case someone put a known placeholder after extra spaces.
            candidates.push({
              kind: "authorization",
              headerIndex: i,
              schemeLower,
              rawScheme,
              value: credentials,
              nonCanonicalWhitespace: true,
            });
          } else {
            const decoded = decodeStrictBase64Utf8(credentials);
            if (decoded === null) {
              if (hasBasicPlacementOnMatchingHost) {
                return reject(
                  400,
                  "scb_malformed_path",
                  "malformed Base64 in Basic Authorization header",
                );
              }
            } else {
              const colonIdx = decoded.indexOf(":");
              if (colonIdx !== -1) {
                const user = decoded.slice(0, colonIdx);
                const pass = decoded.slice(colonIdx + 1);
                if (user.length > 0) {
                  candidates.push({
                    kind: "authorization_basic_username",
                    headerIndex: i,
                    value: user,
                    otherPart: pass,
                  });
                }
                if (pass.length > 0) {
                  candidates.push({
                    kind: "authorization_basic_password",
                    headerIndex: i,
                    value: pass,
                    otherPart: user,
                  });
                }
              }
            }
          }
        } else if (credentials.length > 0) {
          candidates.push({
            kind: "authorization",
            headerIndex: i,
            schemeLower,
            rawScheme,
            value: credentials,
            nonCanonicalWhitespace: !singleSpace || lower === "proxy-authorization",
          });
        }
      }
      continue;
    }

    if (allDeclaredHeaderNames.has(lower)) {
      const trimmed = trimOws(rawValue);
      const prefixes = headerPrefixesByName.get(lower);
      let matchedDeclaredPrefix = false;
      if (prefixes) {
        for (const pref of prefixes) {
          if (pref.length === 0) {
            candidates.push({
              kind: "header",
              headerIndex: i,
              headerNameLower: lower,
              rawHeaderName: rawName,
              prefix: "",
              value: trimmed,
            });
            matchedDeclaredPrefix = true;
          } else if (trimmed.startsWith(pref)) {
            candidates.push({
              kind: "header",
              headerIndex: i,
              headerNameLower: lower,
              rawHeaderName: rawName,
              prefix: pref,
              value: trimmed.slice(pref.length),
            });
            matchedDeclaredPrefix = true;
          }
        }
      }
      if (!matchedDeclaredPrefix) {
        candidates.push({
          kind: "header",
          headerIndex: i,
          headerNameLower: lower,
          rawHeaderName: rawName,
          prefix: "",
          value: trimmed,
        });
      }
      // Also check whitespace-separated tail token for misbound prefix replay detection.
      const wsIdx = trimmed.search(/[ \t]/);
      if (wsIdx > 0) {
        const tail = trimmed.slice(wsIdx).replace(/^[ \t]+/, "");
        if (tail.length > 0) {
          candidates.push({
            kind: "header",
            headerIndex: i,
            headerNameLower: lower,
            rawHeaderName: rawName,
            prefix: trimmed.slice(0, trimmed.length - tail.length),
            value: tail,
          });
        }
      }
    }
  }

  // Step 2b: Query parameter slot extraction & duplicate/smuggling checks (§4.3.5).
  let querySegments: string[] | null = null;
  if (rawQuery !== null && caps.has("scb.query") && allDeclaredQueryParams.size > 0) {
    // Reject semicolon query-delimiter smuggling alongside a declared query param.
    if (rawQuery.includes(";")) {
      for (const semiToken of rawQuery.split(/[&;]/)) {
        const eqIdx = semiToken.indexOf("=");
        const rawKey = eqIdx === -1 ? semiToken : semiToken.slice(0, eqIdx);
        const decodedKey = rawKey.includes("%") ? percentDecodeStrict(rawKey) : rawKey;
        if (
          activeMatchingQueryParams.has(rawKey) ||
          (decodedKey !== null && activeMatchingQueryParams.has(decodedKey))
        ) {
          return reject(
            400,
            "scb_duplicate_slot",
            `semicolon query smuggling on bound parameter "${decodedKey ?? rawKey}"`,
          );
        }
      }
    }

    querySegments = rawQuery.split("&");
    const queryParamCounts = new Map<string, number>();

    for (let i = 0; i < querySegments.length; i += 1) {
      const seg = querySegments[i]!;
      const eqIdx = seg.indexOf("=");
      const rawKey = eqIdx === -1 ? seg : seg.slice(0, eqIdx);
      const rawVal = eqIdx === -1 ? "" : seg.slice(eqIdx + 1);

      if (rawKey.includes("%")) {
        const decodedKey = percentDecodeStrict(rawKey);
        if (decodedKey !== null && activeMatchingQueryParams.has(decodedKey)) {
          return reject(
            400,
            "scb_duplicate_slot",
            `percent-encoded alias for bound query parameter "${decodedKey}"`,
          );
        }
      }

      if (activeMatchingQueryParams.has(rawKey)) {
        const nextCount = (queryParamCounts.get(rawKey) ?? 0) + 1;
        queryParamCounts.set(rawKey, nextCount);
        if (nextCount > 1) {
          return reject(
            400,
            "scb_duplicate_slot",
            `duplicate bound query parameter "${rawKey}"`,
          );
        }
      }

      if (allDeclaredQueryParams.has(rawKey)) {
        const decodedVal = percentDecodeStrict(rawVal);
        if (decodedVal !== null && decodedVal.length > 0) {
          candidates.push({
            kind: "query",
            segmentIndex: i,
            param: rawKey,
            value: decodedVal,
          });
        }
      }
    }
  }

  // Step 3: Match known placeholders across ALL extracted candidates (§6.5 Step 3).
  const scheduledHeaderSubs = new Map<number, ScheduledHeaderSub>();
  const scheduledHeaderNames = new Map<string, string>();
  const scheduledBasicSubs = new Map<
    number,
    { headerName: string; user: string; pass: string }
  >();
  const scheduledQuerySubs = new Map<number, ScheduledQuerySub>();
  const matchedGrantIds = new Set<string>();
  const matchedEndpointsByGrant = new Map<string, Set<ScbEndpointDeclaration>>();

  for (const candidate of candidates) {
    const owner = findPlaceholderOwner(placeholderOwners, candidate.value);
    if (!owner) {
      continue;
    }

    // Plaintext check (§6.5 Step 3, SCB-06).
    if (scheme !== "https") {
      return reject(
        403,
        "scb_plaintext_refused",
        "SCB refuses to substitute credentials over plaintext HTTP",
      );
    }

    // Lifecycle check (§6.5 Step 3, SCB-08, SCB-09).
    if (owner.status === "tombstoned") {
      return reject(
        403,
        owner.reason === "revoked" ? "scb_grant_revoked" : "scb_grant_expired",
        `grant "${owner.grantId}" is ${owner.reason}`,
      );
    }
    if (owner.expiresAtMs !== null && nowMs >= owner.expiresAtMs) {
      return reject(
        403,
        "scb_grant_expired",
        `grant "${owner.grant.grant_id}" has expired`,
      );
    }

    // Endpoint check (§6.5 Step 3, SCB-04).
    // Valid profiles cannot contain overlapping endpoints for the same
    // credential (§4.2.3); collecting all matches and requiring every matching
    // endpoint to authorize ensures defense-in-depth fail-closed evaluation even
    // if an unvalidated grant reaches the evaluator directly.
    const matchingEndpoints = owner.grant.profile.endpoints.filter(
      (ep) =>
        endpointMatchesRequest(ep, reqHost, reqPort) &&
        endpointAuthorizesCredential(ep, owner.credential.id),
    );
    if (matchingEndpoints.length === 0) {
      return reject(
        403,
        "scb_placeholder_misbound",
        `placeholder for grant "${owner.grant.grant_id}" is not bound to ${reqHost}:${reqPort}`,
      );
    }

    // Placement check (§6.5 Step 3, SCB-05).
    const matchingPlacement = owner.credential.placements.find((p) =>
      placementMatchesCandidate(p, candidate),
    );
    if (!matchingPlacement) {
      return reject(
        403,
        "scb_placeholder_misbound",
        `placeholder for grant "${owner.grant.grant_id}" presented in undeclared slot`,
      );
    }

    // Check required capability for the matched placement.
    if (
      matchingPlacement.kind === "authorization_basic_username" &&
      !caps.has("scb.basic_username")
    ) {
      return reject(
        403,
        "scb_placeholder_misbound",
        "scb.basic_username capability is not enabled",
      );
    }
    if (matchingPlacement.kind === "query" && !caps.has("scb.query")) {
      return reject(
        403,
        "scb_placeholder_misbound",
        "scb.query capability is not enabled",
      );
    }

    // L7 rule check (§6.4, SCB-15, SCB-16): every matching endpoint must authorize.
    for (const matchingEndpoint of matchingEndpoints) {
      if (matchingEndpoint.rules && matchingEndpoint.rules.length > 0) {
        if (!caps.has("scb.l7_rules")) {
          return reject(
            403,
            "scb_endpoint_denied",
            "scb.l7_rules capability is not enabled",
          );
        }
        if (
          !evaluateEndpointRules(
            matchingEndpoint.rules,
            request.method,
            canonicalPath,
          )
        ) {
          return reject(
            403,
            "scb_endpoint_denied",
            `request ${request.method} ${canonicalPath} denied by endpoint rules`,
          );
        }
      }
    }

    // Schedule substitution.
    matchedGrantIds.add(owner.grant.grant_id);
    let grantMatchedEndpoints = matchedEndpointsByGrant.get(owner.grant.grant_id);
    if (!grantMatchedEndpoints) {
      grantMatchedEndpoints = new Set<ScbEndpointDeclaration>();
      matchedEndpointsByGrant.set(owner.grant.grant_id, grantMatchedEndpoints);
    }
    for (const matchingEndpoint of matchingEndpoints) {
      grantMatchedEndpoints.add(matchingEndpoint);
    }
    switch (candidate.kind) {
      case "authorization":
        scheduledHeaderNames.set(
          request.rawHeaders[candidate.headerIndex]![0].toLowerCase(),
          owner.grant.grant_id,
        );
        scheduledHeaderSubs.set(candidate.headerIndex, {
          headerIndex: candidate.headerIndex,
          headerName: request.rawHeaders[candidate.headerIndex]![0],
          newValue: `${candidate.rawScheme} ${owner.secretValue}`,
          grantId: owner.grant.grant_id,
        });
        break;
      case "authorization_basic_password": {
        let basic = scheduledBasicSubs.get(candidate.headerIndex);
        if (!basic) {
          basic = {
            headerName: request.rawHeaders[candidate.headerIndex]![0],
            user: candidate.otherPart,
            pass: owner.secretValue,
          };
          scheduledBasicSubs.set(candidate.headerIndex, basic);
        } else {
          basic.pass = owner.secretValue;
        }
        const reencoded = encodeBase64Bytes(
          textEncoder.encode(`${basic.user}:${basic.pass}`),
        );
        scheduledHeaderNames.set(
          basic.headerName.toLowerCase(),
          owner.grant.grant_id,
        );
        scheduledHeaderSubs.set(candidate.headerIndex, {
          headerIndex: candidate.headerIndex,
          headerName: basic.headerName,
          newValue: `Basic ${reencoded}`,
          grantId: owner.grant.grant_id,
        });
        break;
      }
      case "authorization_basic_username": {
        let basic = scheduledBasicSubs.get(candidate.headerIndex);
        if (!basic) {
          basic = {
            headerName: request.rawHeaders[candidate.headerIndex]![0],
            user: owner.secretValue,
            pass: candidate.otherPart,
          };
          scheduledBasicSubs.set(candidate.headerIndex, basic);
        } else {
          basic.user = owner.secretValue;
        }
        const reencoded = encodeBase64Bytes(
          textEncoder.encode(`${basic.user}:${basic.pass}`),
        );
        scheduledHeaderNames.set(
          basic.headerName.toLowerCase(),
          owner.grant.grant_id,
        );
        scheduledHeaderSubs.set(candidate.headerIndex, {
          headerIndex: candidate.headerIndex,
          headerName: basic.headerName,
          newValue: `Basic ${reencoded}`,
          grantId: owner.grant.grant_id,
        });
        break;
      }
      case "header":
        scheduledHeaderNames.set(
          candidate.rawHeaderName.toLowerCase(),
          owner.grant.grant_id,
        );
        scheduledHeaderSubs.set(candidate.headerIndex, {
          headerIndex: candidate.headerIndex,
          headerName: candidate.rawHeaderName,
          newValue: `${candidate.prefix}${owner.secretValue}`,
          grantId: owner.grant.grant_id,
        });
        break;
      case "query":
        scheduledQuerySubs.set(candidate.segmentIndex, {
          segmentIndex: candidate.segmentIndex,
          param: candidate.param,
          encodedValue: rfc3986PercentEncode(owner.secretValue),
          grantId: owner.grant.grant_id,
        });
        break;
    }
  }

  // Collect hop-by-hop header tokens nominated by guest `Connection` headers
  // (RFC 9110 §7.6.1) so guests cannot smuggle a `Connection: <companion>`
  // token that causes downstream transport scrubbing to strip an enforced
  // companion or injected header while retaining substituted auth.
  const connectionTokens = new Set<string>();
  for (const [rawName, rawValue] of request.rawHeaders) {
    if (rawName.toLowerCase() === "connection") {
      for (const token of rawValue.split(",")) {
        const trimmed = token.trim().toLowerCase();
        if (trimmed.length > 0) {
          connectionTokens.add(trimmed);
        }
      }
    }
  }

  // Step 3b & Step 4: Evaluate companion headers on matched placeholder grants
  // (scb.companion) and mode: "inject" grants (§6.5 Step 4, SCB-17).
  const injectHeadersToSet = new Map<
    string,
    { wireName: string; value: string; grantId: string; credId: string }
  >();
  const injectQueryToSet = new Map<
    string,
    { encodedValue: string; grantId: string; credId: string }
  >();

  if (scheme === "https" && matchedEndpointsByGrant.size > 0) {
    for (const grant of activeGrants) {
      const grantMatchedEndpoints = matchedEndpointsByGrant.get(grant.grant_id);
      if (
        (grant.mode ?? "placeholder") !== "placeholder" ||
        !grantMatchedEndpoints
      ) {
        continue;
      }
      for (const cred of grant.profile.credentials) {
        if (cred.companion !== true) {
          continue;
        }
        const binding = grant.bindings[cred.id];
        if (!binding || binding.secret.kind !== "inline") {
          continue;
        }
        const placement = cred.placements[0];
        if (!placement || placement.kind !== "header") {
          continue;
        }
        const matchingEndpoints = [...grantMatchedEndpoints].filter((ep) =>
          endpointAuthorizesCredential(ep, cred.id),
        );
        if (matchingEndpoints.length === 0) {
          continue;
        }
        if (!caps.has("scb.companion")) {
          return reject(
            403,
            "scb_placeholder_misbound",
            "scb.companion capability is not enabled",
          );
        }
        for (const ep of matchingEndpoints) {
          if (ep.rules && ep.rules.length > 0) {
            if (
              !caps.has("scb.l7_rules") ||
              !evaluateEndpointRules(ep.rules, request.method, canonicalPath)
            ) {
              return reject(
                403,
                "scb_endpoint_denied",
                `request ${request.method} ${canonicalPath} denied by companion endpoint rules`,
              );
            }
          }
        }
        const lower = placement.name.toLowerCase();
        if (connectionTokens.has(lower)) {
          return reject(
            400,
            "scb_duplicate_slot",
            `Connection header must not nominate bound companion header "${placement.name}"`,
          );
        }
        const phConflictGrant = scheduledHeaderNames.get(lower);
        if (phConflictGrant !== undefined) {
          return reject(
            403,
            "scb_grant_conflict",
            `conflicting companion header "${placement.name}" from grant "${grant.grant_id}" collides with placeholder header substitution from grant "${phConflictGrant}"`,
          );
        }
        const prev = injectHeadersToSet.get(lower);
        if (
          prev &&
          (prev.grantId !== grant.grant_id || prev.credId !== cred.id)
        ) {
          return reject(
            403,
            "scb_grant_conflict",
            `conflicting companion header "${placement.name}" between grants "${prev.grantId}" and "${grant.grant_id}"`,
          );
        }
        injectHeadersToSet.set(lower, {
          wireName: placement.name,
          value: `${placement.prefix ?? ""}${binding.secret.value}`,
          grantId: grant.grant_id,
          credId: cred.id,
        });
      }
    }
  }

  if (scheme === "https" && caps.has("scb.inject")) {
    for (const grant of activeGrants) {
      if ((grant.mode ?? "placeholder") !== "inject") {
        continue;
      }
      const expiresAtMs =
        grant.expires_at === null ? null : Date.parse(grant.expires_at);
      if (expiresAtMs !== null && nowMs >= expiresAtMs) {
        continue;
      }

      // Evaluate per credential using fail-closed conjunction across all
      // matching endpoints so a deny rule on one endpoint can never be
      // bypassed by another overlapping endpoint even on an unvalidated grant.
      for (const cred of grant.profile.credentials) {
        const binding = grant.bindings[cred.id];
        if (!binding || binding.secret.kind !== "inline") {
          continue;
        }
        const placement = cred.placements[0];
        if (!placement) {
          continue;
        }
        const matchingEndpoints = grant.profile.endpoints.filter(
          (ep) =>
            endpointMatchesRequest(ep, reqHost, reqPort) &&
            endpointAuthorizesCredential(ep, cred.id),
        );
        if (matchingEndpoints.length === 0) {
          continue;
        }
        let authorized = true;
        for (const ep of matchingEndpoints) {
          if (ep.rules && ep.rules.length > 0) {
            if (
              !caps.has("scb.l7_rules") ||
              !evaluateEndpointRules(ep.rules, request.method, canonicalPath)
            ) {
              authorized = false;
              break;
            }
          }
        }
        if (!authorized) {
          continue;
        }

        if (placement.kind === "authorization") {
          const wireScheme =
            placement.scheme.toLowerCase() === "bearer"
              ? "Bearer"
              : placement.scheme;
          const phConflictGrant = scheduledHeaderNames.get("authorization");
          if (phConflictGrant !== undefined) {
            return reject(
              403,
              "scb_grant_conflict",
              `conflicting inject grant "${grant.grant_id}" collides with placeholder substitution from grant "${phConflictGrant}" on Authorization`,
            );
          }
          const prev = injectHeadersToSet.get("authorization");
          if (
            prev &&
            (prev.grantId !== grant.grant_id || prev.credId !== cred.id)
          ) {
            return reject(
              403,
              "scb_grant_conflict",
              `conflicting inject grants "${prev.grantId}" and "${grant.grant_id}" on Authorization`,
            );
          }
          injectHeadersToSet.set("authorization", {
            wireName: "Authorization",
            value: `${wireScheme} ${binding.secret.value}`,
            grantId: grant.grant_id,
            credId: cred.id,
          });
          matchedGrantIds.add(grant.grant_id);
        } else if (placement.kind === "header") {
          const lower = placement.name.toLowerCase();
          if (connectionTokens.has(lower)) {
            return reject(
              400,
              "scb_duplicate_slot",
              `Connection header must not nominate bound injected header "${placement.name}"`,
            );
          }
          const phConflictGrant = scheduledHeaderNames.get(lower);
          if (phConflictGrant !== undefined) {
            return reject(
              403,
              "scb_grant_conflict",
              `conflicting inject grant "${grant.grant_id}" collides with placeholder substitution from grant "${phConflictGrant}" on header "${placement.name}"`,
            );
          }
          const prev = injectHeadersToSet.get(lower);
          if (
            prev &&
            (prev.grantId !== grant.grant_id || prev.credId !== cred.id)
          ) {
            return reject(
              403,
              "scb_grant_conflict",
              `conflicting inject grants "${prev.grantId}" and "${grant.grant_id}" on header "${placement.name}"`,
            );
          }
          injectHeadersToSet.set(lower, {
            wireName: placement.name,
            value: `${placement.prefix ?? ""}${binding.secret.value}`,
            grantId: grant.grant_id,
            credId: cred.id,
          });
          matchedGrantIds.add(grant.grant_id);
        } else if (placement.kind === "query" && caps.has("scb.query")) {
          const prev = injectQueryToSet.get(placement.param);
          if (
            prev &&
            (prev.grantId !== grant.grant_id || prev.credId !== cred.id)
          ) {
            return reject(
              403,
              "scb_grant_conflict",
              `conflicting inject grants "${prev.grantId}" and "${grant.grant_id}" on query param "${placement.param}"`,
            );
          }
          injectQueryToSet.set(placement.param, {
            encodedValue: rfc3986PercentEncode(binding.secret.value),
            grantId: grant.grant_id,
            credId: cred.id,
          });
          matchedGrantIds.add(grant.grant_id);
        }
      }
    }
  }

  // Step 5: Apply scheduled substitutions atomically to headers and outbound path.
  const outHeaders: ScbRawHeader[] = [];
  const replacedInjectHeaders = new Set<string>();

  for (let i = 0; i < request.rawHeaders.length; i += 1) {
    const [rawName, rawValue] = request.rawHeaders[i]!;
    const lower = rawName.toLowerCase();
    const phSub = scheduledHeaderSubs.get(i);
    if (phSub) {
      outHeaders.push([phSub.headerName, phSub.newValue]);
      continue;
    }
    const injSub = injectHeadersToSet.get(lower);
    if (injSub) {
      if (!replacedInjectHeaders.has(lower)) {
        outHeaders.push([injSub.wireName, injSub.value]);
        replacedInjectHeaders.add(lower);
      }
      continue;
    }
    outHeaders.push([rawName, rawValue]);
  }

  for (const [lower, injSub] of injectHeadersToSet.entries()) {
    if (!replacedInjectHeaders.has(lower)) {
      outHeaders.push([injSub.wireName, injSub.value]);
    }
  }

  // Build outbound path (using canonicalPath whenever §6.3 ran, per §6.3 note).
  let outQuery = rawQuery;
  if (scheduledQuerySubs.size > 0 && querySegments !== null) {
    const nextSegments = [...querySegments];
    for (const sub of scheduledQuerySubs.values()) {
      nextSegments[sub.segmentIndex] = `${sub.param}=${sub.encodedValue}`;
    }
    outQuery = nextSegments.join("&");
  }
  if (injectQueryToSet.size > 0) {
    const segs = outQuery !== null && outQuery.length > 0 ? outQuery.split("&") : [];
    for (const [param, inj] of injectQueryToSet.entries()) {
      const idx = segs.findIndex((s) => {
        const eq = s.indexOf("=");
        return (eq === -1 ? s : s.slice(0, eq)) === param;
      });
      const entry = `${param}=${inj.encodedValue}`;
      if (idx !== -1) {
        segs[idx] = entry;
      } else {
        segs.push(entry);
      }
    }
    outQuery = segs.join("&");
  }

  const outPath =
    outQuery === null
      ? needsPathCanonicalization
        ? canonicalPath
        : rawPathOnly
      : `${needsPathCanonicalization ? canonicalPath : rawPathOnly}?${outQuery}`;

  return {
    action: "forward",
    host: reqHost,
    port: reqPort,
    path: outPath,
    headers: outHeaders,
    matchedGrantIds: [...matchedGrantIds].sort(),
  };
}

function canonicalizeRuleKey(rule: ScbHttpRule): string {
  const action = rule.action ?? "allow";
  const methods =
    rule.methods && rule.methods.length > 0
      ? [...new Set(rule.methods)].sort()
      : null;
  const paths =
    rule.paths && rule.paths.length > 0
      ? [...new Set(rule.paths)].sort()
      : ["/**"];
  return JSON.stringify({ action, methods, paths });
}

function rulesDoNotWiden(
  oldRules: readonly ScbHttpRule[] | undefined,
  nextRules: readonly ScbHttpRule[] | undefined,
): boolean {
  const prev = oldRules ?? [];
  const next = nextRules ?? [];
  // Unrestricted original endpoint allows any narrowing rule set on refresh.
  if (prev.length === 0) {
    return true;
  }
  // Removing all rules on a previously restricted endpoint widens access.
  if (next.length === 0) {
    return false;
  }

  const prevAllows = new Set(
    prev
      .filter((r) => (r.action ?? "allow") === "allow")
      .map(canonicalizeRuleKey),
  );
  const nextAllows = new Set(
    next
      .filter((r) => (r.action ?? "allow") === "allow")
      .map(canonicalizeRuleKey),
  );
  const prevDenies = new Set(
    prev.filter((r) => r.action === "deny").map(canonicalizeRuleKey),
  );
  const nextDenies = new Set(
    next.filter((r) => r.action === "deny").map(canonicalizeRuleKey),
  );

  // Every original deny rule must remain present (adding extra denies is allowed).
  for (const denyKey of prevDenies) {
    if (!nextDenies.has(denyKey)) {
      return false;
    }
  }

  // If original had explicit allow rules, refreshed allow rules must be a
  // non-empty subset of the original allow rules (no new or widened allow rules,
  // and cannot drop all allow rules to revert to allow-by-default).
  if (prevAllows.size > 0) {
    if (nextAllows.size === 0) {
      return false;
    }
    for (const allowKey of nextAllows) {
      if (!prevAllows.has(allowKey)) {
        return false;
      }
    }
  }

  return true;
}

function endpointAuthorizedCredentialIds(
  ep: ScbEndpointDeclaration,
  grant: ScbGrant,
): Set<string> {
  if (ep.credentials !== undefined) {
    return new Set(ep.credentials);
  }
  return new Set(grant.profile.credentials.map((c) => c.id));
}

function placementCanonicalKey(p: ScbPlacement): string {
  switch (p.kind) {
    case "authorization":
      return `authorization:${p.scheme.toLowerCase()}`;
    case "authorization_basic_password":
      return "authorization_basic_password";
    case "authorization_basic_username":
      return "authorization_basic_username";
    case "header":
      return `header:${p.name.toLowerCase()}:${p.prefix ?? ""}`;
    case "query":
      return `query:${p.param}`;
    case "path_template":
      return `path_template:${p.pattern}`;
    case "aws_sigv4":
      return `aws_sigv4:${p.service}:${p.region}`;
  }
}

function collectGrantPlaceholders(grant: ScbGrant): string[] {
  const out: string[] = [];
  for (const binding of Object.values(grant.bindings)) {
    if (binding?.placeholder) {
      out.push(binding.placeholder);
    }
  }
  return out;
}

/**
 * Builds the tombstone to store when `grant` expires or is revoked. Besides the
 * placeholders it keeps the `header` and `query` slots the grant declared, so a
 * replayed placeholder is still found there after the grant is gone (§6.5 Step 2).
 */
export function createScbGrantTombstone(
  grant: ScbGrant,
  reason: ScbSessionTombstone["reason"],
): ScbSessionTombstone {
  const placements = grant.profile.credentials.flatMap((c) => c.placements);
  const headers = placements.flatMap((p) =>
    p.kind === "header"
      ? [{ name: p.name, ...(p.prefix ? { prefix: p.prefix } : {}) }]
      : [],
  );
  const queryParams = placements.flatMap((p) =>
    p.kind === "query" ? [p.param] : [],
  );
  return {
    grantId: grant.grant_id,
    placeholders: collectGrantPlaceholders(grant),
    ...(headers.length > 0 ? { headers } : {}),
    ...(queryParams.length > 0 ? { queryParams } : {}),
    reason,
  };
}

function findProfileEndpointOverlap(grant: ScbGrant): string | null {
  const eps = grant.profile.endpoints;
  for (let i = 0; i < eps.length; i += 1) {
    const epA = eps[i]!;
    const portA = epA.port ?? 443;
    const credsA = endpointAuthorizedCredentialIds(epA, grant);
    for (let j = i + 1; j < eps.length; j += 1) {
      const epB = eps[j]!;
      const portB = epB.port ?? 443;
      if (portA !== portB || !hostsOverlap(epA.host, epB.host)) {
        continue;
      }
      const credsB = endpointAuthorizedCredentialIds(epB, grant);
      for (const cid of credsB) {
        if (credsA.has(cid)) {
          return `grant "${grant.grant_id}" declares overlapping endpoints "${epA.host}:${portA}" and "${epB.host}:${portB}" authorizing credential "${cid}" (§4.2.3)`;
        }
      }
    }
  }
  return null;
}

/**
 * Checks SCB v0.1 §7.2 automated **In-Place Refresh** invariants when rotating
 * a secret or extending TTL on an existing active grant sharing `grant_id`:
 * - Requires an existing active grant (`existing !== null`); automated Refresh
 *   MUST NOT revive a previously revoked `grant_id` (placeholder or inject).
 * - Mode and all bound placeholders MUST remain identical and MUST NOT collide
 *   with any tombstoned placeholder.
 * - Credential placements MUST NOT widen, and `next` MUST NOT declare
 *   overlapping endpoints authorizing the same credential on the same port.
 * - Endpoints, authorized credentials per endpoint, and L7 rules MUST NOT widen
 *   (every refreshed endpoint must be covered by an existing endpoint on the
 *   same port and satisfy non-widening L7 rules against every overlapping
 *   existing endpoint).
 */
export function validateScbInPlaceRefresh(
  existing: ScbGrant | null,
  next: ScbGrant,
  options: ValidateInPlaceRefreshOptions = {},
): ValidateInPlaceRefreshResult {
  const reasons: string[] = [];
  const tombstones = options.tombstones ?? [];
  const tombstonedPlaceholders = new Set(
    tombstones.flatMap((t) => t.placeholders),
  );

  for (const ph of collectGrantPlaceholders(next)) {
    if (tombstonedPlaceholders.has(ph)) {
      reasons.push(
        `in-place refresh cannot reuse permanently tombstoned placeholder on grant "${next.grant_id}" (§7.2)`,
      );
      break;
    }
  }

  if (existing === null) {
    const wasRevoked = tombstones.some(
      (t) => t.reason === "revoked" && t.grantId === next.grant_id,
    );
    if (wasRevoked) {
      reasons.push(
        `in-place refresh cannot revive previously revoked grant "${next.grant_id}" (§7.2)`,
      );
    } else {
      reasons.push(
        `in-place refresh requires an existing active grant for "${next.grant_id}" (§7.2)`,
      );
    }
    return { ok: false, error: "scb_grant_conflict", reasons };
  }

  const existingMode = existing.mode ?? "placeholder";
  const nextMode = next.mode ?? "placeholder";

  if (existing.grant_id !== next.grant_id) {
    reasons.push("in-place refresh requires identical grant_id");
  }
  if (existingMode !== nextMode) {
    reasons.push(
      `in-place refresh cannot change mode from "${existingMode}" to "${nextMode}" (§7.2)`,
    );
  }

  if (existingMode === "placeholder" && nextMode === "placeholder") {
    const existingCredIds = Object.keys(existing.bindings).sort();
    const nextCredIds = Object.keys(next.bindings).sort();
    if (
      existingCredIds.length !== nextCredIds.length ||
      existingCredIds.some((id, idx) => id !== nextCredIds[idx])
    ) {
      reasons.push(
        "in-place refresh cannot add or remove bound credentials on the same grant_id (§7.2)",
      );
    } else {
      for (const credId of existingCredIds) {
        const oldPh = existing.bindings[credId]?.placeholder;
        const newPh = next.bindings[credId]?.placeholder;
        if (oldPh !== newPh) {
          reasons.push(
            `in-place refresh cannot change placeholder for credential "${credId}" (§7.2)`,
          );
        }
      }
    }
  }

  // Placements on any credential must not widen during refresh.
  const oldCredById = new Map(existing.profile.credentials.map((c) => [c.id, c]));
  for (const nextCred of next.profile.credentials) {
    const oldCred = oldCredById.get(nextCred.id);
    if (!oldCred) {
      reasons.push(
        `in-place refresh cannot add credential "${nextCred.id}" (§7.2)`,
      );
      continue;
    }
    if ((oldCred.companion === true) !== (nextCred.companion === true)) {
      reasons.push(
        `in-place refresh cannot change companion status for credential "${nextCred.id}" (§7.2)`,
      );
    }
    const oldPlacements = new Set(oldCred.placements.map(placementCanonicalKey));
    for (const p of nextCred.placements) {
      if (!oldPlacements.has(placementCanonicalKey(p))) {
        reasons.push(
          `in-place refresh cannot add placement "${p.kind}" to credential "${nextCred.id}" (§7.2)`,
        );
      }
    }
  }

  const nextOverlap = findProfileEndpointOverlap(next);
  if (nextOverlap !== null) {
    reasons.push(nextOverlap);
  }

  // Because overlapping endpoints within a single profile are rejected at
  // admission (§4.2.3), each (port, credential) endpoint is directly covered
  // without first-match shadow analysis. Checking both coverage and all
  // overlapping existing endpoints keeps refresh sound in both placeholder and
  // inject modes even if an unvalidated existing grant is passed.
  for (const nextEp of next.profile.endpoints) {
    const nextPort = nextEp.port ?? 443;
    const nextCreds = endpointAuthorizedCredentialIds(nextEp, next);

    for (const credId of nextCreds) {
      const oldEpsForCred = existing.profile.endpoints.filter(
        (oldEp) =>
          (oldEp.port ?? 443) === nextPort &&
          endpointAuthorizedCredentialIds(oldEp, existing).has(credId),
      );

      const covered = oldEpsForCred.some((oldEp) =>
        hostPatternCovers(oldEp.host, nextEp.host),
      );
      if (!covered) {
        reasons.push(
          `in-place refresh cannot widen endpoint "${nextEp.host}:${nextPort}" or authorize credential "${credId}" beyond existing grant (§7.2)`,
        );
        continue;
      }

      const overlappingOld = oldEpsForCred.filter((oldEp) =>
        hostsOverlap(oldEp.host, nextEp.host),
      );
      const rulesSafe = overlappingOld.every((oldEp) =>
        rulesDoNotWiden(oldEp.rules, nextEp.rules),
      );
      if (!rulesSafe) {
        reasons.push(
          `in-place refresh cannot widen L7 rules on "${nextEp.host}:${nextPort}" for credential "${credId}" beyond existing grant (§7.2)`,
        );
      }
    }

    // Companion headers enforce tenant/billing restrictions on an endpoint:
    // automated in-place refresh must not drop a bound companion credential
    // while keeping a triggering placeholder credential on an overlapping endpoint.
    const nextNonCompanionCreds = [...nextCreds].filter(
      (cid) => oldCredById.get(cid)?.companion !== true,
    );
    if (nextNonCompanionCreds.length > 0) {
      for (const oldEp of existing.profile.endpoints) {
        if (
          (oldEp.port ?? 443) !== nextPort ||
          !hostsOverlap(oldEp.host, nextEp.host)
        ) {
          continue;
        }
        const oldCreds = endpointAuthorizedCredentialIds(oldEp, existing);
        const sharesPlaceholder = nextNonCompanionCreds.some((cid) =>
          oldCreds.has(cid),
        );
        if (!sharesPlaceholder) {
          continue;
        }
        for (const oldCredId of oldCreds) {
          if (
            oldCredById.get(oldCredId)?.companion === true &&
            Object.prototype.hasOwnProperty.call(existing.bindings, oldCredId) &&
            !nextCreds.has(oldCredId)
          ) {
            reasons.push(
              `in-place refresh cannot drop companion credential "${oldCredId}" from "${nextEp.host}:${nextPort}" (§7.2)`,
            );
          }
        }
      }
    }
  }

  return reasons.length > 0
    ? { ok: false, error: "scb_grant_conflict", reasons }
    : { ok: true };
}

/**
 * Checks SCB v0.1 §7.2 explicit authenticated **Owner Replace** invariants when
 * replacing a sandbox session's declarative grant set:
 * - Revoked/tombstoned placeholders remain permanently tombstoned (`403`) for
 *   the session lifetime and MUST NEVER be reused under any grant_id.
 * - A previously revoked `grant_id` MAY be re-applied ONLY with newly minted
 *   placeholder(s) distinct from all active and tombstoned placeholders (or in
 *   `mode: "inject"` after prior connections were retired on revocation), while
 *   retaining all prior tombstoned placeholders.
 * - If an active `grant_id` retains any existing placeholder, it is treated as
 *   an in-place refresh and MUST obey §7.2 no-widening rules; if replaced with
 *   fresh placeholder(s) (or removed), the old placeholder(s) are tombstoned
 *   and prior connections tagged with that `grant_id` must be retired.
 */
export function validateScbOwnerReplace(
  existingGrants: readonly ScbGrant[],
  nextGrants: readonly ScbGrant[],
  tombstones: readonly ScbSessionTombstone[] = [],
): ValidateOwnerReplaceResult {
  const reasons: string[] = [];
  const tombstonedPlaceholders = new Set(
    tombstones.flatMap((t) => t.placeholders),
  );
  const existingById = new Map(existingGrants.map((g) => [g.grant_id, g]));
  const existingPlaceholderOwner = new Map<string, string>();
  for (const oldGrant of existingGrants) {
    for (const ph of collectGrantPlaceholders(oldGrant)) {
      existingPlaceholderOwner.set(ph, oldGrant.grant_id);
    }
  }
  const seenNextPlaceholders = new Map<string, string>();
  const newlyTombstoned: ScbSessionTombstone[] = [];
  const retireGrantIds = new Set<string>();

  for (const nextGrant of nextGrants) {
    const overlap = findProfileEndpointOverlap(nextGrant);
    if (overlap !== null) {
      reasons.push(overlap);
    }

    const nextPlaceholders = collectGrantPlaceholders(nextGrant);
    for (const ph of nextPlaceholders) {
      if (tombstonedPlaceholders.has(ph)) {
        reasons.push(
          `owner replace cannot reuse permanently tombstoned placeholder on grant "${nextGrant.grant_id}" (§7.2)`,
        );
        break;
      }
      const priorOwnerGrantId = existingPlaceholderOwner.get(ph);
      if (
        priorOwnerGrantId !== undefined &&
        priorOwnerGrantId !== nextGrant.grant_id
      ) {
        reasons.push(
          `owner replace cannot migrate active placeholder from grant "${priorOwnerGrantId}" to grant "${nextGrant.grant_id}" (§7.2)`,
        );
        break;
      }
      const duplicateGrantId = seenNextPlaceholders.get(ph);
      if (duplicateGrantId !== undefined) {
        reasons.push(
          `owner replace cannot reuse placeholder across grants "${duplicateGrantId}" and "${nextGrant.grant_id}" (§7.2)`,
        );
        break;
      }
      seenNextPlaceholders.set(ph, nextGrant.grant_id);
    }

    const prev = existingById.get(nextGrant.grant_id);
    if (prev) {
      const prevPlaceholders = collectGrantPlaceholders(prev);
      const prevPhSet = new Set(prevPlaceholders);
      const retainsActivePlaceholder = nextPlaceholders.some((ph) =>
        prevPhSet.has(ph),
      );
      if (retainsActivePlaceholder) {
        const refresh = validateScbInPlaceRefresh(prev, nextGrant, {
          tombstones,
        });
        if (!refresh.ok) {
          reasons.push(...refresh.reasons);
        }
      } else {
        if (prevPlaceholders.length > 0) {
          newlyTombstoned.push(createScbGrantTombstone(prev, "revoked"));
          retireGrantIds.add(prev.grant_id);
        } else {
          // Both inject (or mode transition without prior placeholders): retire
          // prior connections whenever the replacement is not a non-widening refresh.
          const refresh = validateScbInPlaceRefresh(prev, nextGrant, {
            tombstones,
          });
          if (!refresh.ok) {
            retireGrantIds.add(prev.grant_id);
          }
        }
      }
    }
  }

  if (reasons.length > 0) {
    return { ok: false, error: "scb_grant_conflict", reasons };
  }

  const nextIds = new Set(nextGrants.map((g) => g.grant_id));
  for (const oldGrant of existingGrants) {
    if (!nextIds.has(oldGrant.grant_id)) {
      newlyTombstoned.push(createScbGrantTombstone(oldGrant, "revoked"));
      retireGrantIds.add(oldGrant.grant_id);
    }
  }

  return {
    ok: true,
    newlyTombstoned,
    retireGrantIds: [...retireGrantIds].sort(),
  };
}
