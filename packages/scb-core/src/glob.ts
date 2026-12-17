// SCB v0.1 path-glob to RE2 compiler and host-pattern overlap utilities.

const PCHAR_GLOB_SEGMENT_RE = /^[A-Za-z0-9\-._~*!$&'()+,;=:@]+$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ALL_DIGITS_RE = /^[0-9]+$/;

export function escapeRe2(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Validates an SCB v0.1 `path-glob` (spec §4.1).
 */
export function isValidPathGlob(glob: string): boolean {
  if (typeof glob !== "string" || !glob.startsWith("/")) {
    return false;
  }
  if (glob === "/") {
    return true;
  }
  const hasTrailingSlash = glob.endsWith("/");
  const body = hasTrailingSlash ? glob.slice(1, -1) : glob.slice(1);
  if (body.length === 0) {
    // "//" is invalid
    return false;
  }
  const rawSegments = body.split("/");
  for (const seg of rawSegments) {
    if (seg.length === 0) {
      return false;
    }
    if (seg === "**") {
      continue;
    }
    if (!PCHAR_GLOB_SEGMENT_RE.test(seg)) {
      return false;
    }
  }
  return true;
}

/**
 * Compiles a validated SCB v0.1 `path-glob` (spec §4.1, §6.4) into an anchored
 * RE2 regular expression (no lookahead, lookbehind, or backreferences).
 */
export function compilePathGlobToRe2(glob: string): string {
  if (!isValidPathGlob(glob)) {
    throw new Error(`Invalid SCB path-glob: ${JSON.stringify(glob)}`);
  }
  if (glob === "/") {
    return "^/$";
  }

  const hasTrailingSlash = glob.endsWith("/");
  const body = hasTrailingSlash ? glob.slice(1, -1) : glob.slice(1);
  const rawSegments = body.split("/");

  // Collapse adjacent "**" segments so RE2 compilation stays linear and minimal.
  const segments: string[] = [];
  for (const seg of rawSegments) {
    if (seg === "**" && segments[segments.length - 1] === "**") {
      continue;
    }
    segments.push(seg);
  }

  if (segments.length === 1 && segments[0] === "**") {
    return hasTrailingSlash ? "^/(?:.*/)?$" : "^/.*$";
  }

  const compileSegment = (seg: string): string => {
    if (!seg.includes("*")) {
      return escapeRe2(seg);
    }
    // A segment made solely of "*" matches one non-empty path segment (§6.4).
    if (/^\*+$/.test(seg)) {
      return "[^/]+";
    }
    const parts = seg.split(/\*+/);
    return parts.map(escapeRe2).join("[^/]*");
  };

  let out = "^/";
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i]!;
    const isFirst = i === 0;
    const isLast = i === segments.length - 1;
    const prevWasGlobstar = i > 0 && segments[i - 1] === "**";

    if (seg === "**") {
      if (isFirst) {
        out += "(?:[^/]+/)*";
      } else if (isLast) {
        out += hasTrailingSlash ? "/(?:.*/)?" : "(?:/.*)?";
      } else {
        out += "/(?:[^/]+/)*";
      }
    } else {
      if (!isFirst && !prevWasGlobstar) {
        out += "/";
      }
      out += compileSegment(seg);
    }
  }

  if (hasTrailingSlash && segments[segments.length - 1] !== "**") {
    out += "/";
  }

  out += "$";
  return out;
}

/**
 * Validates an SCB v0.1 `host-pattern` (spec §4.1).
 * Rejects uppercase letters, trailing dots, bare `*`, single-label wildcards
 * (`*.com`), and IPv4/IPv6 wildcard forms.
 */
export function isValidHostPattern(host: string): boolean {
  if (typeof host !== "string" || host.length === 0 || host.length > 253) {
    return false;
  }
  if (host.endsWith(".") || host.startsWith(".") || host.includes(":")) {
    return false;
  }
  if (host.startsWith("*.")) {
    const suffix = host.slice(2);
    const labels = suffix.split(".");
    // wildcard-host requires at least two labels after "*." (§4.1)
    if (labels.length < 2) {
      return false;
    }
    if (!labels.every((l) => LABEL_RE.test(l))) {
      return false;
    }
    // Reject IPv4-like wildcard forms (e.g. *.1.2.3) whose TLD is numeric.
    if (ALL_DIGITS_RE.test(labels[labels.length - 1]!)) {
      return false;
    }
    return true;
  }
  if (host.includes("*")) {
    return false;
  }
  const labels = host.split(".");
  return labels.every((l) => LABEL_RE.test(l));
}

/**
 * Returns true if exact hostname `reqHost` matches `pattern` per SCB §6.2.
 */
export function hostMatchesPattern(reqHost: string, pattern: string): boolean {
  const host = reqHost.toLowerCase();
  const pat = pattern.toLowerCase();
  if (host.length === 0 || host.startsWith(".") || host.endsWith(".")) {
    return false;
  }
  const hostLabels = host.split(".");
  if (!hostLabels.every((l) => LABEL_RE.test(l))) {
    return false;
  }
  if (pat === "*") {
    return true;
  }
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(1); // includes leading "."
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === pat;
}

/**
 * Returns true if `outerPattern` completely covers every hostname matched by
 * `innerPattern` (used for outer firewall composition checks per SCB §3.1).
 */
export function hostPatternCovers(
  outerPattern: string,
  innerPattern: string,
): boolean {
  const outer = outerPattern.toLowerCase();
  const inner = innerPattern.toLowerCase();
  if (outer === "*") {
    return true;
  }
  if (outer === inner) {
    return true;
  }
  if (outer.startsWith("*.")) {
    const outerSuffix = outer.slice(1); // ".example.com"
    if (inner.startsWith("*.")) {
      const innerSuffix = inner.slice(1); // ".sub.example.com"
      return (
        innerSuffix === outerSuffix || innerSuffix.endsWith(outerSuffix)
      );
    }
    return inner.endsWith(outerSuffix) && inner.length > outerSuffix.length;
  }
  return false;
}

/**
 * Returns true if two SCB v0.1 host patterns can match at least one common
 * hostname (used for `inject` / `ambient` conflict detection per §6.1 Step 5).
 */
export function hostsOverlap(a: string, b: string): boolean {
  const left = a.toLowerCase();
  const right = b.toLowerCase();
  if (left.length === 0 || right.length === 0) {
    return false;
  }
  if (left === "*" || right === "*") {
    return true;
  }
  const leftWild = left.startsWith("*.");
  const rightWild = right.startsWith("*.");

  if (!leftWild && !rightWild) {
    return left === right;
  }
  if (!leftWild && rightWild) {
    return hostMatchesPattern(left, right);
  }
  if (leftWild && !rightWild) {
    return hostMatchesPattern(right, left);
  }

  // Both are wildcards: *.sa and *.sb overlap iff sa === sb or one is a
  // subdomain suffix of the other (since *.example.com matches a.b.example.com).
  const sa = left.slice(2);
  const sb = right.slice(2);
  return (
    sa === sb ||
    sa.endsWith(`.${sb}`) ||
    sb.endsWith(`.${sa}`)
  );
}
