// Streaming Node HTTPS upstream transport with DNS-pinned private-IP SSRF
// blocking, hop-by-hop header scrubbing, and redirect: manual semantics (RFC 0002 §4.6).

import { lookup as dnsLookup } from "node:dns";
import { request as httpsRequest } from "node:https";
import { isIP, isIPv4, isIPv6 } from "node:net";
import { hostMatchesPattern } from "../../../scb-core/src/index.ts";
import type { ScbRawHeader } from "../../../scb-core/src/types.ts";
import type {
  UpstreamNodeRequest,
  UpstreamNodeResponse,
  UpstreamNodeTransport,
} from "./types.ts";

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

const INTERNAL_VERCEL_HEADERS = new Set([
  "vercel-sandbox-oidc-token",
  "x-vercel-oidc-token",
  "vercel-forwarded-host",
  "vercel-forwarded-port",
  "vercel-forwarded-scheme",
  "vercel-forwarded-path",
]);

function parseIpv4ToUint32(ip: string): number | null {
  if (!isIPv4(ip)) {
    return null;
  }
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0]! << 24) >>> 0) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0;
}

function isBlockedIpv4(ip: string): boolean {
  const n = parseIpv4ToUint32(ip);
  if (n === null) {
    return true;
  }
  const first = n >>> 24;
  const second = (n >>> 16) & 0xff;
  const third = (n >>> 8) & 0xff;

  if (first === 0) return true; // 0.0.0.0/8 unspecified
  if (first === 10) return true; // 10.0.0.0/8 RFC 1918
  if (first === 100 && second >= 64 && second <= 127) return true; // 100.64.0.0/10 CGNAT
  if (first === 127) return true; // 127.0.0.0/8 loopback
  if (first === 169 && second === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (first === 172 && second >= 16 && second <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (first === 192 && second === 0 && third === 0) return true; // 192.0.0.0/24
  if (first === 192 && second === 0 && third === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (first === 192 && second === 168) return true; // 192.168.0.0/16 RFC 1918
  if (first === 198 && (second === 18 || second === 19)) return true; // 198.18.0.0/15
  if (first === 198 && second === 51 && third === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (first === 203 && second === 0 && third === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (first >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
  return false;
}

function expandIpv6Groups(raw: string): number[] | null {
  const zoneIdx = raw.indexOf("%");
  const clean = (zoneIdx === -1 ? raw : raw.slice(0, zoneIdx)).toLowerCase();
  if (!isIPv6(clean)) {
    return null;
  }

  // Handle embedded IPv4 tail like ::ffff:127.0.0.1.
  let working = clean;
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4ToUint32(working.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split("::");
  if (halves.length > 2) {
    return null;
  }
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;

  const full = [
    ...left,
    ...Array.from({ length: Math.max(0, missing) }, () => "0"),
    ...right,
  ];
  if (full.length !== 8) return null;

  const groups: number[] = [];
  for (const hex of full) {
    if (!/^[0-9a-f]{1,4}$/.test(hex)) return null;
    groups.push(parseInt(hex, 16));
  }
  return groups;
}

/**
 * Returns true if `ip` is a loopback, link-local, RFC 1918 private, ULA, CGNAT,
 * unspecified, multicast, or IPv4-mapped private IP address.
 */
export function isBlockedUpstreamIp(ip: string): boolean {
  if (isIPv4(ip)) {
    return isBlockedIpv4(ip);
  }
  const groups = expandIpv6Groups(ip);
  if (!groups) {
    return true;
  }
  const allZero = groups.every((g) => g === 0);
  if (allZero) return true; // ::/128 unspecified
  const isLoopback =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 1;
  if (isLoopback) return true; // ::1/128

  // IPv4-mapped ::ffff:0:0/96 -> inspect embedded IPv4 address.
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const v4 = `${groups[6]! >> 8}.${groups[6]! & 0xff}.${groups[7]! >> 8}.${groups[7]! & 0xff}`;
    return isBlockedIpv4(v4);
  }

  // IPv4-compatible ::/96 (deprecated, block any private embedded v4).
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0
  ) {
    return true;
  }

  // NAT64 well-known prefix 64:ff9b::/96.
  if (groups[0] === 0x0064 && groups[1] === 0xff9b) {
    return true;
  }

  // Unique local fc00::/7, link-local fe80::/10, multicast ff00::/8.
  if ((groups[0]! & 0xfe00) === 0xfc00) return true;
  if ((groups[0]! & 0xffc0) === 0xfe80) return true;
  if ((groups[0]! & 0xff00) === 0xff00) return true;

  // Documentation 2001:db8::/32.
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;

  return false;
}

/**
 * Strips internal Vercel Sandbox forwarding/OIDC headers and hop-by-hop
 * headers, and normalizes `Host` to the verified upstream authority.
 */
export function scrubOutboundHeaders(
  headers: readonly ScbRawHeader[],
  upstreamHost: string,
  upstreamPort: number,
): ScbRawHeader[] {
  const connectionTokens = new Set<string>();
  for (const [name, value] of headers) {
    if (name.toLowerCase() === "connection") {
      for (const token of value.split(",")) {
        const trimmed = token.trim().toLowerCase();
        if (trimmed.length > 0) {
          connectionTokens.add(trimmed);
        }
      }
    }
  }

  const out: ScbRawHeader[] = [];
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (
      lower === "host" ||
      HOP_BY_HOP_HEADERS.has(lower) ||
      INTERNAL_VERCEL_HEADERS.has(lower) ||
      connectionTokens.has(lower)
    ) {
      continue;
    }
    out.push([name, value]);
  }
  const hostHeader =
    upstreamPort === 443 ? upstreamHost : `${upstreamHost}:${upstreamPort}`;
  out.unshift(["Host", hostHeader]);
  return out;
}

/**
 * Strips hop-by-hop response headers before piping an upstream response back
 * to the sandbox client.
 */
export function scrubInboundResponseHeaders(
  rawHeaders: readonly string[],
): ScbRawHeader[] {
  const pairs: ScbRawHeader[] = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    pairs.push([rawHeaders[i]!, rawHeaders[i + 1]!]);
  }
  const connectionTokens = new Set<string>();
  for (const [name, value] of pairs) {
    if (name.toLowerCase() === "connection") {
      for (const token of value.split(",")) {
        const trimmed = token.trim().toLowerCase();
        if (trimmed.length > 0) connectionTokens.add(trimmed);
      }
    }
  }
  return pairs.filter(([name]) => {
    const lower = name.toLowerCase();
    return !HOP_BY_HOP_HEADERS.has(lower) && !connectionTokens.has(lower);
  });
}

export class UpstreamSsrfBlockedError extends Error {
  override readonly name = "UpstreamSsrfBlockedError";
  constructor(message: string) {
    super(message);
  }
}

function stripIpBrackets(host: string): string {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function isPrivateHostAllowed(
  host: string,
  allowList: readonly string[],
): boolean {
  const unbracketed = stripIpBrackets(host).toLowerCase();
  return allowList.some((pattern) => {
    const patternUnbracketed = stripIpBrackets(pattern).toLowerCase();
    return (
      patternUnbracketed === unbracketed || hostMatchesPattern(host, pattern)
    );
  });
}

/**
 * Determines whether the Node HTTPS upstream transport should stream the
 * incoming request body to the upstream server. `HEAD` never carries a body;
 * `GET` streams a body whenever `Content-Length > 0` or `Transfer-Encoding`
 * is present so request framing and payload stay consistent.
 */
export function shouldStreamUpstreamRequestBody(
  method: string,
  headers: readonly ScbRawHeader[],
): boolean {
  const methodUpper = method.toUpperCase();
  if (methodUpper === "HEAD") {
    return false;
  }
  if (methodUpper !== "GET") {
    return true;
  }
  let hasTransferEncoding = false;
  let hasNonZeroContentLength = false;
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (lower === "transfer-encoding") {
      hasTransferEncoding = true;
    } else if (lower === "content-length") {
      const parsed = Number(value.trim());
      if (Number.isFinite(parsed) && parsed > 0) {
        hasNonZeroContentLength = true;
      }
    }
  }
  return hasNonZeroContentLength || hasTransferEncoding;
}

function rawHeadersToNodeDict(
  headers: readonly ScbRawHeader[],
): Record<string, string | string[]> {
  const dict: Record<string, string | string[]> = {};
  for (const [name, value] of headers) {
    const existing = Object.prototype.hasOwnProperty.call(dict, name)
      ? dict[name]
      : undefined;
    if (existing === undefined) {
      Object.defineProperty(dict, name, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      Object.defineProperty(dict, name, {
        value: [existing, value],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return dict;
}

/**
 * Default streaming Node HTTPS upstream transport with DNS-pinned private-IP
 * blocking and `redirect: manual` (never follows 3xx responses).
 */
export function createNodeHttpsUpstreamTransport(options: {
  readonly allowPrivateUpstreamHosts?: readonly string[];
  readonly timeoutMs?: number;
  readonly rejectUnauthorized?: boolean;
  readonly ca?: string | Buffer | ReadonlyArray<string | Buffer>;
} = {}): UpstreamNodeTransport {
  const allowPrivate = options.allowPrivateUpstreamHosts ?? [];
  const timeoutMs = options.timeoutMs ?? 30_000;

  return (req: UpstreamNodeRequest): Promise<UpstreamNodeResponse> =>
    new Promise((resolve, reject) => {
      const privateAllowed = isPrivateHostAllowed(req.host, allowPrivate);

      // Node skips custom `lookup` callbacks when `hostname` is a literal IP,
      // so enforce the private-address guard directly before dialing.
      const unbracketedHost = stripIpBrackets(req.host);
      if (isIP(unbracketedHost) !== 0 && !privateAllowed && isBlockedUpstreamIp(unbracketedHost)) {
        req.body.resume();
        reject(
          new UpstreamSsrfBlockedError(
            `blocked upstream literal IP "${req.host}" in private/non-global range`,
          ),
        );
        return;
      }

      const outboundHeaders = scrubOutboundHeaders(req.headers, req.host, req.port);
      const shouldStreamBody = shouldStreamUpstreamRequestBody(req.method, req.headers);

      const upstreamReq = httpsRequest(
        {
          hostname: unbracketedHost,
          port: req.port,
          path: req.path,
          method: req.method,
          headers: rawHeadersToNodeDict(outboundHeaders),
          servername: isIP(unbracketedHost) === 0 ? req.host : undefined,
          timeout: timeoutMs,
          ...(options.rejectUnauthorized !== undefined
            ? { rejectUnauthorized: options.rejectUnauthorized }
            : {}),
          ...(options.ca !== undefined ? { ca: options.ca as Buffer } : {}),
          lookup: (hostname, lookupOpts, cb) => {
            dnsLookup(hostname, { all: true }, (err, addresses) => {
              if (err) {
                cb(err, "", 4);
                return;
              }
              if (!addresses || addresses.length === 0) {
                cb(new Error(`DNS lookup returned no addresses for ${hostname}`), "", 4);
                return;
              }
              if (!privateAllowed) {
                for (const entry of addresses) {
                  if (isBlockedUpstreamIp(entry.address)) {
                    cb(
                      new UpstreamSsrfBlockedError(
                        `blocked upstream resolution of "${hostname}" to private/non-global IP`,
                      ),
                      "",
                      4,
                    );
                    return;
                  }
                }
              }
              if (lookupOpts && typeof lookupOpts === "object" && lookupOpts.all) {
                (cb as unknown as (e: null, addrs: typeof addresses) => void)(
                  null,
                  addresses,
                );
              } else {
                const chosen = addresses[0]!;
                cb(null, chosen.address, chosen.family);
              }
            });
          },
        },
        (upstreamRes) => {
          resolve({
            status: upstreamRes.statusCode ?? 502,
            headers: scrubInboundResponseHeaders(upstreamRes.rawHeaders),
            body: upstreamRes,
          });
        },
      );

      upstreamReq.on("timeout", () => {
        upstreamReq.destroy(new Error("upstream request timed out"));
      });
      upstreamReq.on("error", (err) => {
        reject(err);
      });

      req.body.on("error", (err) => {
        upstreamReq.destroy(err);
      });

      if (!shouldStreamBody) {
        // Consume any empty incoming stream cleanly and end without body.
        req.body.resume();
        upstreamReq.end();
      } else {
        req.body.pipe(upstreamReq);
      }
    });
}
