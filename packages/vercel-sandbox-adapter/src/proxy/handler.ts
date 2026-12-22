// Node IncomingMessage/ServerResponse (primary full-conformance) and opt-in
// Web Fetch (Request => Response) handlers for Vercel Sandbox Tier 2 forwardURL
// proxying (RFC 0002).

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  DEFAULT_EVALUATOR_CAPABILITIES,
  evaluateScbHttpRequest,
} from "../../../scb-core/src/index.ts";
import type { ScbRawHeader } from "../../../scb-core/src/types.ts";
import { createSandboxOidcVerifier } from "./oidc.ts";
import type {
  SandboxOidcVerifier,
  ScbSandboxSessionKey,
  ScbSessionState,
  VercelSandboxFetchHandler,
  VercelSandboxFetchHandlerOptions,
  VercelSandboxNodeHandler,
  VercelSandboxNodeHandlerOptions,
  VercelSandboxProxyCommonOptions,
} from "./types.ts";
import {
  UpstreamSsrfBlockedError,
  createNodeHttpsUpstreamTransport,
  scrubOutboundHeaders,
} from "./upstream.ts";

type ExtractedWireEnvelope =
  | {
      readonly ok: true;
      readonly oidcToken: string;
      readonly scheme: string;
      readonly host: string;
      readonly port: number;
      readonly rawPath: string;
      readonly guestHeaders: readonly ScbRawHeader[];
    }
  | {
      readonly ok: false;
      readonly status: 400 | 401;
      readonly error: string;
      readonly message: string;
    };

const INTERNAL_HEADER_SET = new Set([
  "vercel-sandbox-oidc-token",
  "x-vercel-oidc-token",
  "vercel-forwarded-host",
  "vercel-forwarded-port",
  "vercel-forwarded-scheme",
  "vercel-forwarded-path",
]);

function getSingleHeader(
  rawHeaders: readonly ScbRawHeader[],
  targetLower: string,
): { ok: true; value: string | undefined } | { ok: false } {
  let found: string | undefined;
  let count = 0;
  for (const [name, value] of rawHeaders) {
    if (name.toLowerCase() === targetLower) {
      found = value;
      count += 1;
    }
  }
  if (count > 1) {
    return { ok: false };
  }
  return { ok: true, value: found };
}

function extractWireEnvelope(
  rawHeaders: readonly ScbRawHeader[],
): ExtractedWireEnvelope {
  const oidc = getSingleHeader(rawHeaders, "vercel-sandbox-oidc-token");
  if (!oidc.ok || !oidc.value || oidc.value.trim().length === 0) {
    return {
      ok: false,
      status: 401,
      error: "scb_oidc_unauthorized",
      message: "missing or duplicate Vercel-Sandbox-Oidc-Token header",
    };
  }

  const fwdHost = getSingleHeader(rawHeaders, "vercel-forwarded-host");
  if (!fwdHost.ok || !fwdHost.value || fwdHost.value.trim().length === 0) {
    return {
      ok: false,
      status: 400,
      error: "scb_malformed_forward",
      message: "missing or duplicate Vercel-Forwarded-Host header",
    };
  }

  const fwdScheme = getSingleHeader(rawHeaders, "vercel-forwarded-scheme");
  if (!fwdScheme.ok || !fwdScheme.value || fwdScheme.value.trim().length === 0) {
    return {
      ok: false,
      status: 400,
      error: "scb_malformed_forward",
      message: "missing or duplicate Vercel-Forwarded-Scheme header",
    };
  }

  const fwdPath = getSingleHeader(rawHeaders, "vercel-forwarded-path");
  if (!fwdPath.ok || !fwdPath.value || fwdPath.value.length === 0) {
    return {
      ok: false,
      status: 400,
      error: "scb_malformed_forward",
      message: "missing or duplicate Vercel-Forwarded-Path header",
    };
  }

  const fwdPort = getSingleHeader(rawHeaders, "vercel-forwarded-port");
  if (!fwdPort.ok) {
    return {
      ok: false,
      status: 400,
      error: "scb_malformed_forward",
      message: "duplicate Vercel-Forwarded-Port header",
    };
  }

  const scheme = fwdScheme.value.trim().toLowerCase();
  let port = scheme === "http" ? 80 : 443;
  if (fwdPort.value !== undefined && fwdPort.value.trim().length > 0) {
    const trimmedPort = fwdPort.value.trim();
    if (!/^[0-9]+$/.test(trimmedPort)) {
      return {
        ok: false,
        status: 400,
        error: "scb_malformed_forward",
        message: "invalid Vercel-Forwarded-Port header",
      };
    }
    port = Number(trimmedPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return {
        ok: false,
        status: 400,
        error: "scb_malformed_forward",
        message: "out-of-range Vercel-Forwarded-Port header",
      };
    }
  }

  const guestHeaders: ScbRawHeader[] = [];
  for (const [name, value] of rawHeaders) {
    const lower = name.toLowerCase();
    if (INTERNAL_HEADER_SET.has(lower)) {
      continue;
    }
    guestHeaders.push([name, value]);
  }

  return {
    ok: true,
    oidcToken: oidc.value.trim(),
    scheme,
    host: fwdHost.value.trim(),
    port,
    rawPath: fwdPath.value,
    guestHeaders,
  };
}

function resolveVerifier(
  options: VercelSandboxProxyCommonOptions,
): SandboxOidcVerifier {
  return (
    options.oidcVerifier ??
    createSandboxOidcVerifier({
      forwardURL: options.forwardURL,
      allowedTeamIds: options.allowedTeamIds,
      allowedProjectIds: options.allowedProjectIds,
      oidcIssuerBaseUrl: options.oidcIssuerBaseUrl,
      clockSkewSec: options.clockSkewSec,
      jwksCacheTtlMs: options.jwksCacheTtlMs,
      jwksFetch: options.jwksFetch,
      nowMs: options.nowMs,
    })
  );
}

type CoreEvaluationStepResult =
  | {
      readonly ok: true;
      readonly host: string;
      readonly port: number;
      readonly path: string;
      readonly headers: readonly ScbRawHeader[];
    }
  | {
      readonly ok: false;
      readonly status: 400 | 401 | 403;
      readonly error: string;
    };

async function evaluateForwardedRequest(
  method: string,
  rawHeaders: readonly ScbRawHeader[],
  verifier: SandboxOidcVerifier,
  options: VercelSandboxProxyCommonOptions,
): Promise<CoreEvaluationStepResult> {
  const envelope = extractWireEnvelope(rawHeaders);
  if (!envelope.ok) {
    return { ok: false, status: envelope.status, error: envelope.error };
  }

  const verified = await verifier.verify(envelope.oidcToken);
  if (!verified.ok) {
    return { ok: false, status: 401, error: "scb_oidc_unauthorized" };
  }

  const sessionKey: ScbSandboxSessionKey = {
    teamId: verified.claims.team_id,
    projectId: verified.claims.project_id,
    sessionId: verified.claims.sandbox_id,
  };

  // Never cache session state internally: call grantStore on every request for synchronous SCB-09 revocation.
  const storedState = await options.grantStore.getSessionState(sessionKey);
  let effectiveState: ScbSessionState;

  if (storedState === null) {
    const unknownPolicy = options.onUnknownSession ?? "deny";
    if (unknownPolicy === "deny") {
      return { ok: false, status: 403, error: "scb_session_unauthorized" };
    }
    effectiveState = { grants: [], tombstones: [] };
  } else {
    if (
      storedState.expectedSandboxName !== undefined &&
      verified.claims.sandbox_name !== storedState.expectedSandboxName
    ) {
      return { ok: false, status: 403, error: "scb_session_unauthorized" };
    }
    effectiveState = storedState;
  }

  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  const decision = evaluateScbHttpRequest(
    {
      method,
      scheme: envelope.scheme,
      host: envelope.host,
      port: envelope.port,
      rawPath: envelope.rawPath,
      rawHeaders: envelope.guestHeaders,
    },
    effectiveState,
    {
      nowMs,
      capabilities: options.capabilities ?? DEFAULT_EVALUATOR_CAPABILITIES,
    },
  );

  if (decision.action === "reject") {
    return { ok: false, status: decision.status, error: decision.error };
  }

  return {
    ok: true,
    host: decision.host,
    port: decision.port,
    path: decision.path,
    headers: decision.headers,
  };
}

function sendNodeJsonError(
  res: ServerResponse,
  status: number,
  error: string,
): void {
  if (res.destroyed || res.headersSent) {
    return;
  }
  const payload = JSON.stringify({ error });
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(payload)),
    "cache-control": "private, no-store",
  });
  res.end(payload);
}

/**
 * Primary full-conformance Node `IncomingMessage`/`ServerResponse` handler for
 * Vercel Sandbox `forwardURL` egress (RFC 0002).
 *
 * Inspects `req.rawHeaders` directly before any Fetch normalization so both
 * `SCB-12` (duplicate bound custom headers) and `SCB-16` (raw
 * `Vercel-Forwarded-Path` canonicalization) hold with zero degradation.
 */
export function createVercelSandboxNodeHandler(
  options: VercelSandboxNodeHandlerOptions,
): VercelSandboxNodeHandler {
  const verifier = resolveVerifier(options);
  const transport =
    options.upstreamTransport ??
    createNodeHttpsUpstreamTransport({
      allowPrivateUpstreamHosts: options.allowPrivateUpstreamHosts,
      timeoutMs: options.upstreamTimeoutMs,
    });

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const rawPairs: ScbRawHeader[] = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      rawPairs.push([req.rawHeaders[i]!, req.rawHeaders[i + 1]!]);
    }

    let evaluated: CoreEvaluationStepResult;
    try {
      evaluated = await evaluateForwardedRequest(
        req.method ?? "GET",
        rawPairs,
        verifier,
        options,
      );
    } catch {
      req.resume();
      sendNodeJsonError(res, 503, "scb_store_error");
      return;
    }
    if (!evaluated.ok) {
      req.resume();
      sendNodeJsonError(res, evaluated.status, evaluated.error);
      return;
    }

    try {
      const upstream = await transport({
        method: req.method ?? "GET",
        host: evaluated.host,
        port: evaluated.port,
        path: evaluated.path,
        headers: evaluated.headers,
        body: req,
      });

      const outHeaderDict: Record<string, string | string[]> = {};
      for (const [name, value] of upstream.headers) {
        const lower = name.toLowerCase();
        const existing = Object.prototype.hasOwnProperty.call(outHeaderDict, lower)
          ? outHeaderDict[lower]
          : undefined;
        if (existing === undefined) {
          outHeaderDict[lower] = value;
        } else if (Array.isArray(existing)) {
          existing.push(value);
        } else {
          outHeaderDict[lower] = [existing, value];
        }
      }
      res.writeHead(upstream.status, outHeaderDict);
      upstream.body.on("error", () => {
        if (!res.destroyed) {
          res.destroy();
        }
      });
      res.on("close", () => {
        if (!upstream.body.destroyed && !upstream.body.readableEnded) {
          upstream.body.destroy();
        }
      });
      upstream.body.pipe(res);
    } catch (err) {
      req.resume();
      if (err instanceof UpstreamSsrfBlockedError) {
        sendNodeJsonError(res, 403, "scb_upstream_blocked");
        return;
      }
      sendNodeJsonError(res, 502, "scb_upstream_failed");
    }
  };
}

/**
 * Opt-in Web Fetch `(Request) => Promise<Response>` adapter for Next.js App
 * Router route handlers and Web Standard Vercel Functions (RFC 0002).
 *
 * Reads `Vercel-Forwarded-Path` directly before constructing any URL so
 * `SCB-16` raw-path canonicalization holds cleanly. Note that Web Fetch
 * `Headers` joins duplicate custom headers prior to handler invocation
 * (`SCB-12` on custom headers; duplicate `Authorization` headers are rejected
 * with `400` at Vercel's edge router per Probe #3).
 */
export function createVercelSandboxFetchHandler(
  options: VercelSandboxFetchHandlerOptions,
): VercelSandboxFetchHandler {
  const verifier = resolveVerifier(options);
  const upstreamFetch = options.upstreamFetch ?? fetch;

  return async (req: Request): Promise<Response> => {
    const rawPairs: ScbRawHeader[] = [];
    req.headers.forEach((value, name) => {
      rawPairs.push([name, value]);
    });

    let evaluated: CoreEvaluationStepResult;
    try {
      evaluated = await evaluateForwardedRequest(
        req.method,
        rawPairs,
        verifier,
        options,
      );
    } catch {
      return new Response(JSON.stringify({ error: "scb_store_error" }), {
        status: 503,
        headers: {
          "content-type": "application/json",
          "cache-control": "private, no-store",
        },
      });
    }
    if (!evaluated.ok) {
      return new Response(JSON.stringify({ error: evaluated.error }), {
        status: evaluated.status,
        headers: {
          "content-type": "application/json",
          "cache-control": "private, no-store",
        },
      });
    }

    const scrubbed = scrubOutboundHeaders(
      evaluated.headers,
      evaluated.host,
      evaluated.port,
    );
    const outHeaders = new Headers();
    for (const [name, value] of scrubbed) {
      if (name.toLowerCase() === "host") {
        continue;
      }
      outHeaders.append(name, value);
    }

    const authority =
      evaluated.port === 443
        ? evaluated.host
        : `${evaluated.host}:${evaluated.port}`;
    const upstreamUrl = `https://${authority}${evaluated.path}`;
    const methodUpper = req.method.toUpperCase();
    const hasBody =
      methodUpper !== "GET" && methodUpper !== "HEAD" && req.body !== null;

    try {
      const init: RequestInit & { duplex?: "half" } = {
        method: req.method,
        headers: outHeaders,
        redirect: "manual",
        ...(hasBody ? { body: req.body, duplex: "half" } : {}),
      };
      const upstreamRes = await upstreamFetch(upstreamUrl, init);
      const respHeaders = new Headers(upstreamRes.headers);
      // Fetch transparently decompresses upstream response streams (gzip/br/deflate/zstd),
      // so retaining original Content-Encoding / Content-Length breaks downstream decoding.
      if (respHeaders.has("content-encoding")) {
        respHeaders.delete("content-encoding");
        respHeaders.delete("content-length");
      }
      respHeaders.delete("transfer-encoding");
      respHeaders.delete("connection");
      return new Response(upstreamRes.body, {
        status: upstreamRes.status,
        statusText: upstreamRes.statusText,
        headers: respHeaders,
      });
    } catch {
      return new Response(JSON.stringify({ error: "scb_upstream_failed" }), {
        status: 502,
        headers: {
          "content-type": "application/json",
          "cache-control": "private, no-store",
        },
      });
    }
  };
}
