import assert from "node:assert/strict";
import {
  type KeyObject,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
} from "node:crypto";
import { type Server, createServer } from "node:http";
import net, { type AddressInfo, type Socket } from "node:net";
import { Readable } from "node:stream";
import { describe, it } from "node:test";

import { evaluateScbHttpRequest, type ScbGrant } from "@scb/core";
import {
  type AuthorizeMatchedRequestContext,
  type ScbProxyRequestSummary,
  type UpstreamNodeRequest,
  UpstreamSsrfBlockedError,
  type UpstreamNodeTransport,
  createInMemorySessionGrantStore,
  createNodeHttpsUpstreamTransport,
  createSandboxOidcVerifier,
  createVercelSandboxFetchHandler,
  createVercelSandboxNodeHandler,
  formatSessionKey,
  isBlockedUpstreamIp,
  openSessionState,
  sealSessionState,
} from "../src/proxy/index.ts";
import { shouldStreamUpstreamRequestBody } from "../src/proxy/upstream.ts";

const FORWARD_URL = "https://scb-proxy.example.com/v1/egress";
const TEAM_ID = "team_test_001";
const PROJECT_ID = "prj_test_001";
const SESSION_ID = "sbx_session_initial_001";
const NOW_MS = Date.parse("2026-12-20T00:00:00.000Z");
const EXPIRES_AT = new Date(NOW_MS + 300_000).toISOString();

function getServerPort(server: Server): number {
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string", "expected TCP AddressInfo");
  return (addr as AddressInfo).port;
}

function makeRsaKeypair(kid: string) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" };
  return { kid, jwk, privateKey };
}

function signJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: KeyObject,
): string {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const input = `${h}.${p}`;
  const sig = cryptoSign("RSA-SHA256", Buffer.from(input, "utf8"), privateKey);
  return `${input}.${sig.toString("base64url")}`;
}

function makeSandboxClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const nowSec = Math.floor(NOW_MS / 1000);
  return {
    iss: `https://oidc.vercel.com/${TEAM_ID}`,
    aud: FORWARD_URL,
    sub: `team:${TEAM_ID}:project:${PROJECT_ID}:sandbox:${SESSION_ID}`,
    team_id: TEAM_ID,
    project_id: PROJECT_ID,
    sandbox_id: SESSION_ID,
    sandbox_name: "agent-sandbox-1",
    workload_type: "sandbox",
    iat: nowSec,
    exp: nowSec + 3600,
    ...overrides,
  };
}

function makeBearerGrant(secretValue: string, overrides: Partial<ScbGrant> = {}): ScbGrant {
  return {
    spec_version: "0.1",
    grant_id: "gr-bearer",
    mode: "placeholder",
    expires_at: EXPIRES_AT,
    profile: {
      spec_version: "0.1",
      id: "api-profile",
      credentials: [
        {
          id: "token",
          env: ["API_TOKEN"],
          placements: [{ kind: "authorization", scheme: "bearer" }],
        },
      ],
      endpoints: [
        {
          host: "api.example.test",
          port: 443,
          rules: [
            { action: "allow", methods: ["GET", "POST"], paths: ["/v1/**"] },
            { action: "deny", methods: ["GET", "POST"], paths: ["/admin/**"] },
          ],
        },
      ],
    },
    bindings: {
      token: {
        placeholder: "scb_ph_v1_proxyBearerTestPlaceholder01",
        secret: { kind: "inline", value: secretValue },
      },
    },
    ...overrides,
  };
}

function makeApiKeyGrant(): ScbGrant {
  return {
    spec_version: "0.1",
    grant_id: "gr-apikey",
    mode: "placeholder",
    expires_at: EXPIRES_AT,
    profile: {
      spec_version: "0.1",
      id: "apikey-profile",
      credentials: [
        {
          id: "key",
          placements: [{ kind: "header", name: "X-API-Key", prefix: "Token " }],
        },
      ],
      endpoints: [{ host: "api.example.test", port: 443 }],
    },
    bindings: {
      key: {
        placeholder: "scb_ph_v1_proxyApiKeyTestPlaceholder02",
        secret: { kind: "inline", value: "real-custom-api-key" },
      },
    },
  };
}

function makeGitBasicGrant(): ScbGrant {
  return {
    spec_version: "0.1",
    grant_id: "gr-git",
    mode: "placeholder",
    expires_at: EXPIRES_AT,
    profile: {
      spec_version: "0.1",
      id: "git-profile",
      credentials: [
        {
          id: "git_token",
          placements: [{ kind: "authorization_basic_password" }],
        },
      ],
      endpoints: [{ host: "github.com", port: 443 }],
    },
    bindings: {
      git_token: {
        placeholder: "scb_ph_v1_proxyGitBasicPlaceholder003",
        secret: { kind: "inline", value: "ghp_real:colon:token" },
      },
    },
  };
}

interface RawHttp1Response {
  status: number;
  headers: Record<string, string>;
  body: string;
}

function sendRawHttp1Request(sock: Socket, rawRequest: string): Promise<RawHttp1Response> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const sep = buf.indexOf("\r\n\r\n");
      if (sep === -1) return;
      const head = buf.slice(0, sep).toString("utf8");
      const lines = head.split("\r\n");
      const status = Number((lines[0] ?? "").split(" ")[1]);
      const headers: Record<string, string> = {};
      let contentLength = 0;
      for (const line of lines.slice(1)) {
        const idx = line.indexOf(":");
        if (idx <= 0) continue;
        const k = line.slice(0, idx).trim().toLowerCase();
        const v = line.slice(idx + 1).trim();
        headers[k] = v;
        if (k === "content-length") contentLength = Number(v);
      }
      const rest = buf.slice(sep + 4);
      if (rest.length >= contentLength) {
        cleanup();
        resolve({
          status,
          headers,
          body: rest.slice(0, contentLength).toString("utf8"),
        });
      }
    };
    const onErr = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      sock.off("data", onData);
      sock.off("error", onErr);
    };
    sock.on("data", onData);
    sock.on("error", onErr);
    sock.write(rawRequest);
  });
}

describe("createSandboxOidcVerifier (zero-dep RS256 JWKS)", () => {
  it("verifies valid RS256 sandbox JWT, rotates keys on unknown kid, and blocks untrusted teams before fetching JWKS", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const key2 = makeRsaKeypair("kid-2");
    let activeKeys = [key1.jwk];
    let jwksFetchCount = 0;
    let clockMs = NOW_MS;

    const verifier = createSandboxOidcVerifier({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      allowedProjectIds: [PROJECT_ID],
      nowMs: () => clockMs,
      jwksFetch: async (url) => {
        jwksFetchCount += 1;
        assert.equal(
          url,
          `https://oidc.vercel.com/${TEAM_ID}/.well-known/jwks.json`,
        );
        return new Response(JSON.stringify({ keys: activeKeys }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });

    // Disallowed team must fail closed BEFORE any JWKS network fetch.
    const badTeamJwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims({
        team_id: "team_evil",
        iss: "https://oidc.vercel.com/team_evil",
      }),
      key1.privateKey,
    );
    const badTeamRes = await verifier.verify(badTeamJwt);
    assert.equal(badTeamRes.ok, false);
    assert.equal(jwksFetchCount, 0);

    // Valid JWT succeeds and caches JWKS.
    const validJwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );
    const ok1 = await verifier.verify(validJwt);
    assert.equal(ok1.ok, true);
    assert.equal(ok1.claims.sandbox_id, SESSION_ID);
    assert.equal(jwksFetchCount, 1);

    const ok2 = await verifier.verify(validJwt);
    assert.equal(ok2.ok, true);
    assert.equal(jwksFetchCount, 1);

    // Wrong aud, wrong project, wrong workload_type, expired token all fail.
    const wrongAud = await verifier.verify(
      signJwt(
        { alg: "RS256", kid: "kid-1" },
        makeSandboxClaims({ aud: "https://other.example.com/proxy" }),
        key1.privateKey,
      ),
    );
    assert.equal(wrongAud.ok, false);

    const wrongProj = await verifier.verify(
      signJwt(
        { alg: "RS256", kid: "kid-1" },
        makeSandboxClaims({ project_id: "prj_other" }),
        key1.privateKey,
      ),
    );
    assert.equal(wrongProj.ok, false);

    const expired = await verifier.verify(
      signJwt(
        { alg: "RS256", kid: "kid-1" },
        makeSandboxClaims({ exp: Math.floor(NOW_MS / 1000) - 60 }),
        key1.privateKey,
      ),
    );
    assert.equal(expired.ok, false);

    // Key rotation refreshes JWKS on unknown kid after cooldown.
    activeKeys = [key2.jwk];
    clockMs += 15_000;
    const rotatedJwt = signJwt(
      { alg: "RS256", kid: "kid-2" },
      makeSandboxClaims(),
      key2.privateKey,
    );
    const okRotated = await verifier.verify(rotatedJwt);
    assert.equal(okRotated.ok, true);
    assert.equal(jwksFetchCount, 2);
  });
});

describe("sealSessionState & openSessionState (AES-256-GCM AAD-bound)", () => {
  it("round-trips state, supports key-ring rotation, and rejects cross-session AAD replay or tampering", () => {
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const keyA = { teamId: TEAM_ID, projectId: PROJECT_ID, sessionId: "sbx_A" };
    const keyB = { teamId: TEAM_ID, projectId: PROJECT_ID, sessionId: "sbx_B" };
    const state = {
      grants: [makeBearerGrant("secret_sealed_v1")],
      expectedSandboxName: "agent-sandbox-1",
    };

    const sealedV1 = sealSessionState(
      keyA,
      state,
      { activeKid: "k1", keys: { k1 } },
    );
    assert.equal(sealedV1.includes("secret_sealed_v1"), false);

    // Decrypting under rotated key ring still opens k1 envelopes.
    const opened = openSessionState(keyA, sealedV1, {
      activeKid: "k2",
      keys: { k1, k2 },
    });
    const openedSecret = opened.grants[0]?.bindings["token"]?.secret;
    assert.equal(openedSecret?.kind, "inline");
    assert.equal(openedSecret.value, "secret_sealed_v1");
    assert.equal(opened.expectedSandboxName, "agent-sandbox-1");

    // Replaying keyA's sealed blob under keyB fails AAD verification.
    assert.throws(() =>
      openSessionState(keyB, sealedV1, { activeKid: "k2", keys: { k1, k2 } }),
    );

    // Tampering with ciphertext fails GCM tag verification.
    const parts = sealedV1.split(".");
    const tampered = `${parts[0]}.${parts[1]}.${parts[2]}.${parts[3]}.${parts[4]}A`;
    assert.throws(() =>
      openSessionState(keyA, tampered, { activeKid: "k1", keys: { k1 } }),
    );

    // Format key is unambiguous even when IDs contain delimiters.
    assert.notEqual(
      formatSessionKey({ teamId: "a|b", projectId: "c", sessionId: "d" }),
      formatSessionKey({ teamId: "a", projectId: "b|c", sessionId: "d" }),
    );
  });
});

describe("createInMemorySessionGrantStore (§7.2 & §7.3 lifecycle invariants)", () => {
  it("enforces refresh immutability, no-widening, permanent placeholder tombstones, and Owner Replace re-apply", async () => {
    const store = createInMemorySessionGrantStore();
    const key = { teamId: TEAM_ID, projectId: PROJECT_ID, sessionId: SESSION_ID };

    assert.equal(
      store.putSessionGrants(key, [makeBearerGrant("secret_alpha_1")]).ok,
      true,
    );

    // Valid rotation succeeds.
    assert.equal(
      store.upsertSessionGrant(key, makeBearerGrant("secret_alpha_2")).ok,
      true,
    );
    const st = await store.getSessionState(key);
    assert.ok(st);
    const rotatedSecret = st.grants[0]?.bindings["token"]?.secret;
    assert.equal(rotatedSecret?.kind, "inline");
    assert.equal(rotatedSecret.value, "secret_alpha_2");

    // Widening endpoint fails closed on automated refresh AND on Owner Replace reusing the active placeholder.
    const widened = makeBearerGrant("secret_alpha_3");
    widened.profile.endpoints = [{ host: "*.example.test", port: 443 }];
    const widenRes = store.upsertSessionGrant(key, widened);
    assert.equal(widenRes.ok, false);
    assert.equal(widenRes.error, "scb_grant_conflict");

    const widenReplaceRes = store.putSessionGrants(key, [widened]);
    assert.equal(widenReplaceRes.ok, false);
    assert.equal(widenReplaceRes.error, "scb_grant_conflict");

    // Revoke retains tombstone and blocks automated refresh resurrection (same or new placeholder).
    assert.equal(store.revokeSessionGrant(key, "gr-bearer"), true);
    const resurrectSame = store.upsertSessionGrant(
      key,
      makeBearerGrant("secret_alpha_4"),
    );
    assert.equal(resurrectSame.ok, false);
    assert.equal(resurrectSame.error, "scb_grant_conflict");

    const freshPlaceholderGrant = makeBearerGrant("secret_alpha_5");
    freshPlaceholderGrant.bindings["token"]!.placeholder =
      "scb_ph_v1_proxyBearerFreshPlaceholder09";
    const resurrectFresh = store.upsertSessionGrant(key, freshPlaceholderGrant);
    assert.equal(resurrectFresh.ok, false);
    assert.equal(resurrectFresh.error, "scb_grant_conflict");

    // Owner Replace rejects reusing the tombstoned placeholder under any grant_id.
    const reuseOldPh = store.putSessionGrants(key, [
      makeBearerGrant("secret_alpha_reuse", { grant_id: "gr-other" }),
    ]);
    assert.equal(reuseOldPh.ok, false);
    assert.equal(reuseOldPh.error, "scb_grant_conflict");

    // Owner Replace MAY re-apply the previously revoked grant_id with a newly minted placeholder,
    // keeping the old placeholder permanently tombstoned.
    const reapplyRes = store.putSessionGrants(key, [freshPlaceholderGrant]);
    assert.equal(reapplyRes.ok, true);
    const afterReapply = await store.getSessionState(key);
    assert.ok(afterReapply);
    assert.equal(
      (afterReapply.tombstones ?? []).some((t) =>
        t.placeholders.includes("scb_ph_v1_proxyBearerTestPlaceholder01"),
      ),
      true,
    );

    // Subsequent automated refresh on the newly active grant succeeds.
    const refreshedAfterReapply = structuredClone(freshPlaceholderGrant);
    refreshedAfterReapply.bindings["token"]!.secret = {
      kind: "inline",
      value: "secret_alpha_6",
    };
    assert.equal(
      store.upsertSessionGrant(key, refreshedAfterReapply).ok,
      true,
    );

    // Owner Replace rejects migrating or swapping an active placeholder across grant_ids.
    const swapKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: "sbx_session_placeholder_swap",
    };
    const grantA = makeBearerGrant("secret_a_1", { grant_id: "gr-a" });
    grantA.profile.credentials[0]!.env = ["API_TOKEN_A"];
    grantA.bindings["token"]!.placeholder = "scb_ph_v1_swapPlaceholderAlpha000001";
    grantA.profile.endpoints = [{ host: "a.example.test", port: 443 }];
    const grantB = makeBearerGrant("secret_b_1", { grant_id: "gr-b" });
    grantB.profile.credentials[0]!.env = ["API_TOKEN_B"];
    grantB.bindings["token"]!.placeholder = "scb_ph_v1_swapPlaceholderBravo000001";
    grantB.profile.endpoints = [{ host: "b.example.test", port: 443 }];
    assert.equal(store.putSessionGrants(swapKey, [grantA, grantB]).ok, true);

    const swappedA = structuredClone(grantA);
    swappedA.bindings["token"]!.placeholder = grantB.bindings["token"]!.placeholder;
    swappedA.profile.endpoints = [{ host: "*.example.test", port: 443 }];
    const swappedB = structuredClone(grantB);
    swappedB.bindings["token"]!.placeholder = grantA.bindings["token"]!.placeholder;
    swappedB.profile.endpoints = [{ host: "*.example.test", port: 443 }];
    const swapRes = store.putSessionGrants(swapKey, [swappedA, swappedB]);
    assert.equal(swapRes.ok, false);
    assert.equal(swapRes.error, "scb_grant_conflict");

    const migratedC = makeBearerGrant("secret_c_wide", { grant_id: "gr-c" });
    migratedC.bindings["token"]!.placeholder = grantA.bindings["token"]!.placeholder;
    migratedC.profile.endpoints = [{ host: "*.example.test", port: 443 }];
    const migrateRes = store.putSessionGrants(swapKey, [migratedC]);
    assert.equal(migrateRes.ok, false);
    assert.equal(migrateRes.error, "scb_grant_conflict");

    // Original grants and tombstones remain untouched after rejected swaps/migrations.
    const afterRejectedSwap = await store.getSessionState(swapKey);
    assert.ok(afterRejectedSwap);
    assert.deepEqual(
      afterRejectedSwap.grants.map((g) => g.grant_id),
      ["gr-a", "gr-b"],
    );
    assert.equal((afterRejectedSwap.tombstones ?? []).length, 0);

    // Automated refresh also cannot revive a revoked mode="inject" grant.
    const injectKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: "sbx_session_inject_revoke",
    };
    const injectGrant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-inject",
      mode: "inject",
      expires_at: EXPIRES_AT,
      profile: {
        spec_version: "0.1",
        id: "inject-profile",
        credentials: [
          {
            id: "token",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        token: { secret: { kind: "inline", value: "secret_inject_1" } },
      },
    };
    assert.equal(store.putSessionGrants(injectKey, [injectGrant]).ok, true);
    assert.equal(store.revokeSessionGrant(injectKey, "gr-inject"), true);
    const reviveInject = store.upsertSessionGrant(injectKey, injectGrant);
    assert.equal(reviveInject.ok, false);
    assert.equal(reviveInject.error, "scb_grant_conflict");
  });

  it("keeps rejecting retired placeholders in custom header and query slots (§6.5 Step 2)", async () => {
    const placeholder = "scb_ph_v1_wwwwwwwwwwwwwwwwwwwwww";
    const grant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-slots",
      mode: "placeholder",
      expires_at: EXPIRES_AT,
      profile: {
        spec_version: "0.1",
        id: "slots-profile",
        credentials: [
          {
            id: "token",
            placements: [
              { kind: "header", name: "X-Custom-Token", prefix: "Token=" },
              { kind: "query", param: "key" },
            ],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        token: { placeholder, secret: { kind: "inline", value: "secret_slots_1" } },
      },
    };
    const requests: { rawPath: string; rawHeaders: [string, string][] }[] = [
      { rawPath: "/v1/items", rawHeaders: [["x-custom-token", `Token=${placeholder}`]] },
      { rawPath: `/v1/items?key=${placeholder}`, rawHeaders: [] },
    ];
    const encKey = randomBytes(32);

    // Same grant id, new placeholder, and the old slots are no longer declared.
    const moved: ScbGrant = {
      ...grant,
      profile: {
        ...grant.profile,
        credentials: [
          { id: "token", placements: [{ kind: "header", name: "X-Moved-Token" }] },
        ],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_mmmmmmmmmmmmmmmmmmmmmm",
          secret: { kind: "inline", value: "secret_slots_2" },
        },
      },
    };

    for (const retire of ["revoke", "drop", "move"] as const) {
      const store = createInMemorySessionGrantStore();
      const key = { teamId: TEAM_ID, projectId: PROJECT_ID, sessionId: `sbx_${retire}` };
      assert.equal(store.putSessionGrants(key, [grant]).ok, true);
      if (retire === "revoke") {
        assert.equal(store.revokeSessionGrant(key, "gr-slots"), true);
      } else {
        const next = retire === "move" ? [moved] : [];
        assert.equal(store.putSessionGrants(key, next).ok, true);
      }

      const stored = await store.getSessionState(key);
      assert.ok(stored);
      const state = openSessionState(key, sealSessionState(key, stored, encKey), encKey);
      for (const request of requests) {
        const decision = evaluateScbHttpRequest(
          { method: "GET", scheme: "https", host: "api.example.test", ...request },
          state,
          { nowMs: NOW_MS },
        );
        assert.equal(decision.action, "reject", `${retire}: ${request.rawPath}`);
        assert.equal(decision.error, "scb_grant_revoked");
      }
    }
  });
});

describe("isBlockedUpstreamIp (SSRF private/loopback/link-local defense)", () => {
  it("blocks private, loopback, metadata, and IPv4-mapped IPv6 addresses while allowing public IPs", () => {
    for (const blocked of [
      "0.0.0.0",
      "127.0.0.1",
      "10.0.0.5",
      "100.64.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "192.168.1.10",
      "224.0.0.1",
      "::",
      "::1",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "ff02::1",
      "64:ff9b::1.1.1.1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "::ffff:7f00:1",
    ]) {
      assert.equal(isBlockedUpstreamIp(blocked), true, `expected ${blocked} to be blocked`);
    }

    for (const allowed of [
      "1.1.1.1",
      "8.8.8.8",
      "140.82.121.4",
      "2606:4700:4700::1111",
      "::ffff:1.1.1.1",
    ]) {
      assert.equal(isBlockedUpstreamIp(allowed), false, `expected ${allowed} to be allowed`);
    }
  });
});

describe("createVercelSandboxNodeHandler (end-to-end HTTP/1.1 wire & keep-alive)", () => {
  it("enforces SCB-01/02/08/09/10/11/12/16/7.4 over real HTTP/1.1 keep-alive sockets", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const store = createInMemorySessionGrantStore();
    const sessionKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: SESSION_ID,
    };
    assert.equal(
      store.putSessionGrants(
        sessionKey,
        [makeBearerGrant("secret_v1"), makeApiKeyGrant(), makeGitBasicGrant()],
        { expectedSandboxName: "agent-sandbox-1" },
      ).ok,
      true,
    );

    const capturedUpstream: Array<{
      method: string;
      host: string;
      port: number;
      path: string;
      headers: ReadonlyArray<readonly [string, string]>;
      body: string;
    }> = [];
    const upstreamTransport: UpstreamNodeTransport = async (req: UpstreamNodeRequest) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req.body) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      capturedUpstream.push({
        method: req.method,
        host: req.host,
        port: req.port,
        path: req.path,
        headers: req.headers,
        body: bodyStr,
      });

      if (req.path === "/v1/redirect") {
        const msg = JSON.stringify({ redirected: false });
        return {
          status: 302,
          headers: [
            ["location", "https://evil.example.test/steal"],
            ["content-type", "application/json"],
            ["content-length", String(Buffer.byteLength(msg))],
          ],
          body: Readable.from([msg]),
        };
      }

      const payload = JSON.stringify({
        ok: true,
        upstreamHost: req.host,
        upstreamPath: req.path,
        upstreamHeaders: Object.fromEntries(
          req.headers.map(([k, v]: readonly [string, string]) => [k.toLowerCase(), v]),
        ),
        upstreamBody: bodyStr,
      });
      return {
        status: 200,
        headers: [
          ["content-type", "application/json"],
          ["content-length", String(Buffer.byteLength(payload))],
        ],
        body: Readable.from([payload]),
      };
    };

    const handler = createVercelSandboxNodeHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      allowedProjectIds: [PROJECT_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamTransport,
    });

    const server = createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = getServerPort(server);

    const validJwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    const sock = net.createConnection({ host: "127.0.0.1", port });
    await new Promise<void>((resolve) => sock.once("connect", () => resolve()));

    try {
      // 1. First keep-alive request: substitutes secret_v1, scrubs internal headers, preserves body (SCB-11).
      const body1 = JSON.stringify({
        prompt: "echo scb_ph_v1_proxyBearerTestPlaceholder01",
      });
      const r1 = await sendRawHttp1Request(
        sock,
        [
          "POST /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "X-Vercel-Oidc-Token: forged-oidc",
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Port: 443",
          "Vercel-Forwarded-Path: /v1//items/./1?keep=a+b",
          "Authorization: bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "Content-Type: application/json",
          `Content-Length: ${Buffer.byteLength(body1)}`,
          "",
          body1,
        ].join("\r\n"),
      );
      assert.equal(r1.status, 200);
      const j1 = JSON.parse(r1.body);
      assert.equal(j1.upstreamHeaders.authorization, "bearer secret_v1");
      assert.equal(j1.upstreamPath, "/v1/items/1?keep=a+b");
      assert.equal(j1.upstreamBody, body1);
      assert.equal(j1.upstreamHeaders["vercel-sandbox-oidc-token"], undefined);
      assert.equal(j1.upstreamHeaders["x-vercel-oidc-token"], undefined);
      assert.equal(j1.upstreamHeaders["vercel-forwarded-host"], undefined);

      // 2. Rotate secret in-place WITHOUT closing the keep-alive socket (SCB-10)!
      assert.equal(
        store.upsertSessionGrant(sessionKey, makeBearerGrant("secret_v2")).ok,
        true,
      );
      const r2 = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(r2.status, 200);
      assert.equal(
        JSON.parse(r2.body).upstreamHeaders.authorization,
        "Bearer secret_v2",
      );

      // 3. SCB-12: Duplicate bound custom header X-API-Key rejected 400 scb_duplicate_slot via req.rawHeaders!
      const rDup = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items",
          "X-API-Key: Token scb_ph_v1_proxyApiKeyTestPlaceholder02",
          "X-API-Key: Token second-header",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rDup.status, 400);
      assert.deepEqual(JSON.parse(rDup.body), { error: "scb_duplicate_slot" });

      // 4. SCB-16: Raw path traversal (%2e%2e -> 403 scb_endpoint_denied; %2f & \ -> 400 scb_malformed_path).
      const rTrav = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/ok/%2e%2e/%2e%2e/admin/keys",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rTrav.status, 403);
      assert.deepEqual(JSON.parse(rTrav.body), { error: "scb_endpoint_denied" });

      const rPct2f = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/ok%2fadmin",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rPct2f.status, 400);
      assert.deepEqual(JSON.parse(rPct2f.body), { error: "scb_malformed_path" });

      // 5. SCB-02: Basic auth password substitution preserving username.
      const basicEncoded = Buffer.from(
        "x-access-token:scb_ph_v1_proxyGitBasicPlaceholder003",
      ).toString("base64");
      const rGit = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: github.com",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /org/repo.git/info/refs?service=git-upload-pack",
          `Authorization: Basic ${basicEncoded}`,
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rGit.status, 200);
      const expectedBasic = Buffer.from(
        "x-access-token:ghp_real:colon:token",
      ).toString("base64");
      assert.equal(
        JSON.parse(rGit.body).upstreamHeaders.authorization,
        `Basic ${expectedBasic}`,
      );

      // 6. 302 redirect is returned verbatim without following!
      const r302 = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/redirect",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(r302.status, 302);
      assert.equal(r302.headers.location, "https://evil.example.test/steal");

      // 7. Revoke grant mid-connection on the SAME keep-alive socket (SCB-09)!
      assert.equal(store.revokeSessionGrant(sessionKey, "gr-bearer"), true);
      const rRevoked = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rRevoked.status, 403);
      assert.deepEqual(JSON.parse(rRevoked.body), {
        error: "scb_grant_revoked",
      });

      // 8. SCB-7.4: Resumed/forked sandbox with a fresh sandbox_id fails closed 403 scb_session_unauthorized!
      const forkedJwt = signJwt(
        { alg: "RS256", kid: "kid-1" },
        makeSandboxClaims({
          sandbox_id: "sbx_session_forked_002",
          sandbox_name: "agent-sandbox-1",
        }),
        key1.privateKey,
      );
      const rFork = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${forkedJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rFork.status, 403);
      assert.deepEqual(JSON.parse(rFork.body), {
        error: "scb_session_unauthorized",
      });

      // 9. expectedSandboxName mismatch fails closed 403 scb_session_unauthorized.
      const wrongNameJwt = signJwt(
        { alg: "RS256", kid: "kid-1" },
        makeSandboxClaims({ sandbox_name: "wrong-sandbox-name" }),
        key1.privateKey,
      );
      const rWrongName = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: close",
          `Vercel-Sandbox-Oidc-Token: ${wrongNameJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rWrongName.status, 403);
      assert.deepEqual(JSON.parse(rWrongName.body), {
        error: "scb_session_unauthorized",
      });
    } finally {
      sock.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("blocks private/loopback upstream DNS resolution and literal IPv4/IPv6 addresses by default", async () => {
    const transport = createNodeHttpsUpstreamTransport();
    for (const host of ["localhost", "127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "[::1]"]) {
      await assert.rejects(
        () =>
          transport({
            method: "GET",
            host,
            port: 443,
            path: "/v1/secret",
            headers: [],
            body: Readable.from([]),
          }),
        (err) => err instanceof UpstreamSsrfBlockedError,
        `expected ${host} to fail closed with UpstreamSsrfBlockedError`,
      );
    }
  });

  it("streams GET request bodies when Content-Length > 0 or Transfer-Encoding is present", () => {
    assert.equal(shouldStreamUpstreamRequestBody("HEAD", [["Content-Length", "12"]]), false);
    assert.equal(shouldStreamUpstreamRequestBody("GET", []), false);
    assert.equal(shouldStreamUpstreamRequestBody("GET", [["Content-Length", "0"]]), false);
    assert.equal(shouldStreamUpstreamRequestBody("GET", [["Content-Length", "12"]]), true);
    assert.equal(
      shouldStreamUpstreamRequestBody("GET", [["Transfer-Encoding", "chunked"]]),
      true,
    );
    assert.equal(shouldStreamUpstreamRequestBody("POST", []), true);
  });

  it("handles mid-stream upstream response errors after headers without crashing the process", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const store = createInMemorySessionGrantStore();
    const sessionKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: SESSION_ID,
    };
    store.putSessionGrants(sessionKey, [makeBearerGrant("secret_stream_err")]);

    const handler = createVercelSandboxNodeHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamTransport: async () => {
        let pushed = false;
        const body = new Readable({
          read() {
            if (pushed) return;
            pushed = true;
            this.push("partial-chunk");
            setImmediate(() => this.destroy(new Error("simulated upstream reset")));
          },
        });
        return {
          status: 200,
          headers: [["content-type", "text/plain"]],
          body,
        };
      },
    });

    const server = createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = getServerPort(server);
    const validJwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    try {
      const sock = net.createConnection({ host: "127.0.0.1", port });
      await new Promise<void>((resolve) => sock.once("connect", () => resolve()));
      const chunks: Buffer[] = [];
      sock.on("data", (chunk) => chunks.push(chunk));
      const closed = new Promise<void>((resolve) => sock.once("close", () => resolve()));
      sock.write(
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: close",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/stream",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      await closed;
      const received = Buffer.concat(chunks).toString("utf8");
      assert.match(received, /^HTTP\/1\.1 200 /);
      assert.ok(
        !received.endsWith("0\r\n\r\n"),
        "aborted upstream stream must not terminate cleanly with final chunk",
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("returns 503 scb_store_error instead of throwing unhandled rejections when grantStore fails", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const failingStore = {
      async getSessionState() {
        throw new Error("simulated backend store timeout");
      },
    };
    const handler = createVercelSandboxNodeHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: failingStore,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
    });

    const server = createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = getServerPort(server);
    const validJwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    const sock = net.createConnection({ host: "127.0.0.1", port });
    await new Promise<void>((resolve) => sock.once("connect", () => resolve()));
    try {
      const res = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: close",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(res.status, 503);
      assert.deepEqual(JSON.parse(res.body), { error: "scb_store_error" });
    } finally {
      sock.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("returns 502 scb_upstream_failed (§8.1) when upstreamTransport fails before response headers", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const store = createInMemorySessionGrantStore();
    const sessionKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: SESSION_ID,
    };
    store.putSessionGrants(sessionKey, [makeBearerGrant("secret_up_fail")]);

    const handler = createVercelSandboxNodeHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamTransport: async () => {
        throw new Error("ECONNREFUSED");
      },
    });

    const server = createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = getServerPort(server);
    const validJwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    const sock = net.createConnection({ host: "127.0.0.1", port });
    await new Promise<void>((resolve) => sock.once("connect", () => resolve()));
    try {
      const res = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: close",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(res.status, 502);
      assert.deepEqual(JSON.parse(res.body), { error: "scb_upstream_failed" });
    } finally {
      sock.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe("createVercelSandboxFetchHandler (opt-in Web Fetch adapter)", () => {
  it("preserves raw Vercel-Forwarded-Path (SCB-16), enforces unknown session policy, and supports passthrough opt-in", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const store = createInMemorySessionGrantStore();
    const sessionKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: SESSION_ID,
    };
    store.putSessionGrants(sessionKey, [makeBearerGrant("secret_fetch_v1")]);

    const seenUpstream: Array<{
      url: string;
      redirect: RequestRedirect | undefined;
      auth: string | null;
      oidc: string | null;
    }> = [];
    const upstreamFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      seenUpstream.push({
        url,
        redirect: init?.redirect,
        auth: new Headers(init?.headers).get("authorization"),
        oidc: new Headers(init?.headers).get("vercel-sandbox-oidc-token"),
      });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const handler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch,
    });

    const jwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    // Valid request substitutes secret and strips OIDC header with redirect: manual.
    const okRes = await handler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1//items/./42?a=1",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
      }),
    );
    assert.equal(okRes.status, 200);
    assert.equal(seenUpstream.length, 1);
    assert.equal(seenUpstream[0]?.url, "https://api.example.test/v1/items/42?a=1");
    assert.equal(seenUpstream[0]?.redirect, "manual");
    assert.equal(seenUpstream[0]?.auth, "Bearer secret_fetch_v1");
    assert.equal(seenUpstream[0]?.oidc, null);

    // SCB-16 raw path traversal works cleanly on Web Fetch adapter!
    const travRes = await handler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/ok/%2e%2e/%2e%2e/admin/keys",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
      }),
    );
    assert.equal(travRes.status, 403);
    assert.deepEqual(await travRes.json(), { error: "scb_endpoint_denied" });

    const pct2fRes = await handler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/ok%2fadmin",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
      }),
    );
    assert.equal(pct2fRes.status, 400);
    assert.deepEqual(await pct2fRes.json(), { error: "scb_malformed_path" });

    // Unknown session fails closed by default; passthrough opt-in forwards unauthenticated without substitution.
    const unknownJwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims({ sandbox_id: "sbx_unknown_999" }),
      key1.privateKey,
    );
    const denyRes = await handler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": unknownJwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/public",
        },
      }),
    );
    assert.equal(denyRes.status, 403);

    const passthroughHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      onUnknownSession: "passthrough",
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch,
    });
    const ptRes = await passthroughHandler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": unknownJwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/public",
        },
      }),
    );
    assert.equal(ptRes.status, 200);
    assert.equal(seenUpstream[1]?.auth, null);

    // Strips Content-Encoding and Content-Length when upstream response carries Content-Encoding.
    const compressedHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch: async () =>
        new Response("decompressed-payload", {
          status: 200,
          headers: {
            "content-type": "text/plain",
            "content-encoding": "gzip",
            "content-length": "999",
          },
        }),
    });
    const compRes = await compressedHandler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/compressed",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
      }),
    );
    assert.equal(compRes.status, 200);
    assert.equal(compRes.headers.get("content-encoding"), null);
    assert.equal(compRes.headers.get("content-length"), null);
    assert.equal(await compRes.text(), "decompressed-payload");

    // Fails closed with 503 scb_store_error when grantStore rejects.
    const failingFetchHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: {
        async getSessionState() {
          throw new Error("simulated backend store timeout");
        },
      },
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
    });
    const storeErrRes = await failingFetchHandler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/items",
        },
      }),
    );
    assert.equal(storeErrRes.status, 503);
    assert.deepEqual(await storeErrRes.json(), { error: "scb_store_error" });

    // Returns 502 scb_upstream_failed (§8.1) when upstreamFetch fails.
    const failingUpstreamFetchHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch: async () => {
        throw new Error("simulated upstream connection reset");
      },
    });
    const upErrRes = await failingUpstreamFetchHandler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/items",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
      }),
    );
    assert.equal(upErrRes.status, 502);
    assert.deepEqual(await upErrRes.json(), { error: "scb_upstream_failed" });
  });
});

describe("authorizeMatchedRequest (pluggable provider-agnostic L7 policy hook)", () => {
  it("enforces path, metadata, and opt-in body caveats over HTTP/1.1 keep-alive without leaking secrets", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const store = createInMemorySessionGrantStore();
    const sessionKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: SESSION_ID,
    };

    const REAL_SECRET = "super_secret_live_token_never_in_hook";
    // Grant with NO static endpoint rules + custom x-* extension metadata to verify
    // strict canonicalization and secret-free metadata exposure in the hook.
    const rulelessGrant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-caveat",
      mode: "placeholder",
      expires_at: EXPIRES_AT,
      "x-policy-tier": "restricted",
      profile: {
        spec_version: "0.1",
        id: "generic-api-profile",
        credentials: [
          {
            id: "token",
            env: ["API_TOKEN"],
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_caveatHookTestPlaceholder01",
          secret: { kind: "inline", value: REAL_SECRET },
        },
      },
    };
    assert.equal(store.putSessionGrants(sessionKey, [rulelessGrant]).ok, true);

    const seenContexts: Array<{
      method: string;
      host: string;
      canonicalPath: string;
      rawQuery: string | null;
      matchedGrantIds: readonly string[];
      policyTier: unknown;
      serializedContext: string;
    }> = [];

    const seenUpstream: Array<{
      method: string;
      path: string;
      auth: string | undefined;
      body: string;
    }> = [];

    const upstreamTransport: UpstreamNodeTransport = async (req) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req.body) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      const auth = req.headers.find(([k]) => k.toLowerCase() === "authorization")?.[1];
      seenUpstream.push({
        method: req.method,
        path: req.path,
        auth,
        body: bodyStr,
      });
      const payload = JSON.stringify({
        ok: true,
        path: req.path,
        body: bodyStr,
      });
      return {
        status: 200,
        headers: [
          ["content-type", "application/json"],
          ["content-length", String(Buffer.byteLength(payload))],
        ],
        body: Readable.from([payload]),
      };
    };

    const handler = createVercelSandboxNodeHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamTransport,
      authorizeMatchedRequest: async (ctx: AuthorizeMatchedRequestContext) => {
        const snapshot = JSON.stringify({
          method: ctx.method,
          host: ctx.host,
          port: ctx.port,
          canonicalPath: ctx.canonicalPath,
          rawPath: ctx.rawPath,
          rawQuery: ctx.rawQuery,
          headers: ctx.headers,
          session: ctx.session,
          matchedGrantIds: ctx.matchedGrantIds,
          matchedGrants: ctx.matchedGrants,
        });
        seenContexts.push({
          method: ctx.method,
          host: ctx.host,
          canonicalPath: ctx.canonicalPath,
          rawQuery: ctx.rawQuery,
          matchedGrantIds: ctx.matchedGrantIds,
          policyTier: ctx.matchedGrants[0]?.extensions["x-policy-tier"],
          serializedContext: snapshot,
        });

        if (ctx.canonicalPath === "/v1/throw") {
          throw new Error("simulated policy hook exception");
        }

        if (
          ctx.method === "PUT" &&
          /^\/v1\/items\/[^/]+\/finalize$/.test(ctx.canonicalPath)
        ) {
          return {
            allow: false,
            status: 403,
            code: "policy_action_denied",
            message: "finalize action is blocked by L7 caveat",
          };
        }

        if (
          ctx.method === "POST" &&
          /^\/v1\/items\/[^/]+\/decisions$/.test(ctx.canonicalPath)
        ) {
          const rawBody = await ctx.readBody(128);
          if (rawBody === null) {
            return {
              allow: false,
              status: 413,
              code: "policy_body_too_large",
              message: "decision body exceeds 128 bytes",
            };
          }
          const parsed = JSON.parse(new TextDecoder().decode(rawBody)) as {
            decision?: string;
          };
          if (parsed.decision === "APPROVE") {
            return {
              allow: false,
              status: 403,
              code: "policy_decision_denied",
              message: "APPROVE decision is blocked",
            };
          }
          return { allow: true };
        }

        if (ctx.canonicalPath === "/v1/oversize-buggy-allow") {
          // Deliberately returns allow: true after readBody returns null;
          // proxy must still fail closed with 413 because stream was consumed.
          await ctx.readBody(16);
          return { allow: true };
        }

        return { allow: true };
      },
    });

    const server = createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = getServerPort(server);
    const validJwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    const sock = net.createConnection({ host: "127.0.0.1", port });
    await new Promise<void>((resolve) => sock.once("connect", () => resolve()));

    try {
      // 1. Path traversal attempt cannot bypass the hook: canonicalPath is /v1/items/42/finalize.
      const rFinalize = await sendRawHttp1Request(
        sock,
        [
          "PUT /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items/other/%2e%2e/42/./finalize?dry=0",
          "Authorization: Bearer scb_ph_v1_caveatHookTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rFinalize.status, 403);
      assert.deepEqual(JSON.parse(rFinalize.body), {
        error: "policy_action_denied",
        message: "finalize action is blocked by L7 caveat",
      });
      assert.equal(seenUpstream.length, 0);
      assert.equal(seenContexts[0]?.canonicalPath, "/v1/items/42/finalize");
      assert.equal(seenContexts[0]?.rawQuery, "dry=0");
      assert.equal(seenContexts[0]?.policyTier, "restricted");
      assert.equal(seenContexts[0]?.serializedContext.includes(REAL_SECRET), false);

      // 2. Malformed path (%2f) fails closed with 400 scb_malformed_path even without static grant rules.
      const rMalformed = await sendRawHttp1Request(
        sock,
        [
          "PUT /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items/42%2ffinalize",
          "Authorization: Bearer scb_ph_v1_caveatHookTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rMalformed.status, 400);
      assert.deepEqual(JSON.parse(rMalformed.body), { error: "scb_malformed_path" });
      assert.equal(seenUpstream.length, 0);

      // 3. Opt-in body inspection denies APPROVE without forwarding upstream.
      const denyBody = JSON.stringify({ decision: "APPROVE", note: "lgtm" });
      const rApprove = await sendRawHttp1Request(
        sock,
        [
          "POST /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items/42/decisions",
          "Authorization: Bearer scb_ph_v1_caveatHookTestPlaceholder01",
          "Content-Type: application/json",
          `Content-Length: ${Buffer.byteLength(denyBody)}`,
          "",
          denyBody,
        ].join("\r\n"),
      );
      assert.equal(rApprove.status, 403);
      assert.deepEqual(JSON.parse(rApprove.body), {
        error: "policy_decision_denied",
        message: "APPROVE decision is blocked",
      });
      assert.equal(seenUpstream.length, 0);

      // 4. Opt-in body inspection allows COMMENT and replays the exact buffered body + substituted secret!
      const allowBody = JSON.stringify({ decision: "COMMENT", note: "looks good" });
      const rComment = await sendRawHttp1Request(
        sock,
        [
          "POST /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/items//42/./decisions",
          "Authorization: Bearer scb_ph_v1_caveatHookTestPlaceholder01",
          "Content-Type: application/json",
          `Content-Length: ${Buffer.byteLength(allowBody)}`,
          "",
          allowBody,
        ].join("\r\n"),
      );
      assert.equal(rComment.status, 200);
      assert.equal(seenUpstream.length, 1);
      assert.equal(seenUpstream[0]?.path, "/v1/items/42/decisions");
      assert.equal(seenUpstream[0]?.auth, `Bearer ${REAL_SECRET}`);
      assert.equal(seenUpstream[0]?.body, allowBody);

      // 5. Unauthenticated passthrough (no matched grant) does NOT invoke authorizeMatchedRequest.
      const countBeforePassthrough = seenContexts.length;
      const rPassthrough = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/public/status",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rPassthrough.status, 200);
      assert.equal(seenContexts.length, countBeforePassthrough);

      // 6. Hook exception fails closed with 500 scb_policy_error.
      const rThrow = await sendRawHttp1Request(
        sock,
        [
          "GET /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: keep-alive",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/throw",
          "Authorization: Bearer scb_ph_v1_caveatHookTestPlaceholder01",
          "",
          "",
        ].join("\r\n"),
      );
      assert.equal(rThrow.status, 500);
      assert.deepEqual(JSON.parse(rThrow.body), { error: "scb_policy_error" });

      // 7. Oversized body fails closed with 413 even if a hook returns allow: true after null.
      const bigBody = "x".repeat(64);
      const rOversize = await sendRawHttp1Request(
        sock,
        [
          "POST /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: close",
          `Vercel-Sandbox-Oidc-Token: ${validJwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/oversize-buggy-allow",
          "Authorization: Bearer scb_ph_v1_caveatHookTestPlaceholder01",
          `Content-Length: ${Buffer.byteLength(bigBody)}`,
          "",
          bigBody,
        ].join("\r\n"),
      );
      assert.equal(rOversize.status, 413);
      assert.deepEqual(JSON.parse(rOversize.body), { error: "scb_payload_too_large" });

      // Verify zero hook contexts ever saw the substituted secret bytes.
      for (const ctx of seenContexts) {
        assert.equal(ctx.serializedContext.includes(REAL_SECRET), false);
      }
    } finally {
      sock.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("applies authorizeMatchedRequest identically in createVercelSandboxFetchHandler with body replay", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const store = createInMemorySessionGrantStore();
    const sessionKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: SESSION_ID,
    };
    store.putSessionGrants(sessionKey, [makeBearerGrant("secret_fetch_hook")]);

    const seenUpstream: Array<{ url: string; auth: string | null; body: string }> = [];
    const handler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch: async (input, init) => {
        const url =
          typeof input === "string"
            ? input
            : input instanceof URL
              ? input.toString()
              : input.url;
        const bodyText =
          init?.body instanceof Uint8Array
            ? new TextDecoder().decode(init.body)
            : typeof init?.body === "string"
              ? init.body
              : "";
        seenUpstream.push({
          url,
          auth: new Headers(init?.headers).get("authorization"),
          body: bodyText,
        });
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      authorizeMatchedRequest: async (ctx) => {
        const body = await ctx.readBody(256);
        if (!body) {
          return { allow: false, status: 413, code: "policy_body_too_large" };
        }
        const parsed = JSON.parse(new TextDecoder().decode(body)) as {
          action?: string;
        };
        if (parsed.action === "blocked") {
          return {
            allow: false,
            status: 403,
            code: "policy_denied",
            message: "blocked action",
          };
        }
        return { allow: true };
      },
    });

    const jwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    const denyRes = await handler(
      new Request(FORWARD_URL, {
        method: "POST",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/actions",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "content-type": "application/json",
        },
        body: JSON.stringify({ action: "blocked" }),
      }),
    );
    assert.equal(denyRes.status, 403);
    assert.deepEqual(await denyRes.json(), {
      error: "policy_denied",
      message: "blocked action",
    });
    assert.equal(seenUpstream.length, 0);

    const okPayload = JSON.stringify({ action: "permitted" });
    const okRes = await handler(
      new Request(FORWARD_URL, {
        method: "POST",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1//./actions",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "content-type": "application/json",
        },
        body: okPayload,
      }),
    );
    assert.equal(okRes.status, 200);
    assert.equal(seenUpstream.length, 1);
    assert.equal(seenUpstream[0]?.url, "https://api.example.test/v1/actions");
    assert.equal(seenUpstream[0]?.auth, "Bearer secret_fetch_hook");
    assert.equal(seenUpstream[0]?.body, okPayload);
  });

  it("deduplicates concurrent readBody() calls and fails closed on mid-stream errors in Fetch handler", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const store = createInMemorySessionGrantStore();
    const sessionKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: SESSION_ID,
    };
    store.putSessionGrants(sessionKey, [makeBearerGrant("secret_fetch_edge")]);

    const seenUpstream: string[] = [];
    const jwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    // 1. Concurrent readBody() calls must share one stream read without throwing ReadableStream locked.
    const concurrentBodies: Array<string | null> = [];
    const concurrentHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch: async (_input, init) => {
        seenUpstream.push(
          init?.body instanceof Uint8Array
            ? new TextDecoder().decode(init.body)
            : "",
        );
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      authorizeMatchedRequest: async (ctx) => {
        const [a, b] = await Promise.all([ctx.readBody(32), ctx.readBody(64)]);
        concurrentBodies.push(
          a ? new TextDecoder().decode(a) : null,
          b ? new TextDecoder().decode(b) : null,
        );
        return { allow: true };
      },
    });

    const concurrentRes = await concurrentHandler(
      new Request(FORWARD_URL, {
        method: "POST",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/concurrent",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
        body: "FIRSTSECON",
      }),
    );
    assert.equal(concurrentRes.status, 200);
    assert.deepEqual(concurrentBodies, ["FIRSTSECON", "FIRSTSECON"]);
    assert.deepEqual(seenUpstream, ["FIRSTSECON"]);

    // 1b. Subsequent readBody() with a smaller limit fails closed (413) even if the hook returns allow: true.
    let upstreamCalledOnSmallerLimit = false;
    const smallerLimitHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch: async () => {
        upstreamCalledOnSmallerLimit = true;
        return new Response("should not happen", { status: 200 });
      },
      authorizeMatchedRequest: async (ctx) => {
        const full = await ctx.readBody(64);
        assert.equal(full ? new TextDecoder().decode(full) : null, "FIRSTSECON");
        const tight = await ctx.readBody(4);
        assert.equal(tight, null);
        return { allow: true };
      },
    });
    const smallerRes = await smallerLimitHandler(
      new Request(FORWARD_URL, {
        method: "POST",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/smaller-limit",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
        body: "FIRSTSECON",
      }),
    );
    assert.equal(smallerRes.status, 413);
    assert.deepEqual(await smallerRes.json(), { error: "scb_payload_too_large" });
    assert.equal(upstreamCalledOnSmallerLimit, false);

    // 1c. Oversized body on a cloned Request with an unread sibling branch must not stall in reader.cancel().
    const cloneOversizedHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch: async () => new Response("should not happen", { status: 200 }),
      authorizeMatchedRequest: async (ctx) => {
        const body = await ctx.readBody(8);
        if (!body) {
          return { allow: false, status: 413, code: "policy_body_too_large" };
        }
        return { allow: true };
      },
    });
    const streamingOrig = new Request(FORWARD_URL, {
      method: "POST",
      headers: {
        "vercel-sandbox-oidc-token": jwt,
        "vercel-forwarded-host": "api.example.test",
        "vercel-forwarded-scheme": "https",
        "vercel-forwarded-path": "/v1/cloned-oversized",
        authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
      },
      body: new ReadableStream<Uint8Array>({
        pull(controller) {
          controller.enqueue(new TextEncoder().encode("0123456789ABCDEF"));
        },
      }),
      // @ts-expect-error Node undici requires duplex for ReadableStream request bodies.
      duplex: "half",
    });
    const clonedReq = streamingOrig.clone();
    const cloneRes = await Promise.race([
      cloneOversizedHandler(clonedReq),
      new Promise<never>((_resolve, reject) =>
        setTimeout(() => reject(new Error("cloned Request readBody stalled in reader.cancel()")), 1000),
      ),
    ]);
    assert.equal(cloneRes.status, 413);
    assert.deepEqual(await cloneRes.json(), { error: "policy_body_too_large" });
    await streamingOrig.body?.cancel().catch(() => {});

    // 2. Mid-stream error caught by hook returning { allow: true } must fail closed without calling upstream.
    let upstreamCalledOnError = false;
    const errHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch: async () => {
        upstreamCalledOnError = true;
        return new Response("should not happen", { status: 200 });
      },
      authorizeMatchedRequest: async (ctx) => {
        try {
          await ctx.readBody(1024);
        } catch {
          return { allow: true };
        }
        return { allow: true };
      },
    });

    let pullCount = 0;
    const brokenBody = new ReadableStream<Uint8Array>({
      pull(controller) {
        pullCount += 1;
        if (pullCount === 1) {
          controller.enqueue(new TextEncoder().encode("partial"));
        } else {
          controller.error(new Error("simulated mid-stream failure"));
        }
      },
    });
    const errRes = await errHandler(
      new Request(FORWARD_URL, {
        method: "POST",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/broken",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
        body: brokenBody,
        // @ts-expect-error Node undici requires duplex for ReadableStream request bodies.
        duplex: "half",
      }),
    );
    assert.equal(errRes.status, 400);
    assert.deepEqual(await errRes.json(), { error: "scb_body_read_error" });
    assert.equal(upstreamCalledOnError, false);
  });

  it("handles pre-aborted Node requests and overlapping Node readBody() calls without hanging or corrupting replay", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const store = createInMemorySessionGrantStore();
    const sessionKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: SESSION_ID,
    };
    store.putSessionGrants(sessionKey, [makeBearerGrant("secret_node_edge")]);
    const jwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    // 1. Overlapping readBody() calls across two TCP chunks replay the full body upstream.
    let replayedBody = "";
    const hookBodies: string[] = [];
    const overlapHandler = createVercelSandboxNodeHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamTransport: async (req) => {
        const chunks: Buffer[] = [];
        for await (const chunk of req.body) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        replayedBody = Buffer.concat(chunks).toString("utf8");
        return {
          status: 200,
          headers: [["content-type", "application/json"]],
          body: Readable.from([JSON.stringify({ ok: true })]),
        };
      },
      authorizeMatchedRequest: async (ctx) => {
        const first = ctx.readBody(1024);
        await new Promise((r) => setTimeout(r, 30));
        const second = ctx.readBody(1024);
        const [a, b] = await Promise.all([first, second]);
        hookBodies.push(
          a ? new TextDecoder().decode(a) : "",
          b ? new TextDecoder().decode(b) : "",
        );
        return { allow: true };
      },
    });

    const overlapServer = createServer((req, res) => {
      void overlapHandler(req, res);
    });
    await new Promise<void>((resolve) =>
      overlapServer.listen(0, "127.0.0.1", () => resolve()),
    );
    try {
      const port = getServerPort(overlapServer);
      const sock = net.createConnection({ host: "127.0.0.1", port });
      await new Promise<void>((resolve) => sock.once("connect", () => resolve()));
      try {
        const headerBlock = [
          "POST /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: close",
          `Vercel-Sandbox-Oidc-Token: ${jwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/overlap",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "Content-Length: 10",
          "",
          "",
        ].join("\r\n");
        sock.write(headerBlock + "FIRST");
        await new Promise((r) => setTimeout(r, 60));
        const res = await sendRawHttp1Request(sock, "SECON");
        assert.equal(res.status, 200);
        assert.deepEqual(hookBodies, ["FIRSTSECON", "FIRSTSECON"]);
        assert.equal(replayedBody, "FIRSTSECON");
      } finally {
        sock.destroy();
      }
    } finally {
      await new Promise<void>((resolve) => overlapServer.close(() => resolve()));
    }

    // 2. Client aborts mid-body while grantStore.getSessionState is awaiting -> readBody() rejects instead of hanging.
    let readBodyRejected = false;
    let hookDone!: () => void;
    const hookDonePromise = new Promise<void>((resolve) => {
      hookDone = resolve;
    });
    const slowStore = {
      async getSessionState(key: typeof sessionKey) {
        await new Promise((r) => setTimeout(r, 120));
        return store.getSessionState(key);
      },
    };
    const abortHandler = createVercelSandboxNodeHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: slowStore,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      authorizeMatchedRequest: async (ctx) => {
        try {
          await ctx.readBody(1024);
        } catch {
          readBodyRejected = true;
        } finally {
          hookDone();
        }
        return { allow: true };
      },
    });

    const abortServer = createServer((req, res) => {
      void abortHandler(req, res);
    });
    await new Promise<void>((resolve) =>
      abortServer.listen(0, "127.0.0.1", () => resolve()),
    );
    try {
      const port = getServerPort(abortServer);
      const sock = net.createConnection({ host: "127.0.0.1", port });
      await new Promise<void>((resolve) => sock.once("connect", () => resolve()));
      sock.write(
        [
          "POST /v1/egress HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Connection: close",
          `Vercel-Sandbox-Oidc-Token: ${jwt}`,
          "Vercel-Forwarded-Host: api.example.test",
          "Vercel-Forwarded-Scheme: https",
          "Vercel-Forwarded-Path: /v1/abort",
          "Authorization: Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
          "Content-Length: 100",
          "",
          "partial",
        ].join("\r\n"),
      );
      await new Promise((r) => setTimeout(r, 30));
      sock.destroy();

      await Promise.race([
        hookDonePromise,
        new Promise<never>((_resolve, reject) =>
          setTimeout(() => reject(new Error("readBody hung after client abort")), 1500),
        ),
      ]);
      assert.equal(readBodyRejected, true);
    } finally {
      await new Promise<void>((resolve) => abortServer.close(() => resolve()));
    }
  });

  it("supports multi-tenant tenantMode: 'grant-store' with zero JWKS fetches for unknown sessions, post-JWKS revocation safety, and bounded LRU JWKS eviction", async () => {
    const keyAlpha = makeRsaKeypair("kid-alpha");
    const keyBeta = makeRsaKeypair("kid-beta");
    const keyGamma = makeRsaKeypair("kid-gamma");
    const keyForged = makeRsaKeypair("kid-alpha");

    const jwksByTeam: Record<string, unknown> = {
      team_alpha: { keys: [keyAlpha.jwk] },
      team_beta: { keys: [keyBeta.jwk] },
      team_gamma: { keys: [keyGamma.jwk] },
    };

    const backing = createInMemorySessionGrantStore();
    let storeReads = 0;
    const countingStore = {
      async getSessionState(key: { teamId: string; projectId: string; sessionId: string }) {
        storeReads += 1;
        return backing.getSessionState(key);
      },
    };

    backing.putSessionGrants(
      { teamId: "team_alpha", projectId: "prj_alpha", sessionId: "sbx_alpha_1" },
      [makeBearerGrant("secret_alpha")],
    );
    backing.putSessionGrants(
      { teamId: "team_beta", projectId: "prj_beta", sessionId: "sbx_beta_1" },
      [makeBearerGrant("secret_beta")],
    );
    backing.putSessionGrants(
      { teamId: "team_gamma", projectId: "prj_gamma", sessionId: "sbx_gamma_1" },
      [makeBearerGrant("secret_gamma")],
    );

    // Combining tenantMode: "grant-store" with onUnknownSession: "passthrough" fails closed at startup.
    assert.throws(
      () =>
        createVercelSandboxFetchHandler({
          forwardURL: FORWARD_URL,
          tenantMode: "grant-store",
          onUnknownSession: "passthrough",
          grantStore: countingStore,
        }),
      /grant-store.*passthrough/i,
    );

    const fetchedTeams: string[] = [];
    const seenAuth: string[] = [];
    const handler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      tenantMode: "grant-store",
      grantStore: countingStore,
      maxJwksCacheEntries: 2,
      nowMs: () => NOW_MS,
      jwksFetch: async (input) => {
        const url = String(input);
        const match = url.match(/https:\/\/oidc\.vercel\.com\/([^/]+)\/\.well-known\/jwks\.json$/);
        assert.ok(match, `unexpected JWKS url: ${url}`);
        const team = match[1]!;
        fetchedTeams.push(team);
        const body = jwksByTeam[team];
        return body
          ? new Response(JSON.stringify(body), { status: 200 })
          : new Response("not found", { status: 404 });
      },
      upstreamFetch: async (_input, init) => {
        seenAuth.push(new Headers(init?.headers).get("authorization") ?? "");
        return new Response("ok", { status: 200 });
      },
    });

    const makeReq = (jwt: string) =>
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/items",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
      });

    // 1. Unknown session on an arbitrary team returns 403 with ZERO JWKS fetches.
    const unknownJwt = signJwt(
      { alg: "RS256", kid: "kid-alpha" },
      makeSandboxClaims({
        iss: "https://oidc.vercel.com/team_unregistered",
        team_id: "team_unregistered",
        project_id: "prj_x",
        sandbox_id: "sbx_forked_999",
      }),
      keyAlpha.privateKey,
    );
    const unknownRes = await handler(makeReq(unknownJwt));
    assert.equal(unknownRes.status, 403);
    assert.deepEqual(await unknownRes.json(), { error: "scb_session_unauthorized" });
    assert.deepEqual(fetchedTeams, []);
    assert.equal(storeReads, 1);

    // 2. Path-traversal team_id is rejected with 401 BEFORE grantStore or JWKS fetch.
    const traversalJwt = signJwt(
      { alg: "RS256", kid: "kid-alpha" },
      makeSandboxClaims({
        iss: "https://oidc.vercel.com/../evil",
        team_id: "../evil",
        project_id: "prj_x",
        sandbox_id: "sbx_1",
      }),
      keyAlpha.privateKey,
    );
    const traversalRes = await handler(makeReq(traversalJwt));
    assert.equal(traversalRes.status, 401);
    assert.equal(storeReads, 1);
    assert.deepEqual(fetchedTeams, []);

    // 3. Forged RS256 signature on an existing session returns 401 and never forwards.
    const forgedAlphaJwt = signJwt(
      { alg: "RS256", kid: "kid-alpha" },
      makeSandboxClaims({
        iss: "https://oidc.vercel.com/team_alpha",
        team_id: "team_alpha",
        project_id: "prj_alpha",
        sandbox_id: "sbx_alpha_1",
      }),
      keyForged.privateKey,
    );
    const forgedRes = await handler(makeReq(forgedAlphaJwt));
    assert.equal(forgedRes.status, 401);
    assert.deepEqual(seenAuth, []);

    // 4. Registered sessions across three customer teams succeed with fresh post-JWKS reads
    //    and LRU eviction (maxJwksCacheEntries: 2) evicts team_alpha after team_beta + team_gamma.
    const alphaJwt = signJwt(
      { alg: "RS256", kid: "kid-alpha" },
      makeSandboxClaims({
        iss: "https://oidc.vercel.com/team_alpha",
        team_id: "team_alpha",
        project_id: "prj_alpha",
        sandbox_id: "sbx_alpha_1",
      }),
      keyAlpha.privateKey,
    );
    const betaJwt = signJwt(
      { alg: "RS256", kid: "kid-beta" },
      makeSandboxClaims({
        iss: "https://oidc.vercel.com/team_beta",
        team_id: "team_beta",
        project_id: "prj_beta",
        sandbox_id: "sbx_beta_1",
      }),
      keyBeta.privateKey,
    );
    const gammaJwt = signJwt(
      { alg: "RS256", kid: "kid-gamma" },
      makeSandboxClaims({
        iss: "https://oidc.vercel.com/team_gamma",
        team_id: "team_gamma",
        project_id: "prj_gamma",
        sandbox_id: "sbx_gamma_1",
      }),
      keyGamma.privateKey,
    );

    const readsBeforeAlpha = storeReads;
    assert.equal((await handler(makeReq(alphaJwt))).status, 200);
    assert.equal(
      storeReads,
      readsBeforeAlpha + 2,
      "expected pre-JWKS admission lookup plus fresh post-verification grantStore read",
    );

    assert.equal((await handler(makeReq(betaJwt))).status, 200);
    assert.equal((await handler(makeReq(gammaJwt))).status, 200);
    const fetchesBeforeAlphaReload = fetchedTeams.length;
    assert.equal((await handler(makeReq(alphaJwt))).status, 200);
    assert.equal(
      fetchedTeams.length,
      fetchesBeforeAlphaReload + 1,
      "team_alpha should have been evicted from the 2-entry LRU JWKS cache",
    );
    assert.deepEqual(seenAuth, [
      "Bearer secret_alpha",
      "Bearer secret_beta",
      "Bearer secret_gamma",
      "Bearer secret_alpha",
    ]);

    // 5. Concurrent SCB-09 revocation during JWKS retrieval is observed post-verification.
    const raceStore = createInMemorySessionGrantStore();
    const raceKey = {
      teamId: "team_alpha",
      projectId: "prj_alpha",
      sessionId: "sbx_alpha_1",
    };
    raceStore.putSessionGrants(raceKey, [makeBearerGrant("secret_revoked_in_flight")]);
    let raceForwarded = false;
    const raceHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      tenantMode: "grant-store",
      grantStore: raceStore,
      nowMs: () => NOW_MS,
      jwksFetch: async () => {
        // Simulate revocation completing while JWKS fetch is in flight.
        raceStore.revokeSessionGrant(raceKey, "gr-bearer");
        return new Response(JSON.stringify({ keys: [keyAlpha.jwk] }), { status: 200 });
      },
      upstreamFetch: async () => {
        raceForwarded = true;
        return new Response("must not forward", { status: 200 });
      },
    });
    const raceRes = await raceHandler(makeReq(alphaJwt));
    assert.equal(raceRes.status, 403);
    assert.deepEqual(await raceRes.json(), { error: "scb_grant_revoked" });
    assert.equal(raceForwarded, false);

    // 5b. Concurrent SCB-09 revocation or session deletion while authorizeMatchedRequest
    //     awaits readBody() fails closed and never dispatches pre-hook substituted credentials.
    const hookRaceStore = createInMemorySessionGrantStore();
    hookRaceStore.putSessionGrants(raceKey, [makeBearerGrant("secret_revoked_during_hook")]);
    let hookRaceForwarded = false;
    const hookRaceHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      tenantMode: "grant-store",
      grantStore: hookRaceStore,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [keyAlpha.jwk] }), { status: 200 }),
      authorizeMatchedRequest: async (ctx) => {
        await ctx.readBody(256);
        // Simulate grant revocation completing while the body policy hook was awaiting.
        hookRaceStore.revokeSessionGrant(raceKey, "gr-bearer");
        return { allow: true };
      },
      upstreamFetch: async () => {
        hookRaceForwarded = true;
        return new Response("must not forward", { status: 200 });
      },
    });
    const hookRaceRes = await hookRaceHandler(
      new Request(FORWARD_URL, {
        method: "POST",
        headers: {
          "vercel-sandbox-oidc-token": alphaJwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/items",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
        body: JSON.stringify({ op: "write" }),
      }),
    );
    assert.equal(hookRaceRes.status, 403);
    assert.deepEqual(await hookRaceRes.json(), { error: "scb_grant_revoked" });
    assert.equal(hookRaceForwarded, false);

    // 6. Custom oidcVerifier whose verified claims differ from unverifiedKey reads fresh state for verified claims.
    const mismatchedHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      tenantMode: "grant-store",
      grantStore: backing,
      nowMs: () => NOW_MS,
      oidcVerifier: {
        async verify(_token, verifyOpts) {
          await verifyOpts?.authorizeSession?.({
            teamId: "team_alpha",
            projectId: "prj_alpha",
            sessionId: "sbx_alpha_1",
          });
          return {
            ok: true,
            claims: {
              iss: "https://oidc.vercel.com/team_beta",
              aud: FORWARD_URL,
              team_id: "team_beta",
              project_id: "prj_beta",
              sandbox_id: "sbx_unregistered_mismatch",
              workload_type: "sandbox",
              exp: Math.floor(NOW_MS / 1000) + 3600,
            },
          };
        },
      },
      upstreamFetch: async () => new Response("must not forward", { status: 200 }),
    });
    const mismatchRes = await mismatchedHandler(makeReq(alphaJwt));
    assert.equal(mismatchRes.status, 403);
    assert.deepEqual(await mismatchRes.json(), { error: "scb_session_unauthorized" });
  });

  it("emits secret-free ScbProxyRequestSummary via onRequestComplete across outcomes without breaking responses when the hook throws", async () => {
    const key1 = makeRsaKeypair("kid-1");
    const store = createInMemorySessionGrantStore();
    const sessionKey = {
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      sessionId: SESSION_ID,
    };
    const SECRET = "super_secret_never_logged_999";
    store.putSessionGrants(sessionKey, [makeBearerGrant(SECRET)]);

    const summaries: ScbProxyRequestSummary[] = [];
    let throwMode: "none" | "sync" | "async" = "none";
    const handler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      grantStore: store,
      nowMs: () => NOW_MS,
      jwksFetch: async () =>
        new Response(JSON.stringify({ keys: [key1.jwk] }), { status: 200 }),
      upstreamFetch: async () => new Response("ok", { status: 201 }),
      onRequestComplete: (summary) => {
        summaries.push(summary);
        if (throwMode === "sync") {
          throw new Error("telemetry sink down");
        }
        if (throwMode === "async") {
          return Promise.reject(new Error("async telemetry sink down"));
        }
      },
    });

    const jwt = signJwt(
      { alg: "RS256", kid: "kid-1" },
      makeSandboxClaims(),
      key1.privateKey,
    );

    // 1. Authenticated forward reports matchedGrantIds and upstream status.
    const rOk = await handler(
      new Request(FORWARD_URL, {
        method: "POST",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/deploy",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
      }),
    );
    assert.equal(rOk.status, 201);

    // 2. Unauthenticated passthrough reports action: "forward" with empty matchedGrantIds;
    //    both sync throws and async rejections in onRequestComplete are isolated.
    throwMode = "sync";
    const rPass = await handler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/public",
        },
      }),
    );
    assert.equal(rPass.status, 201, "throwing onRequestComplete must not break response");

    let unhandledRejectionSeen = false;
    const onUnhandled = () => {
      unhandledRejectionSeen = true;
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      throwMode = "async";
      const rAsyncPass = await handler(
        new Request(FORWARD_URL, {
          method: "GET",
          headers: {
            "vercel-sandbox-oidc-token": jwt,
            "vercel-forwarded-host": "api.example.test",
            "vercel-forwarded-scheme": "https",
            "vercel-forwarded-path": "/v1/public-async",
          },
        }),
      );
      assert.equal(rAsyncPass.status, 201);
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.equal(
        unhandledRejectionSeen,
        false,
        "rejecting async onRequestComplete must not emit unhandledRejection",
      );
    } finally {
      process.off("unhandledRejection", onUnhandled);
      throwMode = "none";
    }

    // 3. Revoked grant reports stage: "evaluate", status: 403, errorCode: "scb_grant_revoked".
    store.revokeSessionGrant(sessionKey, "gr-bearer");
    const rRevoked = await handler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": jwt,
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/deploy",
          authorization: "Bearer scb_ph_v1_proxyBearerTestPlaceholder01",
        },
      }),
    );
    assert.equal(rRevoked.status, 403);

    // 4. Missing OIDC header reports stage: "envelope", status: 401.
    const rMissing = await handler(
      new Request(FORWARD_URL, {
        method: "GET",
        headers: {
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-path": "/v1/deploy",
        },
      }),
    );
    assert.equal(rMissing.status, 401);

    assert.equal(summaries.length, 5);
    assert.deepEqual(
      summaries.map((s) => ({
        action: s.action,
        stage: s.stage,
        status: s.status,
        matchedGrantIds: s.matchedGrantIds,
        errorCode: s.errorCode,
      })),
      [
        {
          action: "forward",
          stage: "upstream",
          status: 201,
          matchedGrantIds: ["gr-bearer"],
          errorCode: undefined,
        },
        {
          action: "forward",
          stage: "upstream",
          status: 201,
          matchedGrantIds: [],
          errorCode: undefined,
        },
        {
          action: "forward",
          stage: "upstream",
          status: 201,
          matchedGrantIds: [],
          errorCode: undefined,
        },
        {
          action: "reject",
          stage: "evaluate",
          status: 403,
          matchedGrantIds: [],
          errorCode: "scb_grant_revoked",
        },
        {
          action: "reject",
          stage: "envelope",
          status: 401,
          matchedGrantIds: [],
          errorCode: "scb_oidc_unauthorized",
        },
      ],
    );
    assert.equal(JSON.stringify(summaries).includes(SECRET), false);
    assert.equal(
      JSON.stringify(summaries).includes("scb_ph_v1_proxyBearerTestPlaceholder01"),
      false,
    );
  });
});

