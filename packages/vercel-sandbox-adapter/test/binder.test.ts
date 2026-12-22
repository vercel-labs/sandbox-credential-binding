import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { describe, it } from "node:test";

import {
  DEFAULT_EVALUATOR_CAPABILITIES,
  createForwardedScbBinder,
  validateScbGrant,
  validateScbGrantBatch,
  validateScbInPlaceRefresh,
  validateScbOwnerReplace,
  type NetworkPolicy,
  type ScbGrant,
  type ScbMutableSessionGrantStore,
  type ScbSandboxSessionKey,
  type ScbSessionState,
} from "../src/index.ts";
import {
  createInMemorySessionGrantStore,
  createVercelSandboxFetchHandler,
  formatSessionKey,
  openSessionState,
  sealSessionState,
  type SandboxOidcVerifier,
} from "../src/proxy/index.ts";

const FORWARD_URL = "https://scb-proxy.example.com/api/scb-proxy";
const TEAM_ID = "team_prod_001";
const PROJECT_ID = "prj_prod_001";
const SESSION_ID = "sbx_session_001";
const NOW_MS = Date.parse("2026-12-20T00:00:00.000Z");
const EXPIRES_AT = new Date(NOW_MS + 300_000).toISOString();

function makeGrant(overrides: {
  grantId?: string;
  host?: string;
  placeholder?: string;
  secret?: string;
  expiresAt?: string | null;
} = {}): ScbGrant {
  return {
    spec_version: "0.1",
    grant_id: overrides.grantId ?? "gr-api",
    mode: "placeholder",
    expires_at: overrides.expiresAt !== undefined ? overrides.expiresAt : EXPIRES_AT,
    profile: {
      spec_version: "0.1",
      id: "example.api",
      credentials: [
        {
          id: "token",
          env: ["EXAMPLE_API_TOKEN"],
          files: [{ path: "/tmp/example.cfg", content: "token={{placeholder}}\n" }],
          placements: [{ kind: "authorization", scheme: "bearer" }],
        },
      ],
      endpoints: [
        {
          host: overrides.host ?? "api.example.test",
          port: 443,
          rules: [
            { action: "allow", methods: ["GET", "POST"], paths: ["/v1/**"] },
            { action: "deny", methods: ["POST"], paths: ["/v1/admin/**"] },
          ],
        },
      ],
    },
    bindings: {
      token: {
        placeholder: overrides.placeholder ?? "scb_ph_v1_binderTestPlaceholder0001",
        secret: { kind: "inline", value: overrides.secret ?? "sk_live_secret_v1" },
      },
    },
  };
}

describe("createForwardedScbBinder (RFC 0002 ScbSessionBinder)", () => {
  it("validates startup options eagerly", () => {
    const grantStore = createInMemorySessionGrantStore();
    assert.throws(() =>
      createForwardedScbBinder({
        forwardURL: "http://insecure.example.com/proxy",
        grantStore,
      }),
    );
    assert.throws(() =>
      createForwardedScbBinder({
        forwardURL: FORWARD_URL,
        grantStore,
        basePolicy: "deny_all" as unknown as NetworkPolicy,
      }),
    );
  });

  it("prepares secret-free guest artifacts and forwardURL NetworkPolicy", async () => {
    const grantStore = createInMemorySessionGrantStore();
    const binder = createForwardedScbBinder({
      forwardURL: FORWARD_URL,
      grantStore,
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      basePolicy: "allow-all",
    });

    assert.equal(binder.substrate, "forwarded");
    assert.deepEqual(binder.capabilities, DEFAULT_EVALUATOR_CAPABILITIES);

    const grant = makeGrant();
    const prepared = await binder.prepare([grant], { nowMs: NOW_MS });
    assert.equal(prepared.ok, true);
    assert.equal(prepared.substrate, "forwarded");
    assert.deepEqual(prepared.hosts, ["api.example.test"]);
    assert.deepEqual(prepared.guestEnv, {
      EXAMPLE_API_TOKEN: "scb_ph_v1_binderTestPlaceholder0001",
    });
    assert.equal(prepared.guestFiles.length, 1);
    assert.equal(
      prepared.guestFiles[0]?.content,
      "token=scb_ph_v1_binderTestPlaceholder0001\n",
    );
    assert.equal(prepared.nextExpiryMs, NOW_MS + 300_000);
    assert.deepEqual(prepared.networkConfig.networkPolicy, {
      allow: {
        "*": [],
        "api.example.test": [{ forwardURL: FORWARD_URL }],
      },
    });
    assert.equal(JSON.stringify(prepared).includes("sk_live_secret_v1"), false);
  });

  it("enforces session key resolution, §7.2 refresh/replace invariants, capability checks, and revocation", async () => {
    const grantStore = createInMemorySessionGrantStore();
    const binder = createForwardedScbBinder({
      forwardURL: FORWARD_URL,
      grantStore,
      basePolicy: "allow-all",
    });

    const grantV1 = makeGrant({ secret: "sk_live_secret_v1" });

    // Missing teamId / projectId fails closed when no defaults configured.
    const missingTeam = await binder.replaceGrants({ sessionId: SESSION_ID }, [grantV1]);
    assert.equal(missingTeam.ok, false);
    assert.equal(missingTeam.error, "scb_invalid_grant");

    const session = { teamId: TEAM_ID, projectId: PROJECT_ID, sessionId: SESSION_ID };
    assert.deepEqual(
      await binder.replaceGrants(session, [grantV1], {
        expectedSandboxName: "agent-prod-1",
      }),
      { ok: true },
    );

    const state1 = await grantStore.getSessionState(session);
    assert.equal(state1?.expectedSandboxName, "agent-prod-1");
    assert.equal(state1?.grants.length, 1);

    // In-place secret rotation succeeds while preserving placeholder.
    const grantV2 = makeGrant({
      secret: "sk_live_secret_v2",
      expiresAt: new Date(NOW_MS + 600_000).toISOString(),
    });
    assert.deepEqual(await binder.refreshGrant(session, grantV2), { ok: true });

    // Refresh attempting to widen host or change placeholder fails closed.
    const widened = makeGrant({ host: "*.example.test", secret: "sk_live_secret_v3" });
    const widenedRes = await binder.refreshGrant(session, widened);
    assert.equal(widenedRes.ok, false);
    assert.equal(widenedRes.error, "scb_grant_conflict");

    // Refresh introducing an unsupported capability fails closed with scb_unsupported.
    const unsupported: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-bot",
      mode: "placeholder",
      expires_at: EXPIRES_AT,
      profile: {
        spec_version: "0.1",
        id: "telegram.bot",
        credentials: [
          { id: "tok", placements: [{ kind: "path_template", pattern: "/bot{credential}/**" }] },
        ],
        endpoints: [{ host: "api.telegram.org", port: 443 }],
      },
      bindings: {
        tok: {
          placeholder: "scb_ph_v1_unsupportedCapToken00001",
          secret: { kind: "inline", value: "real-bot-secret" },
        },
      },
    };
    const unsupRes = await binder.refreshGrant(session, unsupported);
    assert.equal(unsupRes.ok, false);
    assert.equal(unsupRes.error, "scb_unsupported");
    assert.deepEqual(unsupRes.missing_capabilities, ["scb.path_template"]);

    // Refresh targeting the proxy's own host fails closed to prevent forwarding loop.
    const loopGrant = makeGrant({
      grantId: "gr-loop",
      host: "scb-proxy.example.com",
      placeholder: "scb_ph_v1_loopGrantPlaceholder0001",
    });
    const loopRes = await binder.refreshGrant(session, loopGrant);
    assert.equal(loopRes.ok, false);
    assert.equal(loopRes.error, "scb_grant_conflict");

    // Revoke records tombstone; automated refresh cannot revive revoked grant_id.
    assert.equal(await binder.revokeGrant(session, "gr-api"), true);
    assert.equal(await binder.revokeGrant(session, "gr-api"), false);

    const reviveAttempt = await binder.refreshGrant(
      session,
      makeGrant({ placeholder: "scb_ph_v1_brandNewPlaceholder00002" }),
    );
    assert.equal(reviveAttempt.ok, false);
    assert.equal(reviveAttempt.error, "scb_grant_conflict");

    // Owner Replace MAY re-apply revoked grant_id with a newly minted placeholder.
    const reapplied = await binder.replaceGrants(session, [
      makeGrant({
        placeholder: "scb_ph_v1_brandNewPlaceholder00002",
        secret: "sk_live_secret_v3",
      }),
    ]);
    assert.deepEqual(reapplied, { ok: true });

    // Unbind removes session completely.
    assert.equal(await binder.unbindSession(session), true);
    assert.equal(await binder.unbindSession(session), false);
    assert.equal(await grantStore.getSessionState(session), null);
  });

  it("works end-to-end with an async AES-256-GCM sealed store and Fetch proxy handler", async () => {
    const encKey = randomBytes(32);
    const kv = new Map<string, string>();

    const sealedAsyncStore: ScbMutableSessionGrantStore = {
      async getSessionState(key: ScbSandboxSessionKey): Promise<ScbSessionState | null> {
        const raw = kv.get(formatSessionKey(key));
        return raw ? openSessionState(key, raw, encKey) : null;
      },
      async putSessionGrants(key, rawGrants, opts = {}) {
        const batch = validateScbGrantBatch(rawGrants, {
          allowNonExpiring: opts.allowNonExpiring ?? false,
          requirePlaceholders: true,
        });
        if (!batch.ok) return { ok: false, error: batch.error, reasons: batch.reasons };
        const existing = await this.getSessionState(key);
        const prevTombstones = existing?.tombstones ?? [];
        const check = validateScbOwnerReplace(
          existing?.grants ?? [],
          batch.grants,
          prevTombstones,
        );
        if (!check.ok) return { ok: false, error: "scb_grant_conflict", reasons: check.reasons };
        kv.set(
          formatSessionKey(key),
          sealSessionState(
            key,
            {
              grants: batch.grants,
              tombstones: [...prevTombstones, ...check.newlyTombstoned],
            },
            encKey,
          ),
        );
        return { ok: true };
      },
      async upsertSessionGrant(key, rawGrant, opts = {}) {
        const single = validateScbGrant(rawGrant, {
          allowNonExpiring: opts.allowNonExpiring ?? false,
          requirePlaceholders: true,
        });
        if (!single.ok) return { ok: false, error: single.error, reasons: single.reasons };
        const existing = await this.getSessionState(key);
        const prev = existing?.grants.find((g) => g.grant_id === single.grant.grant_id) ?? null;
        const check = validateScbInPlaceRefresh(prev, single.grant, {
          tombstones: existing?.tombstones ?? [],
        });
        if (!check.ok) return { ok: false, error: "scb_grant_conflict", reasons: check.reasons };
        const nextGrants = [
          ...(existing?.grants.filter((g) => g.grant_id !== single.grant.grant_id) ?? []),
          single.grant,
        ];
        kv.set(
          formatSessionKey(key),
          sealSessionState(
            key,
            { grants: nextGrants, tombstones: existing?.tombstones ?? [] },
            encKey,
          ),
        );
        return { ok: true };
      },
      async revokeSessionGrant(key, grantId) {
        const existing = await this.getSessionState(key);
        const target = existing?.grants.find((g) => g.grant_id === grantId);
        if (!existing || !target) return false;
        const placeholders = Object.values(target.bindings)
          .map((b) => b.placeholder)
          .filter((p): p is string => typeof p === "string");
        kv.set(
          formatSessionKey(key),
          sealSessionState(
            key,
            {
              grants: existing.grants.filter((g) => g.grant_id !== grantId),
              tombstones: [
                ...(existing.tombstones ?? []),
                { grantId, placeholders, reason: "revoked" },
              ],
            },
            encKey,
          ),
        );
        return true;
      },
      async deleteSession(key) {
        return kv.delete(formatSessionKey(key));
      },
    };

    const binder = createForwardedScbBinder({
      forwardURL: FORWARD_URL,
      grantStore: sealedAsyncStore,
      teamId: TEAM_ID,
      projectId: PROJECT_ID,
      basePolicy: "allow-all",
    });

    const stubOidcVerifier: SandboxOidcVerifier = {
      async verify() {
        return {
          ok: true,
          claims: {
            iss: `https://oidc.vercel.com/${TEAM_ID}`,
            aud: FORWARD_URL,
            team_id: TEAM_ID,
            project_id: PROJECT_ID,
            sandbox_id: SESSION_ID,
            workload_type: "sandbox",
            exp: Math.floor(NOW_MS / 1000) + 3600,
          },
        };
      },
    };

    const upstreamAuthHeaders: string[] = [];
    const proxyHandler = createVercelSandboxFetchHandler({
      forwardURL: FORWARD_URL,
      allowedTeamIds: [TEAM_ID],
      allowedProjectIds: [PROJECT_ID],
      grantStore: sealedAsyncStore,
      oidcVerifier: stubOidcVerifier,
      nowMs: () => NOW_MS,
      upstreamFetch: async (_input, init) => {
        const hdrs = new Headers(init?.headers);
        upstreamAuthHeaders.push(hdrs.get("authorization") ?? "");
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });

    const makeForwardedReq = () =>
      new Request(`${FORWARD_URL}/v1/items`, {
        method: "GET",
        headers: {
          "vercel-sandbox-oidc-token": "stub.jwt.token",
          "vercel-forwarded-host": "api.example.test",
          "vercel-forwarded-scheme": "https",
          "vercel-forwarded-port": "443",
          "vercel-forwarded-path": "/v1/items",
          authorization: "Bearer scb_ph_v1_binderTestPlaceholder0001",
        },
      });

    // 1. Bind initial grant via binder -> proxy substitutes secret_v1.
    const g1 = makeGrant({ secret: "sk_live_secret_v1" });
    assert.deepEqual(await binder.replaceGrants({ sessionId: SESSION_ID }, [g1]), {
      ok: true,
    });
    const res1 = await proxyHandler(makeForwardedReq());
    assert.equal(res1.status, 200);
    assert.equal(upstreamAuthHeaders.at(-1), "Bearer sk_live_secret_v1");

    // 2. Refresh via binder -> proxy immediately substitutes secret_v2.
    const g2 = makeGrant({ secret: "sk_live_secret_v2" });
    assert.deepEqual(await binder.refreshGrant({ sessionId: SESSION_ID }, g2), {
      ok: true,
    });
    const res2 = await proxyHandler(makeForwardedReq());
    assert.equal(res2.status, 200);
    assert.equal(upstreamAuthHeaders.at(-1), "Bearer sk_live_secret_v2");

    // 3. Revoke via binder -> proxy returns 403 scb_grant_revoked.
    assert.equal(await binder.revokeGrant({ sessionId: SESSION_ID }, "gr-api"), true);
    const res3 = await proxyHandler(makeForwardedReq());
    assert.equal(res3.status, 403);
    assert.deepEqual(await res3.json(), { error: "scb_grant_revoked" });

    // 4. Unbind session -> proxy returns 403 scb_session_unauthorized.
    assert.equal(await binder.unbindSession({ sessionId: SESSION_ID }), true);
    const res4 = await proxyHandler(makeForwardedReq());
    assert.equal(res4.status, 403);
    assert.deepEqual(await res4.json(), { error: "scb_session_unauthorized" });
  });
});
