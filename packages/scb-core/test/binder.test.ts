import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  DEFAULT_EVALUATOR_CAPABILITIES,
  renderScbGuestArtifacts,
  validateScbGrantBatch,
  type ScbGrant,
  type ScbSessionBinder,
} from "../src/index.ts";

const NOW_MS = Date.parse("2026-12-20T00:00:00.000Z");

describe("@scb/core renderScbGuestArtifacts & ScbSessionBinder", () => {
  it("renders secret-free guestEnv, guestFiles, sorted hosts, grant summaries, and nextExpiryMs", () => {
    const phGrant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-z-placeholder",
      mode: "placeholder",
      expires_at: new Date(NOW_MS + 600_000).toISOString(),
      profile: {
        spec_version: "0.1",
        id: "npm.registry",
        credentials: [
          {
            id: "token",
            env: ["NPM_TOKEN"],
            files: [
              {
                path: "/root/.npmrc",
                content: "//registry.npmjs.org/:_authToken={{placeholder}}\n",
              },
            ],
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
          {
            id: "org_header",
            companion: true,
            placements: [{ kind: "header", name: "x-registry-org" }],
          },
        ],
        endpoints: [{ host: "registry.npmjs.org", port: 443 }],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_npmGuestArtifactPlaceholder01",
          secret: { kind: "inline", value: "npm_REAL_SECRET_NEVER_RENDERED" },
        },
        org_header: {
          secret: { kind: "inline", value: "org_REAL_COMPANION_NEVER_RENDERED" },
        },
      },
    };

    const injectGrant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-a-inject",
      mode: "inject",
      expires_at: new Date(NOW_MS + 120_000).toISOString(),
      profile: {
        spec_version: "0.1",
        id: "gateway.inject",
        credentials: [
          {
            id: "key",
            env: ["SHOULD_NOT_BE_RENDERED_IN_INJECT_MODE"],
            placements: [{ kind: "header", name: "X-API-Key" }],
          },
        ],
        endpoints: [{ host: "ai.example.test", port: 443 }],
      },
      bindings: {
        key: {
          secret: { kind: "inline", value: "ai_REAL_INJECT_SECRET_NEVER_RENDERED" },
        },
      },
    };

    const batch = validateScbGrantBatch([phGrant, injectGrant]);
    assert.equal(batch.ok, true);

    const artifacts = renderScbGuestArtifacts(batch.grants, NOW_MS);
    assert.deepEqual(artifacts.guestEnv, {
      NPM_TOKEN: "scb_ph_v1_npmGuestArtifactPlaceholder01",
    });
    assert.deepEqual(artifacts.guestFiles, [
      {
        path: "/root/.npmrc",
        content: "//registry.npmjs.org/:_authToken=scb_ph_v1_npmGuestArtifactPlaceholder01\n",
        mode: 0o600,
        grantId: "gr-z-placeholder",
        credentialId: "token",
      },
    ]);
    assert.deepEqual(artifacts.hosts, ["ai.example.test", "registry.npmjs.org"]);
    assert.equal(artifacts.nextExpiryMs, NOW_MS + 120_000);
    assert.deepEqual(
      artifacts.grants.map((g) => g.grantId),
      ["gr-a-inject", "gr-z-placeholder"],
    );

    const serialized = JSON.stringify(artifacts);
    assert.equal(serialized.includes("npm_REAL_SECRET_NEVER_RENDERED"), false);
    assert.equal(serialized.includes("org_REAL_COMPANION_NEVER_RENDERED"), false);
    assert.equal(serialized.includes("ai_REAL_INJECT_SECRET_NEVER_RENDERED"), false);
  });

  it("supports a minimal native ScbSessionBinder implementation cleanly", async () => {
    const sessions = new Map<string, ScbGrant[]>();
    const nativeBinder: ScbSessionBinder<undefined> = {
      substrate: "native",
      capabilities: DEFAULT_EVALUATOR_CAPABILITIES,
      async prepare(grants, options) {
        const batch = validateScbGrantBatch(grants, {
          allowNonExpiring: options?.allowNonExpiring ?? false,
          requirePlaceholders: true,
        });
        if (!batch.ok) {
          return {
            ok: false,
            error: batch.error,
            missing_capabilities: [],
            reasons: batch.reasons,
          };
        }
        return {
          ok: true,
          substrate: "native",
          networkConfig: undefined,
          ...renderScbGuestArtifacts(batch.grants, options?.nowMs),
        };
      },
      async replaceGrants(session, grants) {
        sessions.set(session.sessionId, [...grants]);
        return { ok: true };
      },
      async refreshGrant(session, grant) {
        const list = sessions.get(session.sessionId) ?? [];
        sessions.set(session.sessionId, [
          ...list.filter((g) => g.grant_id !== grant.grant_id),
          grant,
        ]);
        return { ok: true };
      },
      async revokeGrant(session, grantId) {
        const list = sessions.get(session.sessionId) ?? [];
        const next = list.filter((g) => g.grant_id !== grantId);
        sessions.set(session.sessionId, next);
        return next.length < list.length;
      },
      async unbindSession(session) {
        return sessions.delete(session.sessionId);
      },
    };

    const prepared = await nativeBinder.prepare([], { nowMs: NOW_MS });
    assert.equal(prepared.ok, true);
    assert.equal(prepared.substrate, "native");
    assert.equal(prepared.networkConfig, undefined);
    assert.deepEqual(prepared.hosts, []);

    assert.deepEqual(await nativeBinder.replaceGrants({ sessionId: "vm-1" }, []), {
      ok: true,
    });
    assert.equal(await nativeBinder.revokeGrant({ sessionId: "vm-1" }, "gr-missing"), false);
    assert.equal(await nativeBinder.unbindSession({ sessionId: "vm-1" }), true);
    assert.equal(await nativeBinder.unbindSession({ sessionId: "vm-1" }), false);
  });
});
