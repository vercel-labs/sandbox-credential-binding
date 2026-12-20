import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  compileVercelSandboxPolicy,
  lowerScbGrantsToForwardPolicy,
} from "../src/index.ts";

const NOW_MS = Date.parse("2026-12-20T00:00:00.000Z");
const EXPIRES_AT = new Date(NOW_MS + 300_000).toISOString();
const FORWARD_URL = "https://scb-proxy.example.com/v1/egress";

function makeBearerGrant(id, host, overrides = {}) {
  return {
    spec_version: "0.1",
    grant_id: id,
    mode: "placeholder",
    expires_at: EXPIRES_AT,
    profile: {
      spec_version: "0.1",
      id: `profile-${id}`,
      credentials: [
        {
          id: "token",
          env: [`TOKEN_${id.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`],
          placements: [{ kind: "authorization", scheme: "bearer" }],
        },
      ],
      endpoints: [{ host, port: 443 }],
    },
    bindings: {
      token: {
        placeholder: `scb_ph_v1_${id.replace(/[^a-zA-Z0-9]/g, "")}PlaceholderValue000001`,
        secret: { kind: "inline", value: `sk_live_secret_${id}` },
      },
    },
    ...overrides,
  };
}

function makeGitBasicDenyGrant() {
  return {
    spec_version: "0.1",
    grant_id: "gr-git",
    mode: "placeholder",
    expires_at: EXPIRES_AT,
    profile: {
      spec_version: "0.1",
      id: "github-readonly",
      credentials: [
        {
          id: "token",
          env: ["GITHUB_TOKEN"],
          placements: [{ kind: "authorization_basic_password" }],
        },
      ],
      endpoints: [
        {
          host: "github.com",
          port: 443,
          rules: [
            {
              action: "allow",
              methods: ["GET", "POST"],
              paths: ["/org/repo.git/**"],
            },
            {
              action: "deny",
              methods: ["POST"],
              paths: ["/**/git-receive-pack"],
            },
          ],
        },
      ],
    },
    bindings: {
      token: {
        placeholder: "scb_ph_v1_gitBasicReadOnlyToken01",
        secret: { kind: "inline", value: "ghp_real_secret_never_in_policy" },
      },
    },
  };
}

function makeInjectGrant(id, host) {
  return {
    spec_version: "0.1",
    grant_id: id,
    mode: "inject",
    expires_at: EXPIRES_AT,
    profile: {
      spec_version: "0.1",
      id: `inject-${id}`,
      credentials: [
        {
          id: "token",
          placements: [{ kind: "authorization", scheme: "bearer" }],
        },
      ],
      endpoints: [{ host, port: 443 }],
    },
    bindings: {
      token: {
        secret: { kind: "inline", value: `sk_inject_secret_${id}` },
      },
    },
  };
}

describe("lowerScbGrantsToForwardPolicy (Tier 2 compiler)", () => {
  it("emits secret-free forwardURL NetworkPolicy for Basic auth + deny rules + query grants", () => {
    const gitGrant = makeGitBasicDenyGrant();
    const queryGrant = {
      spec_version: "0.1",
      grant_id: "gr-query",
      mode: "placeholder",
      expires_at: EXPIRES_AT,
      profile: {
        spec_version: "0.1",
        id: "query-service",
        credentials: [
          {
            id: "key",
            env: ["SEARCH_KEY"],
            files: [{ path: "/tmp/search.cfg", content: "key={{placeholder}}\n" }],
            placements: [{ kind: "query", param: "api_key" }],
          },
        ],
        endpoints: [{ host: "search.example.test", port: 8443 }],
      },
      bindings: {
        key: {
          placeholder: "scb_ph_v1_queryForwardPlaceholder01",
          secret: { kind: "inline", value: "real_query_secret_value" },
        },
      },
    };

    const res = lowerScbGrantsToForwardPolicy([gitGrant, queryGrant], {
      forwardURL: FORWARD_URL,
      basePolicy: "allow-all",
      nowMs: NOW_MS,
    });

    assert.equal(res.ok, true);
    assert.deepEqual(res.forwardedHosts, ["github.com", "search.example.test"]);
    assert.deepEqual(res.networkPolicy, {
      allow: {
        "*": [],
        "github.com": [{ forwardURL: FORWARD_URL }],
        "search.example.test": [{ forwardURL: FORWARD_URL }],
      },
    });
    assert.deepEqual(res.guestEnv, {
      GITHUB_TOKEN: "scb_ph_v1_gitBasicReadOnlyToken01",
      SEARCH_KEY: "scb_ph_v1_queryForwardPlaceholder01",
    });
    assert.equal(res.guestFiles.length, 1);
    assert.equal(
      res.guestFiles[0].content,
      "key=scb_ph_v1_queryForwardPlaceholder01\n",
    );

    // Zero raw secrets anywhere in the serialized Tier 2 output.
    const serialized = JSON.stringify(res);
    assert.equal(serialized.includes("ghp_real_secret_never_in_policy"), false);
    assert.equal(serialized.includes("real_query_secret_value"), false);

    // Reports informational warning degradations only (no high degradations!).
    assert.equal(
      res.degradations.every((d) => d.severity === "warning"),
      true,
    );
    assert.ok(
      res.degradations.some((d) => d.code === "forward_http1_alpn_only"),
    );
  });

  it("fails closed on invalid forwardURL, forwarding loop, and explicit direct proxy host exposure", () => {
    const g = makeBearerGrant("a", "api.example.test");

    const httpUrl = lowerScbGrantsToForwardPolicy([g], {
      forwardURL: "http://scb-proxy.example.com/egress",
      nowMs: NOW_MS,
    });
    assert.equal(httpUrl.ok, false);
    assert.equal(httpUrl.error, "scb_invalid_grant");

    const loopGrant = makeBearerGrant("loop", "scb-proxy.example.com");
    const loopRes = lowerScbGrantsToForwardPolicy([loopGrant], {
      forwardURL: FORWARD_URL,
      basePolicy: "allow-all",
      nowMs: NOW_MS,
    });
    assert.equal(loopRes.ok, false);
    assert.equal(loopRes.error, "scb_grant_conflict");

    const exposedProxy = lowerScbGrantsToForwardPolicy([g], {
      forwardURL: FORWARD_URL,
      basePolicy: { allow: ["api.example.test", "scb-proxy.example.com"] },
      nowMs: NOW_MS,
    });
    assert.equal(exposedProxy.ok, false);
    assert.equal(exposedProxy.error, "scb_grant_conflict");

    const optedIn = lowerScbGrantsToForwardPolicy([g], {
      forwardURL: FORWARD_URL,
      basePolicy: { allow: ["api.example.test", "scb-proxy.example.com"] },
      allowDirectProxyHost: true,
      nowMs: NOW_MS,
    });
    assert.equal(optedIn.ok, true);
  });

  it("fails closed on unsupported capabilities (scb.path_template, scb.aws_sigv4)", () => {
    const pathTemplateGrant = {
      spec_version: "0.1",
      grant_id: "gr-pt",
      mode: "placeholder",
      expires_at: EXPIRES_AT,
      profile: {
        spec_version: "0.1",
        id: "bot",
        credentials: [
          {
            id: "token",
            placements: [{ kind: "path_template", pattern: "/bot{credential}/**" }],
          },
        ],
        endpoints: [{ host: "api.telegram.org" }],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_telegramPlaceholder0001",
          secret: { kind: "inline", value: "real-bot-secret" },
        },
      },
    };
    const res = lowerScbGrantsToForwardPolicy([pathTemplateGrant], {
      forwardURL: FORWARD_URL,
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_unsupported");
    assert.deepEqual(res.missing_capabilities, ["scb.path_template"]);
  });

  it("fails closed when outer basePolicy has path-scoped response rules overlapping a Tier 2 host", () => {
    const g = makeBearerGrant("gr-outer-path", "api.example.test");
    const basePolicy = {
      allow: {
        "api.example.test": [
          {
            match: { path: "^/admin/.*" },
            response: { statusCode: 403, body: "denied" },
          },
        ],
      },
    };
    const standalone = lowerScbGrantsToForwardPolicy([g], {
      forwardURL: FORWARD_URL,
      basePolicy,
      nowMs: NOW_MS,
    });
    assert.equal(standalone.ok, false);
    assert.equal(standalone.error, "scb_grant_conflict");

    const hybrid = compileVercelSandboxPolicy([g], {
      tier1: { placeholderStrategy: "fail-closed" },
      tier2: { forwardURL: FORWARD_URL },
      basePolicy,
      nowMs: NOW_MS,
    });
    assert.equal(hybrid.ok, false);
    assert.equal(hybrid.error, "scb_grant_conflict");
  });
});

describe("compileVercelSandboxPolicy (hybrid Tier 1 + Tier 2 compiler)", () => {
  it("routes Tier 1-compatible inject grants to Tier 1 and Basic/deny grants to Tier 2 in one NetworkPolicy", () => {
    const injectGrant = makeInjectGrant("ai", "ai-gateway.example.test");
    const gitGrant = makeGitBasicDenyGrant();

    const res = compileVercelSandboxPolicy([injectGrant, gitGrant], {
      tier1: { placeholderStrategy: "fail-closed" },
      tier2: { forwardURL: FORWARD_URL },
      basePolicy: "allow-all",
      nowMs: NOW_MS,
    });

    assert.equal(res.ok, true);
    assert.deepEqual(
      res.tier1Grants.map((g) => g.grant_id),
      ["ai"],
    );
    assert.deepEqual(
      res.tier2Grants.map((g) => g.grant_id),
      ["gr-git"],
    );
    assert.deepEqual(res.forwardedHosts, ["github.com"]);
    assert.equal(typeof res.networkPolicy, "object");
    assert.deepEqual(res.networkPolicy.allow["github.com"], [
      { forwardURL: FORWARD_URL },
    ]);
    assert.equal(
      res.networkPolicy.allow["ai-gateway.example.test"][0].transform[0].headers
        .Authorization,
      "Bearer sk_inject_secret_ai",
    );
    // Tier 2 secret never enters networkPolicy!
    assert.equal(
      JSON.stringify(res.networkPolicy).includes("ghp_real_secret_never_in_policy"),
      false,
    );
  });

  it("routes high-degradation Tier 1 grants to Tier 2 when maxTier1DegradationSeverity is warning", () => {
    const injectGrant = makeInjectGrant("ai", "ai-gateway.example.test");
    const res = compileVercelSandboxPolicy([injectGrant], {
      tier2: { forwardURL: FORWARD_URL },
      maxTier1DegradationSeverity: "warning",
      basePolicy: "allow-all",
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, true);
    assert.equal(res.tier1Grants.length, 0);
    assert.deepEqual(
      res.tier2Grants.map((g) => g.grant_id),
      ["ai"],
    );
    assert.equal(
      JSON.stringify(res.networkPolicy).includes("sk_inject_secret_ai"),
      false,
    );
  });

  it("rejects overlapping hosts across Tier 1 and Tier 2 with scb_grant_conflict", () => {
    const t1 = makeInjectGrant("t1", "api.example.test");
    const t2 = makeBearerGrant("t2", "*.example.test");

    const res = compileVercelSandboxPolicy([t1, t2], {
      tier1: { placeholderStrategy: "fail-closed" },
      tier2: { forwardURL: FORWARD_URL },
      basePolicy: "allow-all",
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_grant_conflict");
  });
});
