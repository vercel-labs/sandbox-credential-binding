import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  lowerScbGrantsToForwardPolicy,
  type NetworkPolicy,
  type NetworkPolicyObject,
  type NetworkPolicyRule,
  type ScbGrant,
} from "../src/index.ts";

const NOW_MS = Date.parse("2026-12-20T00:00:00.000Z");
const EXPIRES_AT = new Date(NOW_MS + 300_000).toISOString();
const FORWARD_URL = "https://scb-proxy.example.com/v1/egress";

function makeBearerGrant(
  id: string,
  host: string,
  overrides: Partial<ScbGrant> = {},
): ScbGrant {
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

function makeGitBasicDenyGrant(): ScbGrant {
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

describe("lowerScbGrantsToForwardPolicy (RFC 0002 secret-free compiler)", () => {
  it("emits secret-free forwardURL NetworkPolicy for Basic auth + deny rules + query grants", () => {
    const gitGrant = makeGitBasicDenyGrant();
    const queryGrant: ScbGrant = {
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
      res.guestFiles[0]?.content,
      "key=scb_ph_v1_queryForwardPlaceholder01\n",
    );
    assert.equal(res.guestFiles[0]?.mode, 0o600);

    // Zero raw secrets anywhere in the serialized output.
    const serialized = JSON.stringify(res);
    assert.equal(serialized.includes("ghp_real_secret_never_in_policy"), false);
    assert.equal(serialized.includes("real_query_secret_value"), false);

    // Reports informational warning notices only (no high-severity degradations).
    assert.equal(
      res.degradations.every((d) => d.severity === "warning"),
      true,
    );
    assert.ok(
      res.degradations.some((d) => d.code === "forward_http1_alpn_only"),
    );
    assert.ok(
      res.degradations.some((d) => d.code === "proxy_host_wildcard_reachable"),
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

    const credUrl = lowerScbGrantsToForwardPolicy([g], {
      forwardURL: "https://user:pass@scb-proxy.example.com/egress",
      nowMs: NOW_MS,
    });
    assert.equal(credUrl.ok, false);
    assert.equal(credUrl.error, "scb_invalid_grant");

    const fragUrl = lowerScbGrantsToForwardPolicy([g], {
      forwardURL: "https://scb-proxy.example.com/egress#frag",
      nowMs: NOW_MS,
    });
    assert.equal(fragUrl.ok, false);
    assert.equal(fragUrl.error, "scb_invalid_grant");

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
    const pathTemplateGrant: ScbGrant = {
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

  it("fails closed when outer basePolicy has path-scoped response rules overlapping a forwarded host", () => {
    const g = makeBearerGrant("gr-outer-path", "api.example.test");
    const basePolicy: NetworkPolicy = {
      allow: {
        "api.example.test": [
          {
            match: { path: { regex: "^/admin/.*" } },
            response: { statusCode: 403, body: "denied" },
          },
        ],
      },
    };
    const res = lowerScbGrantsToForwardPolicy([g], {
      forwardURL: FORWARD_URL,
      basePolicy,
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_grant_conflict");
  });

  it("composes basePolicy per SCB §3.1 and never overrides outer forwardURL or transform even with widenOuterPolicy: true", () => {
    const grant = makeBearerGrant("g1", "api.example.test");

    // deny-all fails closed without widenOuterPolicy
    const denyClosed = lowerScbGrantsToForwardPolicy([grant], {
      forwardURL: FORWARD_URL,
      basePolicy: "deny-all",
      nowMs: NOW_MS,
    });
    assert.equal(denyClosed.ok, false);
    assert.equal(denyClosed.error, "scb_grant_conflict");

    // deny-all succeeds when widenOuterPolicy: true
    const denyWidened = lowerScbGrantsToForwardPolicy([grant], {
      forwardURL: FORWARD_URL,
      basePolicy: "deny-all",
      widenOuterPolicy: true,
      nowMs: NOW_MS,
    });
    assert.equal(denyWidened.ok, true);
    assert.deepEqual(denyWidened.networkPolicy, {
      allow: { "api.example.test": [{ forwardURL: FORWARD_URL }] },
    });

    // Uncovered allow-list host fails closed without widenOuterPolicy
    const uncovered = lowerScbGrantsToForwardPolicy([grant], {
      forwardURL: FORWARD_URL,
      basePolicy: { allow: ["other.example.test"] },
      nowMs: NOW_MS,
    });
    assert.equal(uncovered.ok, false);
    assert.equal(uncovered.error, "scb_grant_conflict");

    // Wildcard outer allow covers exact host and preserves subnets
    const wildcardRes = lowerScbGrantsToForwardPolicy([grant], {
      forwardURL: FORWARD_URL,
      basePolicy: {
        allow: ["*.example.test"],
        subnets: { deny: ["169.254.169.254/32"] },
      },
      nowMs: NOW_MS,
    });
    assert.equal(wildcardRes.ok, true);
    const wp = wildcardRes.networkPolicy as NetworkPolicyObject;
    assert.deepEqual(wp.subnets, { deny: ["169.254.169.254/32"] });

    // Outer non-response rules (transform or forwardURL) ALWAYS fail closed even with widenOuterPolicy: true
    const outerRules: NetworkPolicyRule[] = [
      { forwardURL: "https://other-proxy.example.net/egress" },
      { transform: [{ headers: { "X-Outer": "1" } }] },
    ];
    for (const outerRule of outerRules) {
      const blocked = lowerScbGrantsToForwardPolicy([grant], {
        forwardURL: FORWARD_URL,
        basePolicy: { allow: { "api.example.test": [outerRule] } },
        widenOuterPolicy: true,
        nowMs: NOW_MS,
      });
      assert.equal(blocked.ok, false);
      assert.equal(blocked.error, "scb_grant_conflict");
    }

    // Wildcard SCB grant overlapping narrower outer basePolicy host (even empty []) fails closed
    const wildGrant = makeBearerGrant("wild", "*.example.test");
    const wildVsExactOuter = lowerScbGrantsToForwardPolicy([wildGrant], {
      forwardURL: FORWARD_URL,
      basePolicy: {
        allow: { "*.example.test": [], "api.example.test": [] },
      },
      nowMs: NOW_MS,
    });
    assert.equal(wildVsExactOuter.ok, false);
    assert.equal(wildVsExactOuter.error, "scb_grant_conflict");
  });

  it("orders inherited wildcard response rules by specificity ahead of forwardURL and handles Object.prototype host keys", () => {
    const grant = makeBearerGrant("spec", "api.sub.example.test");
    const res = lowerScbGrantsToForwardPolicy([grant], {
      forwardURL: FORWARD_URL,
      basePolicy: {
        allow: {
          "*": [{ response: { statusCode: 451, body: "global-block" } }],
          "*.example.test": [
            { response: { statusCode: 452, body: "broad-wild" } },
          ],
          "*.sub.example.test": [
            { response: { statusCode: 453, body: "narrow-wild" } },
          ],
          "api.sub.example.test": [
            { response: { statusCode: 454, body: "exact-host" } },
          ],
        },
      },
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, true);
    const allow = (res.networkPolicy as NetworkPolicyObject).allow as Record<
      string,
      Array<{ response?: { statusCode: number }; forwardURL?: string }>
    >;
    assert.deepEqual(
      allow["api.sub.example.test"]?.map((r) =>
        r.response ? r.response.statusCode : r.forwardURL,
      ),
      [454, 453, 452, 451, FORWARD_URL],
    );

    const ctorGrant = makeBearerGrant("ctor", "constructor.example.test");
    const ctorRes = lowerScbGrantsToForwardPolicy([ctorGrant], {
      forwardURL: FORWARD_URL,
      basePolicy: "allow-all",
      nowMs: NOW_MS,
    });
    assert.equal(ctorRes.ok, true);
    assert.equal(
      Object.prototype.hasOwnProperty.call(
        (ctorRes.networkPolicy as NetworkPolicyObject).allow,
        "constructor.example.test",
      ),
      true,
    );
  });

  it("fails closed on invalid basePolicy runtime values and non-finite nowMs", () => {
    const grant = makeBearerGrant("badopt", "api.example.test");

    for (const bad of ["deny_all", null, 42, { allow: ["API.Example.Test"] }, { allow: ["api.example.test."] }, { allow: ["api.example.test", "api.example.test"] }] as unknown[]) {
      const res = lowerScbGrantsToForwardPolicy([grant], {
        forwardURL: FORWARD_URL,
        basePolicy: bad as NetworkPolicy,
        nowMs: NOW_MS,
      });
      assert.equal(res.ok, false);
      assert.equal(res.error, "scb_invalid_grant");
    }

    for (const badNow of [Number.NaN, Number.POSITIVE_INFINITY, "2026-12-20"] as unknown[]) {
      const res = lowerScbGrantsToForwardPolicy([grant], {
        forwardURL: FORWARD_URL,
        nowMs: badNow as number,
      });
      assert.equal(res.ok, false);
      assert.equal(res.error, "scb_invalid_grant");
    }
  });

  it("produces deterministic output regardless of input grant order", () => {
    const gA = makeBearerGrant("gr-a", "a.example.test");
    const gB = makeBearerGrant("gr-b", "b.example.test");

    const forward = lowerScbGrantsToForwardPolicy([gA, gB], {
      forwardURL: FORWARD_URL,
      basePolicy: "allow-all",
      nowMs: NOW_MS,
    });
    const reversed = lowerScbGrantsToForwardPolicy([gB, gA], {
      forwardURL: FORWARD_URL,
      basePolicy: "allow-all",
      nowMs: NOW_MS,
    });
    assert.equal(forward.ok, true);
    assert.equal(reversed.ok, true);
    assert.deepEqual(forward, reversed);
  });
});
