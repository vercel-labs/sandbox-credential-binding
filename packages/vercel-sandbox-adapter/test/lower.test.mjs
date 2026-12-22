import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  compilePathGlobToRe2,
  hostsOverlap,
  isValidHostPattern,
  lowerScbGrantsToNetworkPolicy,
  mintScbPlaceholder,
  validateScbGrant,
} from "../src/index.ts";

const NOW_MS = Date.parse("2026-12-09T00:00:00.000Z");
const FUTURE_ISO = "2026-12-09T01:00:00.000Z";
const PAST_ISO = "2026-12-08T23:00:00.000Z";

function makeGrant(overrides = {}) {
  return {
    spec_version: "0.1",
    grant_id: "gr-test",
    mode: "placeholder",
    expires_at: FUTURE_ISO,
    profile: {
      spec_version: "0.1",
      id: "test-profile",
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
        placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
        secret: { kind: "inline", value: "super-secret-value-123" },
      },
    },
    ...overrides,
  };
}

describe("compilePathGlobToRe2", () => {
  it("matches SCB §6.4 normative examples accurately", () => {
    const v1 = new RegExp(compilePathGlobToRe2("/v1/**"));
    assert.equal(v1.test("/v1"), true);
    assert.equal(v1.test("/v1/"), true);
    assert.equal(v1.test("/v1/items"), true);
    assert.equal(v1.test("/v1/a/b/c"), true);
    assert.equal(v1.test("/v10/items"), false);
    assert.equal(v1.test("/v10"), false);

    const git = new RegExp(compilePathGlobToRe2("/**/git-upload-pack"));
    assert.equal(git.test("/git-upload-pack"), true);
    assert.equal(git.test("/org/repo.git/git-upload-pack"), true);
    assert.equal(git.test("/my-git-upload-pack"), false);
    assert.equal(git.test("/org/repo/git-upload-pack/extra"), false);

    const issues = new RegExp(compilePathGlobToRe2("/repos/*/*/issues"));
    assert.equal(issues.test("/repos/octocat/hello/issues"), true);
    assert.equal(issues.test("/repos/octocat/hello/sub/issues"), false);
    assert.equal(issues.test("/repos//hello/issues"), false);
  });

  it("handles root, global wildcard, middle globstar, single-segment wildcards, trailing slash, and metacharacters", () => {
    const root = new RegExp(compilePathGlobToRe2("/"));
    assert.equal(root.test("/"), true);
    assert.equal(root.test("/a"), false);

    const any = new RegExp(compilePathGlobToRe2("/**"));
    assert.equal(any.test("/"), true);
    assert.equal(any.test("/a/b/c"), true);

    const mid = new RegExp(compilePathGlobToRe2("/a/**/b"));
    assert.equal(mid.test("/a/b"), true);
    assert.equal(mid.test("/a/x/b"), true);
    assert.equal(mid.test("/a/x/y/b"), true);
    assert.equal(mid.test("/ab"), false);
    assert.equal(mid.test("/a/b/"), false);

    const collapsed = compilePathGlobToRe2("/a/**/**/b");
    assert.equal(collapsed, compilePathGlobToRe2("/a/**/b"));

    const trailing = new RegExp(compilePathGlobToRe2("/v1/"));
    assert.equal(trailing.test("/v1/"), true);
    assert.equal(trailing.test("/v1"), false);

    const partial = new RegExp(compilePathGlobToRe2("/v1.0/item-*.json"));
    assert.equal(partial.test("/v1.0/item-42.json"), true);
    assert.equal(partial.test("/v1X0/item-42.json"), false);
    assert.equal(partial.test("/v1.0/item-a/b.json"), false);

    const meta = new RegExp(compilePathGlobToRe2("/v1/(a+b)/$test"));
    assert.equal(meta.test("/v1/(a+b)/$test"), true);
    assert.equal(meta.test("/v1/ab/$test"), false);
  });

  it("rejects invalid path globs", () => {
    for (const bad of ["v1/no-slash", "//double", "/a//b", "/a?q=1", "/a#frag", "/a b"]) {
      assert.throws(() => compilePathGlobToRe2(bad));
    }
  });
});

describe("hostsOverlap and isValidHostPattern", () => {
  it("computes exact and wildcard host overlaps accurately", () => {
    assert.equal(hostsOverlap("api.example.test", "api.example.test"), true);
    assert.equal(hostsOverlap("api.example.test", "other.example.test"), false);
    assert.equal(hostsOverlap("api.example.test", "*.example.test"), true);
    assert.equal(hostsOverlap("*.example.test", "a.b.example.test"), true);
    assert.equal(hostsOverlap("example.test", "*.example.test"), false);
    assert.equal(hostsOverlap("notexample.test", "*.example.test"), false);
    assert.equal(hostsOverlap("*.sub.example.test", "*.example.test"), true);
    assert.equal(hostsOverlap("*.example.test", "*.sub.example.test"), true);
    assert.equal(hostsOverlap("*.foo.test", "*.bar.test"), false);
  });

  it("rejects invalid SCB host patterns per §4.1", () => {
    assert.equal(isValidHostPattern("api.example.test"), true);
    assert.equal(isValidHostPattern("*.example.test"), true);
    assert.equal(isValidHostPattern("*.sub.example.test"), true);

    for (const bad of [
      "*",
      "*.com",
      "API.example.test",
      "api.example.test.",
      ".example.test",
      "a.*.example.test",
      "*.1.2.3",
      "[::1]",
      "-bad.example.test",
    ]) {
      assert.equal(isValidHostPattern(bad), false, `expected invalid: ${bad}`);
    }
  });
});

describe("validateScbGrant and mintScbPlaceholder", () => {
  it("rejects unknown non-x- keys while allowing x- extension keys", () => {
    const withExt = makeGrant({
      "x-owner": "team-security",
      profile: {
        ...makeGrant().profile,
        "x-revision": 2,
      },
    });
    assert.equal(validateScbGrant(withExt).ok, true);

    const withUnknown = makeGrant({ extra_field: true });
    const res = validateScbGrant(withUnknown);
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_invalid_grant");
  });

  it("requires explicit placeholders by default per §4.4.2 and enforces default scb_ph_v1_ prefix", () => {
    const missingPh = makeGrant({
      bindings: { token: { secret: { kind: "inline", value: "sec-1" } } },
    });
    assert.equal(validateScbGrant(missingPh).ok, false);
    assert.equal(validateScbGrant(missingPh, { requirePlaceholders: false }).ok, true);

    const wrongPrefix = makeGrant({
      bindings: {
        token: {
          placeholder: "custom_prefix_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "sec-1" },
        },
      },
    });
    assert.equal(validateScbGrant(wrongPrefix).ok, false);

    // Standalone mintScbPlaceholder produces valid 192-bit base64url tokens
    const minted = mintScbPlaceholder();
    assert.match(minted, /^scb_ph_v1_[A-Za-z0-9_-]{32}$/);
    const custom = mintScbPlaceholder("ghp_ph_");
    assert.match(custom, /^ghp_ph_[A-Za-z0-9_-]{32}$/);
    assert.throws(() => mintScbPlaceholder("bad prefix!"), RangeError);
  });

  it("rejects placeholder === secret.value or substring leakage (§3.2.1, §5.1)", () => {
    const same = makeGrant({
      bindings: {
        token: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa" },
        },
      },
    });
    assert.equal(validateScbGrant(same).ok, false);

    const embedded = makeGrant({
      bindings: {
        token: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "prefix-scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa-suffix" },
        },
      },
    });
    assert.equal(validateScbGrant(embedded).ok, false);
  });

  it("rejects missing expires_at key and enforces allowNonExpiring for null", () => {
    const missing = makeGrant();
    delete missing.expires_at;
    assert.equal(validateScbGrant(missing).ok, false);

    const nullExp = makeGrant({ expires_at: null });
    assert.equal(validateScbGrant(nullExp).ok, false);
    assert.equal(validateScbGrant(nullExp, { allowNonExpiring: true }).ok, true);

    const badDate = makeGrant({ expires_at: "2026-02-31T00:00:00Z" });
    assert.equal(validateScbGrant(badDate).ok, false);
  });

  it("rejects control bytes and non-ASCII in header secrets without leaking secret bytes", () => {
    for (const badSecret of [
      "top\rsecret",
      "top\nsecret",
      "top\0secret",
      "top\x07secret",
      "top\x7fsecret",
      "top\u00e9secret",
    ]) {
      const grant = makeGrant({
        bindings: {
          token: {
            placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
            secret: { kind: "inline", value: badSecret },
          },
        },
      });
      const res = validateScbGrant(grant);
      assert.equal(res.ok, false);
      assert.equal(res.error, "scb_invalid_grant");
      assert.equal(JSON.stringify(res).includes(badSecret), false);
    }
  });

  it("rejects forbidden framing headers, setuid file modes, and unsafe query param names", () => {
    for (const forbidden of [
      "Host",
      "Content-Length",
      "Transfer-Encoding",
      "Connection",
      "Keep-Alive",
      "Proxy-Connection",
      "TE",
      "Trailer",
      "Upgrade",
      "Authorization",
      "Proxy-Authorization",
      ":authority",
    ]) {
      const grant = makeGrant();
      grant.profile.credentials[0].placements = [{ kind: "header", name: forbidden }];
      const res = validateScbGrant(grant);
      assert.equal(res.ok, false, `expected forbidden header rejection: ${forbidden}`);
      assert.equal(res.error, "scb_invalid_grant");
    }

    const setuidFile = makeGrant();
    setuidFile.profile.credentials[0].files = [
      { path: "/tmp/a", content: "{{placeholder}}", mode: 0o4755 },
    ];
    assert.equal(validateScbGrant(setuidFile).ok, false);

    const badQuery = makeGrant();
    badQuery.profile.credentials[0].placements = [{ kind: "query", param: "k&evil=1" }];
    assert.equal(validateScbGrant(badQuery).ok, false);
  });

  it("rejects mode inject with multiple placements or non-injectable placement kinds", () => {
    const multi = makeGrant({
      mode: "inject",
      bindings: {
        token: { secret: { kind: "inline", value: "sec-1" } },
      },
    });
    multi.profile.credentials[0].placements = [
      { kind: "authorization", scheme: "bearer" },
      { kind: "header", name: "X-API-Key" },
    ];
    const r1 = validateScbGrant(multi);
    assert.equal(r1.ok, false);
    assert.equal(r1.error, "scb_invalid_grant");

    const basicInject = makeGrant({
      mode: "inject",
      bindings: {
        token: { secret: { kind: "inline", value: "sec-1" } },
      },
    });
    basicInject.profile.credentials[0].placements = [
      { kind: "authorization_basic_password" },
    ];
    const r2 = validateScbGrant(basicInject);
    assert.equal(r2.ok, false);
    assert.equal(r2.error, "scb_invalid_grant");
  });

  it("skips unbound optional credentials during intra-grant env collision check", () => {
    const grant = makeGrant();
    grant.profile.credentials.push({
      id: "optional_alt",
      required: false,
      env: ["API_TOKEN"],
      placements: [{ kind: "header", name: "X-Alt-Key" }],
    });
    assert.equal(validateScbGrant(grant).ok, true);
  });
});

describe("lowering, composition, tombstones, and Probe #2 safety invariants", () => {
  it("fails closed on invalid runtime placeholderStrategy strings", () => {
    const grant = makeGrant();
    for (const bad of ["fail_closed", "ambient", "unknown", ""]) {
      const res = lowerScbGrantsToNetworkPolicy([grant], {
        placeholderStrategy: bad,
        nowMs: NOW_MS,
      });
      assert.equal(res.ok, false, `expected rejection for strategy=${bad}`);
      assert.equal(res.error, "scb_invalid_grant");
    }
  });

  it("renders files[] with placeholders only and rejects .., backslashes, and control bytes", () => {
    const grant = makeGrant();
    grant.profile.credentials[0].files = [
      {
        path: "/root/.npmrc",
        content: "//registry.npmjs.org/:_authToken={{placeholder}}\n# repeat {{placeholder}}\n",
      },
    ];

    const res = lowerScbGrantsToNetworkPolicy([grant], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, true);
    assert.equal(res.guestFiles.length, 1);
    assert.deepEqual(res.guestFiles[0], {
      path: "/root/.npmrc",
      content:
        "//registry.npmjs.org/:_authToken=scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa\n# repeat scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa\n",
      mode: 0o600,
      grantId: "gr-test",
      credentialId: "token",
    });
    assert.equal(
      res.guestFiles[0].content.includes("super-secret-value-123"),
      false,
    );

    for (const badPath of ["/root/../etc/passwd", "../.npmrc", "a\\b", "/root/\0bad", "/root/\nbad"]) {
      const badGrant = makeGrant();
      badGrant.profile.credentials[0].files = [
        { path: badPath, content: "{{placeholder}}" },
      ];
      const badRes = lowerScbGrantsToNetworkPolicy([badGrant], {
        placeholderStrategy: "match-headers",
        nowMs: NOW_MS,
      });
      assert.equal(badRes.ok, false, `expected rejection for path: ${badPath}`);
      assert.equal(badRes.error, "scb_invalid_grant");
    }
  });

  it("composes basePolicy per SCB §3.1 and never overrides outer forwardURL or transform even with widenOuterPolicy: true", () => {
    const grant = makeGrant();
    const opts = { placeholderStrategy: "match-headers", nowMs: NOW_MS };

    // allow-all preserves catch-all "*" alongside per-host rules
    const allowAll = lowerScbGrantsToNetworkPolicy([grant], {
      ...opts,
      basePolicy: "allow-all",
    });
    assert.equal(allowAll.ok, true);
    assert.deepEqual(Object.keys(allowAll.networkPolicy.allow), [
      "*",
      "api.example.test",
    ]);
    assert.deepEqual(allowAll.networkPolicy.allow["*"], []);

    // deny-all fails closed by default; succeeds when widenOuterPolicy: true
    assert.equal(
      lowerScbGrantsToNetworkPolicy([grant], { ...opts, basePolicy: "deny-all" }).ok,
      false,
    );
    const denyAllWidened = lowerScbGrantsToNetworkPolicy([grant], {
      ...opts,
      basePolicy: "deny-all",
      widenOuterPolicy: true,
    });
    assert.equal(denyAllWidened.ok, true);
    assert.deepEqual(Object.keys(denyAllWidened.networkPolicy.allow), [
      "api.example.test",
    ]);

    // Outer response rules (direct and inherited from covering wildcard) stay ahead of SCB rules
    const adminDenyRule = {
      match: { path: { startsWith: "/admin" } },
      response: { statusCode: 403, contentType: "text/plain", body: "outer firewall deny" },
    };
    const wildcardRes = lowerScbGrantsToNetworkPolicy([grant], {
      ...opts,
      basePolicy: {
        allow: { "*.example.test": [adminDenyRule] },
        subnets: { deny: ["10.0.0.0/8"] },
      },
    });
    assert.equal(wildcardRes.ok, true);
    assert.deepEqual(wildcardRes.networkPolicy.subnets, { deny: ["10.0.0.0/8"] });
    assert.deepEqual(wildcardRes.networkPolicy.allow["api.example.test"][0], adminDenyRule);
    assert.ok("transform" in wildcardRes.networkPolicy.allow["api.example.test"][1]);

    // Outer forwardURL or transform ALWAYS fails closed — even with widenOuterPolicy: true!
    for (const outerRule of [
      { forwardURL: "https://proxy.example.com" },
      { transform: [{ headers: { "X-Outer": "1" } }] },
    ]) {
      const blocked = lowerScbGrantsToNetworkPolicy([grant], {
        ...opts,
        widenOuterPolicy: true,
        basePolicy: { allow: { "api.example.test": [outerRule] } },
      });
      assert.equal(blocked.ok, false);
      assert.equal(blocked.error, "scb_grant_conflict");
    }

    // Wildcard SCB grant overlapping narrower exact outer transform/response fails closed!
    const wildGrant = makeGrant();
    wildGrant.profile.endpoints[0].host = "*.example.test";
    const wildVsExactOuter = lowerScbGrantsToNetworkPolicy([wildGrant], {
      ...opts,
      widenOuterPolicy: true,
      basePolicy: {
        allow: {
          "*.example.test": [],
          "api.example.test": [adminDenyRule],
        },
      },
    });
    assert.equal(wildVsExactOuter.ok, false);
    assert.equal(wildVsExactOuter.error, "scb_grant_conflict");
  });

  it("expired inject grant does NOT emit an empty exact-host entry that would disable outer wildcard denials (Probe #2 P0-1)", () => {
    const expiredInject = makeGrant({
      mode: "inject",
      expires_at: PAST_ISO,
      bindings: { token: { secret: { kind: "inline", value: "expired-secret" } } },
    });
    const adminDenyRule = {
      match: { path: { startsWith: "/admin" } },
      response: { statusCode: 403, contentType: "text/plain", body: "outer deny" },
    };

    const res = lowerScbGrantsToNetworkPolicy([expiredInject], {
      basePolicy: { allow: { "*.example.test": [adminDenyRule] } },
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, true);
    assert.equal(res.grants[0].expired, true);
    assert.equal(res.nextExpiryMs, null);
    // Must NOT insert "api.example.test": [] into allow!
    assert.equal("api.example.test" in res.networkPolicy.allow, false);
    assert.deepEqual(res.networkPolicy.allow["*.example.test"], [adminDenyRule]);
  });

  it("rejects overlapping wildcard and exact grant hosts even with disjoint methods (Probe #2 exact-shadows-wildcard)", () => {
    const exactGet = makeGrant({
      grant_id: "gr-exact",
      mode: "inject",
      profile: {
        spec_version: "0.1",
        id: "exact-get",
        credentials: [
          { id: "tok", placements: [{ kind: "authorization", scheme: "bearer" }] },
        ],
        endpoints: [
          { host: "api.example.test", rules: [{ action: "allow", methods: ["GET"] }] },
        ],
      },
      bindings: { tok: { secret: { kind: "inline", value: "sec-exact" } } },
    });
    const wildPost = makeGrant({
      grant_id: "gr-wild",
      mode: "inject",
      profile: {
        spec_version: "0.1",
        id: "wild-post",
        credentials: [
          { id: "tok", placements: [{ kind: "authorization", scheme: "bearer" }] },
        ],
        endpoints: [
          { host: "*.example.test", rules: [{ action: "allow", methods: ["POST"] }] },
        ],
      },
      bindings: { tok: { secret: { kind: "inline", value: "sec-wild" } } },
    });

    const res = lowerScbGrantsToNetworkPolicy([exactGet, wildPost], { nowMs: NOW_MS });
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_grant_conflict");
  });

  it("merges Maintainer Phase 1 multi-credential inject grants with identical allowRules into one transform per rule", () => {
    const aiGatewayInject = makeGrant({
      grant_id: "ai-gateway",
      mode: "inject",
      profile: {
        spec_version: "0.1",
        id: "maintainer.ai-gateway",
        credentials: [
          { id: "token", placements: [{ kind: "authorization", scheme: "bearer" }] },
          { id: "team", placements: [{ kind: "header", name: "x-vercel-ai-gateway-team" }] },
        ],
        endpoints: [
          {
            host: "ai-gateway.vercel.sh",
            port: 443,
            rules: [
              {
                action: "allow",
                methods: ["GET", "POST"],
                paths: ["/v1/**", "/claude-code/**"],
              },
            ],
          },
        ],
      },
      bindings: {
        token: { secret: { kind: "inline", value: "vca_real_oauth_token" } },
        team: { secret: { kind: "inline", value: "team_abc123" } },
      },
    });

    const res = lowerScbGrantsToNetworkPolicy([aiGatewayInject], { nowMs: NOW_MS });
    assert.equal(res.ok, true);
    const rules = res.networkPolicy.allow["ai-gateway.vercel.sh"];
    assert.equal(rules.length, 2);
    for (const rule of rules) {
      assert.deepEqual(rule.match.method, ["GET", "POST"]);
      assert.deepEqual(rule.transform, [
        {
          headers: {
            Authorization: "Bearer vca_real_oauth_token",
            "x-vercel-ai-gateway-team": "team_abc123",
          },
        },
      ]);
    }
    assert.ok(
      res.degradations.some(
        (d) =>
          d.conformanceId === "SCB-16" &&
          d.severity === "high" &&
          d.confidentiality === "degraded",
      ),
    );
  });

  it("merges same-host inject grants with equivalent method/path sets in different orders into one multi-header transform per match", () => {
    const tokenGrant = makeGrant({
      grant_id: "ai-gateway-token",
      mode: "inject",
      profile: {
        spec_version: "0.1",
        id: "maintainer.ai-gateway-token",
        credentials: [
          { id: "token", placements: [{ kind: "authorization", scheme: "bearer" }] },
        ],
        endpoints: [
          {
            host: "ai-gateway.vercel.sh",
            rules: [
              {
                action: "allow",
                methods: ["POST", "GET"],
                paths: ["/claude-code/**", "/v1/**"],
              },
            ],
          },
        ],
      },
      bindings: {
        token: { secret: { kind: "inline", value: "vca_real_oauth_token" } },
      },
    });
    const teamGrant = makeGrant({
      grant_id: "ai-gateway-team",
      mode: "inject",
      profile: {
        spec_version: "0.1",
        id: "maintainer.ai-gateway-team",
        credentials: [
          { id: "team", placements: [{ kind: "header", name: "x-vercel-ai-gateway-team" }] },
        ],
        endpoints: [
          {
            host: "ai-gateway.vercel.sh",
            rules: [
              {
                action: "allow",
                methods: ["GET", "POST", "GET"],
                paths: ["/v1/**", "/claude-code/**"],
              },
            ],
          },
        ],
      },
      bindings: {
        team: { secret: { kind: "inline", value: "team_abc123" } },
      },
    });

    const res = lowerScbGrantsToNetworkPolicy([tokenGrant, teamGrant], { nowMs: NOW_MS });
    assert.equal(res.ok, true);
    const rules = res.networkPolicy.allow["ai-gateway.vercel.sh"];
    assert.equal(rules.length, 2);
    for (const rule of rules) {
      assert.deepEqual(rule.match.method, ["GET", "POST"]);
      assert.deepEqual(rule.transform, [
        {
          headers: {
            Authorization: "Bearer vca_real_oauth_token",
            "x-vercel-ai-gateway-team": "team_abc123",
          },
        },
      ]);
    }
  });

  it("fails closed on mixed placeholder + inject on the same host (Maintainer Phase 2) and multi-slot placeholder hosts", () => {
    // Mixed placeholder Bearer + inject team on ai-gateway.vercel.sh
    const tokenGrant = makeGrant({
      grant_id: "ai-gateway",
      profile: {
        spec_version: "0.1",
        id: "maintainer.ai-gateway",
        credentials: [
          {
            id: "token",
            env: ["AI_GATEWAY_API_KEY"],
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [{ host: "ai-gateway.vercel.sh" }],
      },
    });
    const teamGrant = makeGrant({
      grant_id: "ai-gateway-team",
      mode: "inject",
      profile: {
        spec_version: "0.1",
        id: "maintainer.ai-gateway-team",
        credentials: [
          { id: "team", placements: [{ kind: "header", name: "x-vercel-ai-gateway-team" }] },
        ],
        endpoints: [{ host: "ai-gateway.vercel.sh" }],
      },
      bindings: { team: { secret: { kind: "inline", value: "team_abc123" } } },
    });

    const mixed = lowerScbGrantsToNetworkPolicy([tokenGrant, teamGrant], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(mixed.ok, false);
    assert.equal(mixed.error, "scb_grant_conflict");

    // Two distinct placeholder slots (Authorization + X-API-Key) on the same host
    const apiKeyGrant = makeGrant({
      grant_id: "gr-apikey",
      profile: {
        spec_version: "0.1",
        id: "apikey-profile",
        credentials: [
          { id: "k", env: ["OTHER_KEY"], placements: [{ kind: "header", name: "X-API-Key" }] },
        ],
        endpoints: [{ host: "api.example.test" }],
      },
      bindings: {
        k: {
          placeholder: "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb",
          secret: { kind: "inline", value: "sec-apikey" },
        },
      },
    });
    const multiSlot = lowerScbGrantsToNetworkPolicy([makeGrant(), apiKeyGrant], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(multiSlot.ok, false);
    assert.equal(multiSlot.error, "scb_grant_conflict");
  });

  it("emits 403 scb_grant_expired and scb_grant_revoked from secret-free tombstones[]", () => {
    const tombstone = {
      grantId: "gr-revoked",
      hosts: ["api.example.test"],
      placeholder: "scb_ph_v1_revokedplaceholder000001",
      placements: [{ kind: "authorization", scheme: "bearer" }],
      reason: "revoked",
    };

    // Fails closed under default placeholderStrategy: "fail-closed"
    const refused = lowerScbGrantsToNetworkPolicy([], {
      tombstones: [tombstone],
      nowMs: NOW_MS,
    });
    assert.equal(refused.ok, false);
    assert.equal(refused.error, "scb_unsupported");

    // Emits 403 scb_grant_revoked under match-headers with zero secrets needed
    const res = lowerScbGrantsToNetworkPolicy([], {
      placeholderStrategy: "match-headers",
      tombstones: [tombstone],
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, true);
    const rules = res.networkPolicy.allow["api.example.test"];
    assert.equal(rules.length, 1);
    assert.equal(rules[0].response.statusCode, 403);
    assert.equal(rules[0].response.body, '{"error":"scb_grant_revoked"}');

    // Colliding tombstone placeholder with an active grant fails closed
    const collision = lowerScbGrantsToNetworkPolicy([makeGrant()], {
      placeholderStrategy: "match-headers",
      tombstones: [
        {
          ...tombstone,
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
        },
      ],
      nowMs: NOW_MS,
    });
    assert.equal(collision.ok, false);
    assert.equal(collision.error, "scb_grant_conflict");
  });

  it("preserves __proto__ header name safely during inject merging (Seat 1 F6)", () => {
    const protoInject = makeGrant({
      mode: "inject",
      profile: {
        spec_version: "0.1",
        id: "proto-test",
        credentials: [
          { id: "p", placements: [{ kind: "header", name: "__proto__" }] },
        ],
        endpoints: [{ host: "api.example.test" }],
      },
      bindings: { p: { secret: { kind: "inline", value: "proto-val" } } },
    });
    const res = lowerScbGrantsToNetworkPolicy([protoInject], { nowMs: NOW_MS });
    assert.equal(res.ok, true);
    const headers = res.networkPolicy.allow["api.example.test"][0].transform[0].headers;
    assert.equal(Object.prototype.hasOwnProperty.call(headers, "__proto__"), true);
    assert.equal(headers["__proto__"], "proto-val");
  });

  it("rejects non-443 ports, deny rules in all strategies, duplicate-host endpoints, and colliding env[] names", () => {
    const badPort = makeGrant();
    badPort.profile.endpoints[0].port = 8443;
    const portRes = lowerScbGrantsToNetworkPolicy([badPort], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(portRes.ok, false);
    assert.equal(portRes.error, "scb_unsupported");

    // Deny rule rejected in match-headers too
    const denyGrant = makeGrant();
    denyGrant.profile.endpoints[0].rules = [
      { action: "deny", paths: ["/admin/**"] },
      { action: "allow", paths: ["/v1/**"] },
    ];
    const denyRes = lowerScbGrantsToNetworkPolicy([denyGrant], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(denyRes.ok, false);
    assert.equal(denyRes.error, "scb_unsupported");
    assert.deepEqual(denyRes.missing_capabilities, ["scb.l7_rules"]);

    // Duplicate host in same profile is rejected at admission (§4.2.3)
    const dupHost = makeGrant();
    dupHost.profile.endpoints.push({ host: "api.example.test" });
    const dupHostRes = lowerScbGrantsToNetworkPolicy([dupHost], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(dupHostRes.ok, false);
    assert.equal(dupHostRes.error, "scb_invalid_grant");

    // Colliding env[] across grants
    const g1 = makeGrant({ grant_id: "gr-1" });
    const g2 = makeGrant({
      grant_id: "gr-2",
      bindings: {
        token: {
          placeholder: "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb",
          secret: { kind: "inline", value: "sec-2" },
        },
      },
    });
    const envConflict = lowerScbGrantsToNetworkPolicy([g1, g2], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(envConflict.ok, false);
    assert.equal(envConflict.error, "scb_grant_conflict");
  });

  it("produces deterministic output regardless of input grant order", () => {
    const gA = makeGrant({
      grant_id: "gr-alpha",
      profile: {
        ...makeGrant().profile,
        credentials: [
          {
            id: "token",
            env: ["ALPHA_TOKEN"],
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [{ host: "alpha.example.test", port: 443 }],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "sec-alpha" },
        },
      },
    });

    const gB = makeGrant({
      grant_id: "gr-beta",
      profile: {
        ...makeGrant().profile,
        credentials: [
          {
            id: "token",
            env: ["BETA_TOKEN"],
            placements: [{ kind: "header", name: "X-Beta-Key" }],
          },
        ],
        endpoints: [{ host: "beta.example.test", port: 443 }],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb",
          secret: { kind: "inline", value: "sec-beta" },
        },
      },
    });

    const opts = { placeholderStrategy: "match-headers", nowMs: NOW_MS };
    const forward = lowerScbGrantsToNetworkPolicy([gA, gB], opts);
    const reversed = lowerScbGrantsToNetworkPolicy([gB, gA], opts);
    assert.equal(forward.ok, true);
    assert.equal(reversed.ok, true);
    assert.deepEqual(forward, reversed);
    assert.equal(JSON.stringify(forward), JSON.stringify(reversed));
  });

  it("fails closed on non-finite or non-number nowMs so expired grants can never revive", () => {
    const expired = makeGrant({ expires_at: PAST_ISO });
    for (const badNow of [Number.NaN, Number.NEGATIVE_INFINITY, Number.POSITIVE_INFINITY, "2026-12-09T00:00:00Z"]) {
      const res = lowerScbGrantsToNetworkPolicy([expired], {
        placeholderStrategy: "match-headers",
        nowMs: badNow,
      });
      assert.equal(res.ok, false);
      assert.equal(res.error, "scb_invalid_grant");
    }
  });

  it("fails closed on invalid basePolicy strings, null, and uppercase/trailing-dot outer host keys", () => {
    const grant = makeGrant();
    for (const badBase of [
      "deny_all",
      null,
      { allow: ["API.EXAMPLE.TEST"] },
      { allow: { "api.example.test.": [] } },
      { allow: ["api.example.test", "api.example.test"] },
    ]) {
      const res = lowerScbGrantsToNetworkPolicy([grant], {
        placeholderStrategy: "match-headers",
        basePolicy: badBase,
        widenOuterPolicy: false,
        nowMs: NOW_MS,
      });
      assert.equal(res.ok, false);
      assert.equal(res.error, "scb_invalid_grant");
    }
  });

  it("rejects empty narrower outer basePolicy host entries that would shadow wildcard SCB grants", () => {
    const wildcardGrant = makeGrant({
      profile: {
        ...makeGrant().profile,
        endpoints: [
          {
            host: "*.example.test",
            port: 443,
            rules: [{ action: "allow", methods: ["GET"], paths: ["/v1/**"] }],
          },
        ],
      },
    });
    const res = lowerScbGrantsToNetworkPolicy([wildcardGrant], {
      placeholderStrategy: "match-headers",
      basePolicy: { allow: ["api.example.test", "*.example.test"] },
      widenOuterPolicy: false,
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_grant_conflict");
  });

  it("rejects prefix + placeholder effective wire-value collisions across active grants and tombstones", () => {
    const active = makeGrant({
      grant_id: "gr-a",
      profile: {
        ...makeGrant().profile,
        credentials: [
          {
            id: "token",
            env: ["TOK_A"],
            placements: [{ kind: "header", name: "X-API-Key", prefix: "Tok_" }],
          },
        ],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "SECRET_A" },
        },
      },
    });
    const expired = makeGrant({
      grant_id: "gr-b",
      expires_at: PAST_ISO,
      profile: {
        ...makeGrant().profile,
        credentials: [
          {
            id: "token",
            env: ["TOK_B"],
            placeholder_prefix: "Tok_scb_ph_v1_",
            placements: [{ kind: "header", name: "X-API-Key", prefix: "" }],
          },
        ],
      },
      bindings: {
        token: {
          placeholder: "Tok_scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "SECRET_B" },
        },
      },
    });
    const res = lowerScbGrantsToNetworkPolicy([active, expired], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_grant_conflict");

    // Same wire-value collision against a secret-free tombstone.
    const tombRes = lowerScbGrantsToNetworkPolicy([active], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
      tombstones: [
        {
          grantId: "gr-revoked",
          hosts: ["api.example.test"],
          placeholder: "Tok_scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          placements: [{ kind: "header", name: "X-API-Key", prefix: "" }],
          reason: "revoked",
        },
      ],
    });
    assert.equal(tombRes.ok, false);
    assert.equal(tombRes.error, "scb_grant_conflict");

    // Distinct placeholders that differ only in casing on the same Authorization
    // host must NOT falsely collide (only the scheme token is case-insensitive).
    const upperPh = makeGrant({
      grant_id: "gr-upper",
      profile: {
        ...makeGrant().profile,
        credentials: [
          {
            id: "token",
            env: ["TOK_UPPER"],
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_AAAAAAAAAAAAAAAAAAAAAA",
          secret: { kind: "inline", value: "SECRET_UPPER" },
        },
      },
    });
    const lowerPh = makeGrant({
      grant_id: "gr-lower",
      profile: {
        ...makeGrant().profile,
        credentials: [
          {
            id: "token",
            env: ["TOK_LOWER"],
            placements: [{ kind: "authorization", scheme: "Bearer" }],
          },
        ],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "SECRET_LOWER" },
        },
      },
    });
    const caseDistinctRes = lowerScbGrantsToNetworkPolicy([upperPh, lowerPh], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(caseDistinctRes.ok, true);

    // Cross-grant placeholder/secret overlap (including mixed inject/placeholder)
    // fails closed during lowering without leaking secrets in reasons.
    const crossSecretInject = makeGrant({
      grant_id: "gr-inj-cross",
      mode: "inject",
      profile: {
        ...makeGrant().profile,
        endpoints: [{ host: "inject.example.test", port: 443 }],
      },
      bindings: {
        token: { secret: { kind: "inline", value: "SUPER_SECRET_INJECT_123456" } },
      },
    });
    const crossSecretPh = makeGrant({
      grant_id: "gr-ph-cross",
      bindings: {
        token: {
          placeholder: "scb_ph_v1_SUPER_SECRET_INJECT_123456",
          secret: { kind: "inline", value: "other-secret-value" },
        },
      },
    });
    const crossLeakRes = lowerScbGrantsToNetworkPolicy(
      [crossSecretInject, crossSecretPh],
      { placeholderStrategy: "match-headers", nowMs: NOW_MS },
    );
    assert.equal(crossLeakRes.ok, false);
    assert.equal(crossLeakRes.error, "scb_invalid_grant");
    assert.equal(JSON.stringify(crossLeakRes).includes("SUPER_SECRET_INJECT"), false);
  });

  it("handles Object.prototype host names safely and orders inherited wildcard response rules by specificity", () => {
    const ctorGrant = makeGrant({
      profile: {
        ...makeGrant().profile,
        endpoints: [{ host: "constructor", port: 443 }],
      },
    });
    const ctorRes = lowerScbGrantsToNetworkPolicy([ctorGrant], {
      placeholderStrategy: "match-headers",
      basePolicy: { allow: ["*"] },
      nowMs: NOW_MS,
    });
    assert.equal(ctorRes.ok, true);
    assert.ok(Array.isArray(ctorRes.networkPolicy.allow.constructor));

    const specificityGrant = makeGrant({
      profile: {
        ...makeGrant().profile,
        endpoints: [{ host: "api.sub.example.test", port: 443 }],
      },
    });
    const specRes = lowerScbGrantsToNetworkPolicy([specificityGrant], {
      placeholderStrategy: "match-headers",
      basePolicy: {
        allow: {
          "*": [{ match: { path: { exact: "/broad" } }, response: { statusCode: 403, body: "broad" } }],
          "*.sub.example.test": [
            { match: { path: { exact: "/narrow" } }, response: { statusCode: 403, body: "narrow" } },
          ],
        },
      },
      nowMs: NOW_MS,
    });
    assert.equal(specRes.ok, true);
    const rules = specRes.networkPolicy.allow["api.sub.example.test"];
    assert.equal(rules[0].response.body, "narrow");
    assert.equal(rules[1].response.body, "broad");
  });

  it("reports high degradations for tombstone-only runs, outer path-scoped denials, and rejects active/tombstone grantId collisions", () => {
    const tombOnly = lowerScbGrantsToNetworkPolicy([], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
      tombstones: [
        {
          grantId: "gr-old",
          hosts: ["api.example.test"],
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          placements: [{ kind: "authorization", scheme: "bearer" }],
          reason: "revoked",
        },
      ],
    });
    assert.equal(tombOnly.ok, true);
    assert.ok(tombOnly.degradations.some((d) => d.conformanceId === "SCB-09" && d.severity === "high"));

    // Unguarded inject grant behind an outer path-scoped response denial emits SCB-16.
    const unguardedInject = makeGrant({
      mode: "inject",
      bindings: { token: { secret: { kind: "inline", value: "sec" } } },
    });
    const outerPathRes = lowerScbGrantsToNetworkPolicy([unguardedInject], {
      basePolicy: {
        allow: {
          "api.example.test": [
            {
              match: { path: { startsWith: "/v1/admin" } },
              response: { statusCode: 403, body: "denied" },
            },
          ],
        },
      },
      nowMs: NOW_MS,
    });
    assert.equal(outerPathRes.ok, true);
    assert.ok(outerPathRes.degradations.some((d) => d.conformanceId === "SCB-16" && d.severity === "high"));

    // Duplicate grantId between active grant and tombstone fails closed.
    const dupIdRes = lowerScbGrantsToNetworkPolicy([makeGrant({ grant_id: "gr-same" })], {
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
      tombstones: [
        {
          grantId: "gr-same",
          hosts: ["api.example.test"],
          placeholder: "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb",
          placements: [{ kind: "authorization", scheme: "bearer" }],
          reason: "revoked",
        },
      ],
    });
    assert.equal(dupIdRes.ok, false);
    assert.equal(dupIdRes.error, "scb_grant_conflict");
  });
});
