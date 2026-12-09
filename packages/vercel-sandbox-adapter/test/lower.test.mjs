import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  compilePathGlobToRe2,
  hostsOverlap,
  isValidHostPattern,
  lowerScbGrantsToNetworkPolicy,
  validateScbGrant,
} from "../src/index.ts";

const NOW_MS = Date.parse("2026-12-09T00:00:00.000Z");
const FUTURE_ISO = "2026-12-09T01:00:00.000Z";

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

describe("validateScbGrant", () => {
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

  it("rejects CR/LF/NUL in header secrets without leaking secret bytes", () => {
    for (const badSecret of ["top\rsecret", "top\nsecret", "top\0secret"]) {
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

  it("rejects forbidden framing and hop-by-hop headers (§4.3.3)", () => {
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
});

describe("files[] templating, basePolicy composition, ports, and determinism", () => {
  it("renders files[] with placeholders only and rejects .. traversal and NUL bytes", () => {
    const grant = makeGrant();
    grant.profile.credentials[0].files = [
      {
        path: "/root/.npmrc",
        content: "//registry.npmjs.org/:_authToken={{placeholder}}\n# repeat {{placeholder}}\n",
      },
    ];

    const res = lowerScbGrantsToNetworkPolicy([grant], {
      target: "vercel-sandbox-v5",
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

    for (const badPath of ["/root/../etc/passwd", "../.npmrc", "a\\..\\b", "/root/\0bad"]) {
      const badGrant = makeGrant();
      badGrant.profile.credentials[0].files = [
        { path: badPath, content: "{{placeholder}}" },
      ];
      const badRes = lowerScbGrantsToNetworkPolicy([badGrant], {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "match-headers",
        nowMs: NOW_MS,
      });
      assert.equal(badRes.ok, false, `expected rejection for path: ${badPath}`);
      assert.equal(badRes.error, "scb_invalid_grant");
    }
  });

  it("composes basePolicy per SCB §3.1 (allow-all, deny-all refusal unless widenOuterPolicy: true, object allow-lists)", () => {
    const grant = makeGrant();
    const opts = {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    };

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

    // deny-all fails closed by default
    const denyAllRefused = lowerScbGrantsToNetworkPolicy([grant], {
      ...opts,
      basePolicy: "deny-all",
    });
    assert.equal(denyAllRefused.ok, false);
    assert.equal(denyAllRefused.error, "scb_grant_conflict");

    // deny-all succeeds when widenOuterPolicy: true
    const denyAllWidened = lowerScbGrantsToNetworkPolicy([grant], {
      ...opts,
      basePolicy: "deny-all",
      widenOuterPolicy: true,
    });
    assert.equal(denyAllWidened.ok, true);
    assert.deepEqual(Object.keys(denyAllWidened.networkPolicy.allow), [
      "api.example.test",
    ]);

    // Object allow-list without bound host fails closed unless widenOuterPolicy: true
    const objRefused = lowerScbGrantsToNetworkPolicy([grant], {
      ...opts,
      basePolicy: { allow: ["other.example.test"], subnets: { deny: ["10.0.0.0/8"] } },
    });
    assert.equal(objRefused.ok, false);
    assert.equal(objRefused.error, "scb_grant_conflict");

    // Object allow-list covering bound host via wildcard succeeds and preserves subnets
    const objCovered = lowerScbGrantsToNetworkPolicy([grant], {
      ...opts,
      basePolicy: {
        allow: ["*.example.test"],
        subnets: { deny: ["10.0.0.0/8"] },
      },
    });
    assert.equal(objCovered.ok, true);
    assert.deepEqual(objCovered.networkPolicy.subnets, { deny: ["10.0.0.0/8"] });
    assert.ok("api.example.test" in objCovered.networkPolicy.allow);
    assert.ok("*.example.test" in objCovered.networkPolicy.allow);
  });

  it("rejects non-443 ports with scb_unsupported", () => {
    const grant = makeGrant();
    grant.profile.endpoints[0].port = 8443;
    const res = lowerScbGrantsToNetworkPolicy([grant], {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_unsupported");
    assert.deepEqual(res.missing_capabilities, ["scb.core"]);
  });

  it("mints cryptographically random placeholders when omitted and rejects colliding env[] names", () => {
    const grant = makeGrant({
      bindings: {
        token: {
          secret: { kind: "inline", value: "mint-secret-1" },
        },
      },
    });
    const res = lowerScbGrantsToNetworkPolicy([grant], {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, true);
    assert.match(res.guestEnv.API_TOKEN, /^scb_ph_v1_[A-Za-z0-9_-]{32}$/);

    // Colliding env[] across two grants fails with scb_grant_conflict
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
      target: "vercel-sandbox-v5",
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

    const opts = {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "match-headers",
      emitMisboundDenyRules: true,
      nowMs: NOW_MS,
    };

    const forward = lowerScbGrantsToNetworkPolicy([gA, gB], opts);
    const reversed = lowerScbGrantsToNetworkPolicy([gB, gA], opts);
    assert.equal(forward.ok, true);
    assert.equal(reversed.ok, true);
    assert.deepEqual(forward, reversed);
    assert.equal(JSON.stringify(forward), JSON.stringify(reversed));
  });

  it("handles allow-only rules on v2 and inject, and rejects deny rules on inject", () => {
    const allowOnlyPlaceholder = makeGrant();
    allowOnlyPlaceholder.profile.endpoints[0].rules = [
      { action: "allow", methods: ["GET"], paths: ["/v1/**"] },
    ];
    const v2Res = lowerScbGrantsToNetworkPolicy([allowOnlyPlaceholder], {
      target: "vercel-sandbox-v2",
      placeholderStrategy: "match-headers",
      nowMs: NOW_MS,
    });
    assert.equal(v2Res.ok, true);
    assert.ok(
      v2Res.degradations.some(
        (d) =>
          d.conformanceId === "SCB-15" && d.code === "allow_only_no_403_catchall",
      ),
    );
    assert.ok(
      v2Res.degradations.some((d) => d.conformanceId === "SCB-16"),
    );

    const injectDeny = makeGrant({
      mode: "inject",
      bindings: {
        token: { secret: { kind: "inline", value: "sec-inject" } },
      },
    });
    injectDeny.profile.endpoints[0].rules = [
      { action: "deny", methods: ["DELETE"], paths: ["/v1/**"] },
    ];
    const denyRes = lowerScbGrantsToNetworkPolicy([injectDeny], {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "fail-closed",
      nowMs: NOW_MS,
    });
    assert.equal(denyRes.ok, false);
    assert.equal(denyRes.error, "scb_unsupported");
    assert.deepEqual(denyRes.missing_capabilities, ["scb.l7_rules"]);
  });

  it("preserves outer basePolicy response denials ahead of lowered SCB rules and rejects conflicting non-response basePolicy rules", () => {
    const grant = makeGrant();
    const adminDenyRule = {
      match: { path: { startsWith: "/admin" } },
      response: { statusCode: 403, body: "outer firewall deny" },
    };

    // Exact host basePolicy denial stays FIRST (before SCB transform rules).
    const exactRes = lowerScbGrantsToNetworkPolicy([grant], {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "match-headers",
      basePolicy: { allow: { "api.example.test": [adminDenyRule] } },
      nowMs: NOW_MS,
    });
    assert.equal(exactRes.ok, true);
    const exactRules = exactRes.networkPolicy.allow["api.example.test"];
    assert.deepEqual(exactRules[0], adminDenyRule);
    assert.ok("transform" in exactRules[1]);

    // Covering wildcard basePolicy denial is inherited ahead of exact host SCB rules.
    const wildcardRes = lowerScbGrantsToNetworkPolicy([grant], {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "match-headers",
      basePolicy: { allow: { "*.example.test": [adminDenyRule] } },
      nowMs: NOW_MS,
    });
    assert.equal(wildcardRes.ok, true);
    const inheritedRules = wildcardRes.networkPolicy.allow["api.example.test"];
    assert.deepEqual(inheritedRules[0], adminDenyRule);
    assert.ok("transform" in inheritedRules[1]);

    // Existing non-response transform rule in basePolicy fails closed unless widenOuterPolicy: true.
    const conflictingBase = {
      allow: {
        "api.example.test": [{ transform: [{ headers: { "X-Outer": "1" } }] }],
      },
    };
    const refused = lowerScbGrantsToNetworkPolicy([grant], {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "match-headers",
      basePolicy: conflictingBase,
      nowMs: NOW_MS,
    });
    assert.equal(refused.ok, false);
    assert.equal(refused.error, "scb_grant_conflict");
  });

  it("orders wrong-slot misbound deny rules BEFORE match-headers transforms so valid Authorization does not shadow X-API-Key replay", () => {
    const grant = makeGrant();
    const res = lowerScbGrantsToNetworkPolicy([grant], {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "match-headers",
      emitMisboundDenyRules: true,
      nowMs: NOW_MS,
    });
    assert.equal(res.ok, true);
    const rules = res.networkPolicy.allow["api.example.test"];
    const firstTransformIdx = rules.findIndex((r) => "transform" in r);
    const xApiKeyMisboundIdx = rules.findIndex(
      (r) =>
        "response" in r &&
        r.response.body === '{"error":"scb_placeholder_misbound"}' &&
        r.match?.headers?.[0]?.key?.regex === "^(?i:x-api-key)$",
    );
    assert.ok(firstTransformIdx > 0);
    assert.ok(xApiKeyMisboundIdx >= 0);
    assert.ok(
      xApiKeyMisboundIdx < firstTransformIdx,
      "wrong-slot misbound 403 rule must precede match-headers transform",
    );
  });

  it("merges same-host unguarded multi-slot inject grants into one transform and rejects non-mergeable overlapping multi-slot inject grants", () => {
    const gAuth = makeGrant({
      grant_id: "gr-auth",
      mode: "inject",
      bindings: { token: { secret: { kind: "inline", value: "sec-auth" } } },
    });
    const gApiKey = makeGrant({
      grant_id: "gr-apikey",
      mode: "inject",
      profile: {
        spec_version: "0.1",
        id: "apikey-profile",
        credentials: [
          {
            id: "api_key",
            placements: [{ kind: "header", name: "X-API-Key" }],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: { api_key: { secret: { kind: "inline", value: "sec-key" } } },
    });

    // Exact same host, both unguarded -> merged into a single transform rule with BOTH headers!
    const merged = lowerScbGrantsToNetworkPolicy([gAuth, gApiKey], {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "fail-closed",
      nowMs: NOW_MS,
    });
    assert.equal(merged.ok, true);
    const rules = merged.networkPolicy.allow["api.example.test"];
    assert.equal(rules.length, 1);
    assert.deepEqual(rules[0], {
      transform: [
        {
          headers: {
            Authorization: "Bearer sec-auth",
            "X-API-Key": "sec-key",
          },
        },
      ],
    });

    // Overlapping wildcard host on different slot -> cannot merge safely under first-match-wins -> scb_grant_conflict!
    const gWildcard = structuredClone(gApiKey);
    gWildcard.grant_id = "gr-wildcard";
    gWildcard.profile.endpoints[0].host = "*.example.test";
    const conflict = lowerScbGrantsToNetworkPolicy([gAuth, gWildcard], {
      target: "vercel-sandbox-v5",
      placeholderStrategy: "fail-closed",
      nowMs: NOW_MS,
    });
    assert.equal(conflict.ok, false);
    assert.equal(conflict.error, "scb_grant_conflict");
  });
});
