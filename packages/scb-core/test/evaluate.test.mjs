import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_EVALUATOR_CAPABILITIES,
  canonicalizeRequestPath,
  compilePathGlobToRe2,
  evaluateScbHttpRequest,
  matchPathGlob,
  validateScbGrantBatch,
  validateScbInPlaceRefresh,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFORMANCE_DIR = path.resolve(__dirname, "../../../conformance/v0.1");

function materializeGrants(rawGrants, nowMs) {
  return (rawGrants ?? []).map((raw) => {
    const copy = structuredClone(raw);
    if (typeof copy.expires_at_offset_sec === "number") {
      copy.expires_at = new Date(
        nowMs + copy.expires_at_offset_sec * 1000,
      ).toISOString();
      delete copy.expires_at_offset_sec;
    }
    return copy;
  });
}

function stepToRawHeaders(step) {
  if (Array.isArray(step.multi_headers)) {
    return step.multi_headers.map((entry) =>
      Array.isArray(entry) ? [entry[0], entry[1]] : [entry.name, entry.value],
    );
  }
  if (step.headers && typeof step.headers === "object") {
    return Object.entries(step.headers);
  }
  return [];
}

function getHeaderMap(rawHeaders) {
  const map = new Map();
  for (const [k, v] of rawHeaders) {
    map.set(k.toLowerCase(), v);
  }
  return map;
}

describe("@scb/core evaluateScbHttpRequest — SCB v0.1 conformance (SCB-01..SCB-21)", () => {
  const supportedCaps = new Set(DEFAULT_EVALUATOR_CAPABILITIES);
  const files = fs
    .readdirSync(CONFORMANCE_DIR)
    .filter((f) => /^SCB-\d+\.json$/.test(f))
    .sort();

  for (const file of files) {
    const fixture = JSON.parse(
      fs.readFileSync(path.join(CONFORMANCE_DIR, file), "utf8"),
    );

    it(`${fixture.id}: ${fixture.name}`, () => {
      let nowMs = Date.parse("2026-12-20T00:00:00.000Z");
      const reqCaps = fixture.required_capabilities ?? [];
      const isSupportedByV1 = reqCaps.every((c) => supportedCaps.has(c));

      if (!isSupportedByV1) {
        // SCB-20 (path_template) and SCB-21 (aws_sigv4) must fail closed on v1 evaluator capabilities.
        const materialized = materializeGrants(fixture.grants, nowMs);
        const batch = validateScbGrantBatch(materialized, {
          allowNonExpiring: false,
          requirePlaceholders: true,
        });
        assert.equal(batch.ok, true);
        const missing = batch.required_capabilities.filter(
          (c) => !supportedCaps.has(c),
        );
        assert.ok(missing.length > 0, `expected unsupported caps for ${fixture.id}`);
        return;
      }

      let activeGrants = [];
      const tombstones = [];

      if (Array.isArray(fixture.grants) && fixture.grants.length > 0) {
        const materialized = materializeGrants(fixture.grants, nowMs);
        const batch = validateScbGrantBatch(materialized, {
          allowNonExpiring: false,
          requirePlaceholders: true,
        });
        if (fixture.expect_admission_error) {
          assert.equal(batch.ok, false);
          assert.equal(batch.error, fixture.expect_admission_error.code);
        } else {
          assert.equal(
            batch.ok,
            true,
            `initial grants failed validation in ${fixture.id}: ${JSON.stringify(batch)}`,
          );
          activeGrants = batch.grants;
        }
      }

      for (let idx = 0; idx < (fixture.steps ?? []).length; idx += 1) {
        const step = fixture.steps[idx];

        if (step.action === "advance_clock") {
          nowMs += step.advance_sec * 1000;
          continue;
        }

        if (step.action === "revoke_grant") {
          const target = activeGrants.find((g) => g.grant_id === step.grant_id);
          assert.ok(target, `grant ${step.grant_id} not found for revoke`);
          const placeholders = Object.values(target.bindings)
            .map((b) => b.placeholder)
            .filter(Boolean);
          tombstones.push({
            grantId: target.grant_id,
            placeholders,
            reason: "revoked",
          });
          activeGrants = activeGrants.filter(
            (g) => g.grant_id !== step.grant_id,
          );
          continue;
        }

        if (step.action === "set_grants") {
          const materialized = materializeGrants(step.grants, nowMs);
          const batch = validateScbGrantBatch(materialized, {
            allowNonExpiring: false,
            requirePlaceholders: true,
          });
          if (step.expect_admission_error) {
            const expectedCode = step.expect_admission_error.code;
            if (!batch.ok) {
              assert.equal(batch.error, expectedCode);
            } else {
              const missing = batch.required_capabilities.filter(
                (c) => !supportedCaps.has(c),
              );
              assert.equal(expectedCode, "scb_unsupported");
              assert.ok(missing.length > 0);
            }
          } else {
            assert.equal(
              batch.ok,
              true,
              `set_grants failed in ${fixture.id} step ${idx}: ${JSON.stringify(batch)}`,
            );
            // Enforce §7.2 in-place refresh invariants when replacing an existing grant_id.
            for (const nextGrant of batch.grants) {
              const prev = activeGrants.find(
                (g) => g.grant_id === nextGrant.grant_id,
              );
              if (prev) {
                const refresh = validateScbInPlaceRefresh(prev, nextGrant);
                assert.equal(
                  refresh.ok,
                  true,
                  `in-place refresh failed: ${JSON.stringify(refresh)}`,
                );
              }
            }
            activeGrants = batch.grants;
          }
          continue;
        }

        if (step.action === "request") {
          const decision = evaluateScbHttpRequest(
            {
              method: step.method,
              scheme: step.scheme ?? "https",
              host: step.host,
              port: step.port,
              sni: step.sni,
              rawPath: step.target,
              rawHeaders: stepToRawHeaders(step),
            },
            { grants: activeGrants, tombstones },
            { nowMs },
          );

          if (step.expect_connection_closed) {
            // In SCB-09 step 2, a keep-alive request after revoke must fail closed (rejected 403 scb_grant_revoked or closed).
            assert.equal(decision.action, "reject");
            assert.equal(decision.status, 403);
            assert.equal(decision.error, "scb_grant_revoked");
            continue;
          }

          const expect = step.expect;
          if (expect.upstream_received === false) {
            assert.equal(
              decision.action,
              "reject",
              `${fixture.id} step ${idx} expected reject, got ${JSON.stringify(decision)}`,
            );
            assert.equal(decision.status, expect.client_status);
            if (expect.error_code) {
              assert.equal(decision.error, expect.error_code);
            }
          } else {
            assert.equal(
              decision.action,
              "forward",
              `${fixture.id} step ${idx} expected forward, got ${JSON.stringify(decision)}`,
            );
            const hdrs = getHeaderMap(decision.headers);
            if (expect.upstream_headers) {
              for (const [k, v] of Object.entries(expect.upstream_headers)) {
                assert.equal(hdrs.get(k.toLowerCase()), v);
              }
            }
            if (expect.upstream_headers_absent) {
              for (const k of expect.upstream_headers_absent) {
                assert.equal(hdrs.has(k.toLowerCase()), false);
              }
            }
            if (expect.upstream_target) {
              assert.equal(decision.path, expect.upstream_target);
            }
          }
        }
      }
    });
  }
});

describe("@scb/core evaluateScbHttpRequest — extra security edge cases", () => {
  const nowMs = Date.parse("2026-12-20T00:00:00.000Z");
  const expiresAt = new Date(nowMs + 300_000).toISOString();

  it("canonicalizes outbound path on rule-evaluated requests (§6.3 note)", () => {
    const grant = {
      spec_version: "0.1",
      grant_id: "gr-canon-out",
      expires_at: expiresAt,
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "canon-out",
        credentials: [
          {
            id: "token",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [
          {
            host: "api.example.test",
            rules: [{ action: "allow", methods: ["GET"], paths: ["/v1/**"] }],
          },
        ],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_canonOutTestPlaceholder01",
          secret: { kind: "inline", value: "real-secret-canon" },
        },
      },
    };
    const res = evaluateScbHttpRequest(
      {
        method: "GET",
        scheme: "https",
        host: "api.example.test",
        sni: "api.example.test",
        rawPath: "/v1//items/./foo?keep=a+b",
        rawHeaders: [["Authorization", "Bearer scb_ph_v1_canonOutTestPlaceholder01"]],
      },
      { grants: [grant] },
      { nowMs },
    );
    assert.equal(res.action, "forward");
    assert.equal(res.path, "/v1/items/foo?keep=a+b");
  });

  it("rejects non-canonical Authorization whitespace carrying a known placeholder (§4.3.1)", () => {
    const grant = {
      spec_version: "0.1",
      grant_id: "gr-ws",
      expires_at: expiresAt,
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "ws-api",
        credentials: [
          {
            id: "token",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [{ host: "api.example.test" }],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_whitespaceTestToken0001",
          secret: { kind: "inline", value: "real-ws-secret" },
        },
      },
    };
    const res = evaluateScbHttpRequest(
      {
        method: "GET",
        scheme: "https",
        host: "api.example.test",
        sni: "api.example.test",
        rawPath: "/v1/me",
        rawHeaders: [["Authorization", "Bearer  scb_ph_v1_whitespaceTestToken0001"]],
      },
      { grants: [grant] },
      { nowMs },
    );
    assert.equal(res.action, "reject");
    assert.equal(res.status, 403);
    assert.equal(res.error, "scb_placeholder_misbound");
  });

  it("rejects semicolon query smuggling and percent-encoded query param aliases (§4.3.5)", () => {
    const grant = {
      spec_version: "0.1",
      grant_id: "gr-qsmug",
      expires_at: expiresAt,
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "qsmug-api",
        credentials: [
          { id: "k", placements: [{ kind: "query", param: "key" }] },
        ],
        endpoints: [{ host: "api.example.test" }],
      },
      bindings: {
        k: {
          placeholder: "scb_ph_v1_querySmugglingToken0001",
          secret: { kind: "inline", value: "real-query-secret" },
        },
      },
    };

    const semi = evaluateScbHttpRequest(
      {
        method: "GET",
        scheme: "https",
        host: "api.example.test",
        sni: "api.example.test",
        rawPath: "/v1/s?a=1;key=scb_ph_v1_querySmugglingToken0001",
        rawHeaders: [],
      },
      { grants: [grant] },
      { nowMs },
    );
    assert.equal(semi.action, "reject");
    assert.equal(semi.status, 400);
    assert.equal(semi.error, "scb_duplicate_slot");

    const encodedKey = evaluateScbHttpRequest(
      {
        method: "GET",
        scheme: "https",
        host: "api.example.test",
        sni: "api.example.test",
        rawPath: "/v1/s?%6bey=scb_ph_v1_querySmugglingToken0001",
        rawHeaders: [],
      },
      { grants: [grant] },
      { nowMs },
    );
    assert.equal(encodedKey.action, "reject");
    assert.equal(encodedKey.status, 400);
    assert.equal(encodedKey.error, "scb_duplicate_slot");
  });

  it("rejects malformed Base64 on Basic-bound endpoints (§4.3.2)", () => {
    const grant = {
      spec_version: "0.1",
      grant_id: "gr-basic",
      expires_at: expiresAt,
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "basic-api",
        credentials: [
          {
            id: "token",
            placements: [{ kind: "authorization_basic_password" }],
          },
        ],
        endpoints: [{ host: "git.example.test" }],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_basicMalformedTest00001",
          secret: { kind: "inline", value: "real-basic-secret" },
        },
      },
    };
    const res = evaluateScbHttpRequest(
      {
        method: "GET",
        scheme: "https",
        host: "git.example.test",
        sni: "git.example.test",
        rawPath: "/org/repo.git/info/refs",
        rawHeaders: [["Authorization", "Basic !!!not-base64!!!"]],
      },
      { grants: [grant] },
      { nowMs },
    );
    assert.equal(res.action, "reject");
    assert.equal(res.status, 400);
  });

  it("substitutes both username and password when Basic auth carries placeholders in both fields", () => {
    const grant = {
      spec_version: "0.1",
      grant_id: "gr-basic-both",
      expires_at: expiresAt,
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "basic-both-api",
        credentials: [
          {
            id: "user",
            placements: [{ kind: "authorization_basic_username" }],
          },
          {
            id: "pass",
            placements: [{ kind: "authorization_basic_password" }],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        user: {
          placeholder: "scb_ph_v1_basicUserPlaceholder00001",
          secret: { kind: "inline", value: "real_basic_user" },
        },
        pass: {
          placeholder: "scb_ph_v1_basicPassPlaceholder00002",
          secret: { kind: "inline", value: "real_basic_pass:with:colon" },
        },
      },
    };
    const rawCreds = Buffer.from(
      "scb_ph_v1_basicUserPlaceholder00001:scb_ph_v1_basicPassPlaceholder00002",
    ).toString("base64");
    const res = evaluateScbHttpRequest(
      {
        method: "GET",
        scheme: "https",
        host: "api.example.test",
        sni: "api.example.test",
        rawPath: "/v1/me",
        rawHeaders: [["Authorization", `Basic ${rawCreds}`]],
      },
      { grants: [grant] },
      { nowMs },
    );
    assert.equal(res.action, "forward");
    const expected = Buffer.from(
      "real_basic_user:real_basic_pass:with:colon",
    ).toString("base64");
    assert.equal(getHeaderMap(res.headers).get("authorization"), `Basic ${expected}`);
  });

  it("validates §7.2 in-place refresh no-widening for endpoints, L7 rules, placements, and placeholder immutability", () => {
    const base = {
      spec_version: "0.1",
      grant_id: "gr-1",
      expires_at: expiresAt,
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "p1",
        credentials: [
          {
            id: "token",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [
          {
            host: "api.example.test",
            port: 443,
            rules: [
              { action: "allow", methods: ["GET"], paths: ["/v1/**"] },
              { action: "deny", methods: ["GET"], paths: ["/v1/admin/**"] },
            ],
          },
        ],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_refreshImmutableToken01",
          secret: { kind: "inline", value: "real-secret-alpha" },
        },
      },
    };

    const widenedHost = structuredClone(base);
    widenedHost.profile.endpoints[0].host = "*.example.test";
    assert.equal(validateScbInPlaceRefresh(base, widenedHost).ok, false);

    const removedDeny = structuredClone(base);
    removedDeny.profile.endpoints[0].rules = [
      { action: "allow", methods: ["GET"], paths: ["/v1/**"] },
    ];
    assert.equal(validateScbInPlaceRefresh(base, removedDeny).ok, false);

    const removedAllRules = structuredClone(base);
    delete removedAllRules.profile.endpoints[0].rules;
    assert.equal(validateScbInPlaceRefresh(base, removedAllRules).ok, false);

    const widenedAllow = structuredClone(base);
    widenedAllow.profile.endpoints[0].rules = [
      { action: "allow", methods: ["GET", "POST"], paths: ["/v1/**"] },
      { action: "deny", methods: ["GET"], paths: ["/v1/admin/**"] },
    ];
    assert.equal(validateScbInPlaceRefresh(base, widenedAllow).ok, false);

    const addedPlacement = structuredClone(base);
    addedPlacement.profile.credentials[0].placements.push({
      kind: "header",
      name: "X-API-Key",
    });
    assert.equal(validateScbInPlaceRefresh(base, addedPlacement).ok, false);

    const changedPh = structuredClone(base);
    changedPh.bindings.token.placeholder = "scb_ph_v1_refreshDifferentToken02";
    assert.equal(validateScbInPlaceRefresh(base, changedPh).ok, false);

    // Same rules or adding an extra deny rule is allowed.
    const rotated = structuredClone(base);
    rotated.bindings.token.secret.value = "real-secret-beta";
    assert.equal(validateScbInPlaceRefresh(base, rotated).ok, true);

    const narrowedWithExtraDeny = structuredClone(rotated);
    narrowedWithExtraDeny.profile.endpoints[0].rules.push({
      action: "deny",
      methods: ["GET"],
      paths: ["/v1/secrets/**"],
    });
    assert.equal(validateScbInPlaceRefresh(base, narrowedWithExtraDeny).ok, true);

    // Overlapping endpoints: removing or reordering an earlier restrictive
    // shadowing endpoint ahead of a broader permissive wildcard MUST fail.
    const shadowedBase = structuredClone(base);
    shadowedBase.profile.endpoints = [
      {
        host: "api.example.test",
        port: 443,
        rules: [{ action: "deny", paths: ["/admin/**"] }],
      },
      {
        host: "*.example.test",
        port: 443,
      },
    ];

    const droppedShadow = structuredClone(shadowedBase);
    droppedShadow.profile.endpoints = [{ host: "*.example.test", port: 443 }];
    assert.equal(validateScbInPlaceRefresh(shadowedBase, droppedShadow).ok, false);

    const reorderedShadow = structuredClone(shadowedBase);
    reorderedShadow.profile.endpoints = [
      shadowedBase.profile.endpoints[1],
      shadowedBase.profile.endpoints[0],
    ];
    assert.equal(validateScbInPlaceRefresh(shadowedBase, reorderedShadow).ok, false);

    // Keeping the shadowing endpoint in order, or carrying its deny onto the
    // broader wildcard itself, is non-widening and allowed.
    const preservedShadow = structuredClone(shadowedBase);
    preservedShadow.bindings.token.secret.value = "real-secret-gamma";
    assert.equal(validateScbInPlaceRefresh(shadowedBase, preservedShadow).ok, true);

    const narrowedWildcard = structuredClone(shadowedBase);
    narrowedWildcard.profile.endpoints = [
      {
        host: "*.example.test",
        port: 443,
        rules: [{ action: "deny", paths: ["/admin/**"] }],
      },
    ];
    assert.equal(validateScbInPlaceRefresh(shadowedBase, narrowedWildcard).ok, true);

    // Appending an unrestricted duplicate behind a restrictive endpoint MUST
    // fail for both inject grants (union semantics) and placeholder grants.
    const injectBase = {
      spec_version: "0.1",
      grant_id: "gr-inject-1",
      expires_at: expiresAt,
      mode: "inject",
      profile: {
        spec_version: "0.1",
        id: "p-inject",
        credentials: [
          {
            id: "token",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [
          {
            host: "api.example.test",
            port: 443,
            rules: [{ action: "allow", methods: ["GET"], paths: ["/v1/**"] }],
          },
        ],
      },
      bindings: {
        token: {
          secret: { kind: "inline", value: "real-inject-secret-alpha" },
        },
      },
    };
    const widenedInject = structuredClone(injectBase);
    widenedInject.profile.endpoints.push({ host: "api.example.test", port: 443 });
    assert.equal(validateScbInPlaceRefresh(injectBase, widenedInject).ok, false);

    const duplicatedPlaceholder = structuredClone(base);
    duplicatedPlaceholder.profile.endpoints.push({
      host: "api.example.test",
      port: 443,
    });
    assert.equal(validateScbInPlaceRefresh(base, duplicatedPlaceholder).ok, false);
  });

  it("canonicalizeRequestPath handles valid paths and rejects malformed ones", () => {
    assert.deepEqual(canonicalizeRequestPath("/v1/%61bc/../items/"), {
      ok: true,
      canonicalPath: "/v1/items/",
    });
    assert.equal(canonicalizeRequestPath("/v1/ok#frag").ok, false);
    assert.equal(canonicalizeRequestPath("/v1/ok%23frag").ok, false);
    assert.equal(canonicalizeRequestPath("/v1/.;/admin").ok, false);
  });

  it("matchPathGlob matches RE2 semantics without catastrophic backtracking", () => {
    const globs = [
      "/",
      "/**",
      "/**/",
      "/v1/**",
      "/v1/**/",
      "/**/items",
      "/**/items/",
      "/v1/*/items",
      "/v1/a*b*c/end",
      "/v1/**/mid/**/end",
      "/v1/**/mid/**/end/",
    ];
    const paths = [
      "/",
      "/v1",
      "/v1/",
      "/v1/a",
      "/v1/a/",
      "/v1/items",
      "/v1/items/",
      "/items",
      "/items/",
      "/x/y/items",
      "/x/y/items/",
      "/v1/abc/end",
      "/v1/axxxbyyyc/end",
      "/v1/axxxbyyyc/end/",
      "/v1/mid/end",
      "/v1/mid/end/",
      "/v1/a/mid/b/c/end",
      "/v1/a/mid/b/c/end/",
      "/v1/mid/mid/end",
      "/v2/items",
      "//",
      "//items",
      "/v1//",
    ];
    for (const glob of globs) {
      const re = new RegExp(compilePathGlobToRe2(glob));
      for (const path of paths) {
        assert.equal(
          matchPathGlob(path, glob),
          re.test(path),
          `mismatch for glob=${glob} path=${path}`,
        );
      }
    }

    // Adversarial near-matching ReDoS inputs must complete in milliseconds.
    const start = performance.now();
    assert.equal(
      matchPathGlob(
        `/${"a".repeat(2000)}`,
        `/${"*a".repeat(25)}*b`,
      ),
      false,
    );
    assert.equal(
      matchPathGlob(
        `/${"a/".repeat(60)}c`,
        `${"/**/a".repeat(12)}/**/b`,
      ),
      false,
    );
    assert.ok(
      performance.now() - start < 200,
      "non-backtracking matchPathGlob must finish ReDoS probe quickly",
    );
  });
});
