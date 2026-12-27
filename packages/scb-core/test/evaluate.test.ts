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
  validateScbGrant,
  validateScbGrantBatch,
  validateScbInPlaceRefresh,
  validateScbOwnerReplace,
  type ScbCapability,
  type ScbGrant,
  type ScbGrantMode,
  type ScbRawHeader,
  type ScbSessionTombstone,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFORMANCE_DIR = path.resolve(__dirname, "../../../conformance/v0.1");
const LIFECYCLE_CASES_PATH = path.join(CONFORMANCE_DIR, "lifecycle/cases.json");

type RawFixtureGrant = Record<string, unknown> & {
  expires_at_offset_sec?: number;
  expires_at?: string | null;
};

type FixtureStep = {
  action?: string;
  advance_sec?: number;
  grant_id?: string;
  grant?: unknown;
  grants?: RawFixtureGrant[];
  expect_admission_error?: { code: string };
  method?: string;
  scheme?: string;
  host?: string;
  port?: number;
  sni?: string;
  target?: string;
  headers?: Record<string, string>;
  multi_headers?: Array<[string, string] | { name: string; value: string }>;
  expect_connection_closed?: boolean;
  expect?: {
    ok?: boolean;
    error?: string;
    retire_grant_ids?: string[];
    tombstoned_placeholders?: string[];
    upstream_received?: boolean;
    client_status?: number;
    error_code?: string;
    error_body?: Record<string, unknown>;
    upstream_headers?: Record<string, string>;
    upstream_headers_absent?: string[];
    upstream_target?: string;
  };
};

function materializeGrants(
  rawGrants: readonly RawFixtureGrant[] | undefined,
  nowMs: number,
): RawFixtureGrant[] {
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

function stepToRawHeaders(step: FixtureStep): ScbRawHeader[] {
  if (Array.isArray(step.multi_headers)) {
    return step.multi_headers.map((entry): ScbRawHeader =>
      Array.isArray(entry) ? [entry[0], entry[1]] : [entry.name, entry.value],
    );
  }
  if (step.headers && typeof step.headers === "object") {
    return Object.entries(step.headers);
  }
  return [];
}

function getHeaderMap(rawHeaders: readonly ScbRawHeader[]): Map<string, string> {
  const map = new Map<string, string>();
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
      const reqCaps: ScbCapability[] = fixture.required_capabilities ?? [];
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

      let activeGrants: ScbGrant[] = [];
      const tombstones: ScbSessionTombstone[] = [];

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
        const step: FixtureStep = fixture.steps[idx];

        if (step.action === "advance_clock") {
          nowMs += (step.advance_sec ?? 0) * 1000;
          continue;
        }

        if (step.action === "revoke_grant") {
          const target = activeGrants.find((g) => g.grant_id === step.grant_id);
          assert.ok(target, `grant ${step.grant_id} not found for revoke`);
          const placeholders = Object.values(target.bindings)
            .map((b) => b.placeholder)
            .filter((p): p is string => typeof p === "string");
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
              const replace = validateScbOwnerReplace(
                activeGrants,
                batch.grants,
                tombstones,
              );
              if (!replace.ok) {
                assert.equal(replace.error, expectedCode);
              } else {
                const missing = batch.required_capabilities.filter(
                  (c) => !supportedCaps.has(c),
                );
                assert.equal(expectedCode, "scb_unsupported");
                assert.ok(missing.length > 0);
              }
            }
          } else {
            assert.equal(
              batch.ok,
              true,
              `set_grants failed in ${fixture.id} step ${idx}: ${JSON.stringify(batch)}`,
            );
            const replace = validateScbOwnerReplace(
              activeGrants,
              batch.grants,
              tombstones,
            );
            assert.equal(
              replace.ok,
              true,
              `set_grants owner replace failed in ${fixture.id} step ${idx}: ${JSON.stringify(replace)}`,
            );
            tombstones.push(...replace.newlyTombstoned);
            activeGrants = batch.grants;
          }
          continue;
        }

        if (step.action === "request") {
          const decision = evaluateScbHttpRequest(
            {
              method: step.method!,
              scheme: step.scheme ?? "https",
              host: step.host!,
              port: step.port,
              sni: step.sni,
              rawPath: step.target!,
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

          const expect = step.expect!;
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
            if (expect.error_body) {
              assert.deepEqual({ error: decision.error }, expect.error_body);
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
    const grant: ScbGrant = {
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
    const grant: ScbGrant = {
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
    const grant: ScbGrant = {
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
    const grant: ScbGrant = {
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
    const grant: ScbGrant = {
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
    const base: ScbGrant = {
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
    widenedHost.profile.endpoints[0]!.host = "*.example.test";
    assert.equal(validateScbInPlaceRefresh(base, widenedHost).ok, false);

    const removedDeny = structuredClone(base);
    removedDeny.profile.endpoints[0]!.rules = [
      { action: "allow", methods: ["GET"], paths: ["/v1/**"] },
    ];
    assert.equal(validateScbInPlaceRefresh(base, removedDeny).ok, false);

    const removedAllRules = structuredClone(base);
    delete removedAllRules.profile.endpoints[0]!.rules;
    assert.equal(validateScbInPlaceRefresh(base, removedAllRules).ok, false);

    const widenedAllow = structuredClone(base);
    widenedAllow.profile.endpoints[0]!.rules = [
      { action: "allow", methods: ["GET", "POST"], paths: ["/v1/**"] },
      { action: "deny", methods: ["GET"], paths: ["/v1/admin/**"] },
    ];
    assert.equal(validateScbInPlaceRefresh(base, widenedAllow).ok, false);

    const addedPlacement = structuredClone(base);
    addedPlacement.profile.credentials[0]!.placements.push({
      kind: "header",
      name: "X-API-Key",
    });
    assert.equal(validateScbInPlaceRefresh(base, addedPlacement).ok, false);

    const changedPh = structuredClone(base);
    changedPh.bindings.token!.placeholder = "scb_ph_v1_refreshDifferentToken02";
    assert.equal(validateScbInPlaceRefresh(base, changedPh).ok, false);

    // Same rules or adding an extra deny rule is allowed.
    const rotated = structuredClone(base);
    rotated.bindings.token!.secret = { kind: "inline", value: "real-secret-beta" };
    assert.equal(validateScbInPlaceRefresh(base, rotated).ok, true);

    const narrowedWithExtraDeny = structuredClone(rotated);
    narrowedWithExtraDeny.profile.endpoints[0]!.rules!.push({
      action: "deny",
      methods: ["GET"],
      paths: ["/v1/secrets/**"],
    });
    assert.equal(validateScbInPlaceRefresh(base, narrowedWithExtraDeny).ok, true);

    // Valid disjoint narrowing (splitting *.example.test into disjoint exact
    // hosts) succeeds and rejects overlapping endpoints in `next`.
    const wildcardBase = structuredClone(base);
    wildcardBase.profile.endpoints = [
      {
        host: "*.example.test",
        port: 443,
        rules: [
          { action: "allow", methods: ["GET"], paths: ["/v1/**"] },
          { action: "deny", methods: ["GET"], paths: ["/v1/admin/**"] },
        ],
      },
    ];

    const disjointNarrowed = structuredClone(wildcardBase);
    disjointNarrowed.profile.endpoints = [
      {
        host: "a.example.test",
        port: 443,
        rules: [
          { action: "allow", methods: ["GET"], paths: ["/v1/**"] },
          { action: "deny", methods: ["GET"], paths: ["/v1/admin/**"] },
        ],
      },
      {
        host: "b.example.test",
        port: 443,
        rules: [
          { action: "allow", methods: ["GET"], paths: ["/v1/**"] },
          { action: "deny", methods: ["GET"], paths: ["/v1/admin/**"] },
          { action: "deny", methods: ["GET"], paths: ["/v1/private/**"] },
        ],
      },
    ];
    assert.equal(
      validateScbInPlaceRefresh(wildcardBase, disjointNarrowed).ok,
      true,
    );

    // Overlapping endpoints in `next` are rejected unconditionally (§4.2.3).
    const overlappingNext = structuredClone(wildcardBase);
    overlappingNext.profile.endpoints = [
      {
        host: "api.example.test",
        port: 443,
        rules: [{ action: "deny", paths: ["/v1/admin/**"] }],
      },
      {
        host: "*.example.test",
        port: 443,
        rules: [
          { action: "allow", methods: ["GET"], paths: ["/v1/**"] },
          { action: "deny", methods: ["GET"], paths: ["/v1/admin/**"] },
        ],
      },
    ];
    assert.equal(
      validateScbInPlaceRefresh(wildcardBase, overlappingNext).ok,
      false,
    );

    // Appending an unrestricted duplicate behind a restrictive endpoint MUST
    // fail for both inject grants and placeholder grants.
    const injectBase: ScbGrant = {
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

    // Automated refresh cannot revive a revoked placeholder or inject grant.
    const phRevokeRes = validateScbInPlaceRefresh(null, base, {
      tombstones: [
        {
          grantId: base.grant_id,
          placeholders: [base.bindings.token!.placeholder!],
          reason: "revoked",
        },
      ],
    });
    assert.equal(phRevokeRes.ok, false);
    assert.equal(phRevokeRes.error, "scb_grant_conflict");

    const injectRevokeRes = validateScbInPlaceRefresh(null, injectBase, {
      tombstones: [
        {
          grantId: injectBase.grant_id,
          placeholders: [],
          reason: "revoked",
        },
      ],
    });
    assert.equal(injectRevokeRes.ok, false);
    assert.equal(injectRevokeRes.error, "scb_grant_conflict");
  });

  it("evaluateScbHttpRequest fails closed on deny rules even if given unvalidated overlapping endpoints (defense in depth)", () => {
    for (const mode of ["placeholder", "inject"] as const satisfies readonly ScbGrantMode[]) {
      for (const order of ["wildcard-first", "exact-first"] as const) {
        const wildcardEp = {
          host: "*.example.test",
          port: 443,
          rules: [{ action: "allow" as const, methods: ["GET"], paths: ["/v1/**"] }],
        };
        const exactDenyEp = {
          host: "api.example.test",
          port: 443,
          rules: [
            { action: "allow" as const, methods: ["GET"], paths: ["/v1/**"] },
            { action: "deny" as const, methods: ["GET"], paths: ["/v1/admin/**"] },
          ],
        };
        const grant: ScbGrant = {
          spec_version: "0.1",
          grant_id: `gr-overlap-${mode}-${order}`,
          expires_at: expiresAt,
          mode,
          profile: {
            spec_version: "0.1",
            id: "overlap-defense",
            credentials: [
              {
                id: "token",
                placements: [{ kind: "authorization", scheme: "bearer" }],
              },
            ],
            endpoints:
              order === "wildcard-first"
                ? [wildcardEp, exactDenyEp]
                : [exactDenyEp, wildcardEp],
          },
          bindings: {
            token:
              mode === "placeholder"
                ? {
                    placeholder: "scb_ph_v1_overlapDefenseToken00001",
                    secret: { kind: "inline", value: "real-secret-overlap" },
                  }
                : {
                    secret: { kind: "inline", value: "real-secret-overlap" },
                  },
          },
        };

        const rawHeaders: readonly ScbRawHeader[] =
          mode === "placeholder"
            ? [["Authorization", "Bearer scb_ph_v1_overlapDefenseToken00001"]]
            : [];

        const denied = evaluateScbHttpRequest(
          {
            method: "GET",
            scheme: "https",
            host: "api.example.test",
            sni: "api.example.test",
            rawPath: "/v1/admin/keys",
            rawHeaders,
          },
          { grants: [grant] },
          { nowMs },
        );
        if (mode === "placeholder") {
          assert.equal(
            denied.action,
            "reject",
            `expected reject for ${mode}/${order}, got ${JSON.stringify(denied)}`,
          );
          assert.equal(denied.status, 403);
          assert.equal(denied.error, "scb_endpoint_denied");
        } else {
          // In inject mode, a denied endpoint must NOT inject the credential!
          assert.equal(denied.action, "forward");
          assert.equal(getHeaderMap(denied.headers).has("authorization"), false);
        }

        const allowed = evaluateScbHttpRequest(
          {
            method: "GET",
            scheme: "https",
            host: "api.example.test",
            sni: "api.example.test",
            rawPath: "/v1/items",
            rawHeaders,
          },
          { grants: [grant] },
          { nowMs },
        );
        assert.equal(allowed.action, "forward");
        assert.equal(
          getHeaderMap(allowed.headers).get("authorization"),
          "Bearer real-secret-overlap",
        );
      }
    }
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

  it("tombstones fail closed over active grants if a placeholder ever appears in both (defense in depth)", () => {
    const ph = "scb_ph_v1_tombstonePrecedence0000001";
    const grant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-tomb-precedence",
      mode: "placeholder",
      expires_at: "2099-01-01T00:00:00Z",
      profile: {
        spec_version: "0.1",
        id: "tomb.api",
        credentials: [
          {
            id: "token",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        token: {
          placeholder: ph,
          secret: { kind: "inline", value: "sk_should_never_substitute" },
        },
      },
    };
    const res = evaluateScbHttpRequest(
      {
        scheme: "https",
        sni: "api.example.test",
        host: "api.example.test",
        method: "GET",
        rawPath: "/v1/test",
        rawHeaders: [["Authorization", `Bearer ${ph}`]],
      },
      {
        grants: [grant],
        tombstones: [
          { grantId: "gr-old", placeholders: [ph], reason: "revoked" },
        ],
      },
      { nowMs: Date.parse("2026-12-20T00:00:00.000Z") },
    );
    assert.equal(res.action, "reject");
    assert.equal(res.status, 403);
    assert.equal(res.error, "scb_grant_revoked");
  });

  it("enforces scb.companion capability gating, duplicate-slot rejection, and §7.2 refresh immutability", () => {
    const ph = "scb_ph_v1_companionEvalTestToken0001";
    const grant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-companion-eval",
      mode: "placeholder",
      expires_at: "2099-01-01T00:00:00Z",
      profile: {
        spec_version: "0.1",
        id: "ai-gateway",
        credentials: [
          {
            id: "token",
            env: ["VERCEL_TOKEN"],
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
          {
            id: "team_header",
            companion: true,
            placements: [{ kind: "header", name: "x-vercel-ai-gateway-team" }],
          },
        ],
        endpoints: [
          {
            host: "ai-gateway.vercel.sh",
            port: 443,
            credentials: ["token", "team_header"],
          },
        ],
      },
      bindings: {
        token: {
          placeholder: ph,
          secret: { kind: "inline", value: "real-vercel-token" },
        },
        team_header: {
          secret: { kind: "inline", value: "team_bound_001" },
        },
      },
    };

    // Without scb.companion capability, matched request fails closed with 403.
    const unsupported = evaluateScbHttpRequest(
      {
        scheme: "https",
        sni: "ai-gateway.vercel.sh",
        host: "ai-gateway.vercel.sh",
        method: "POST",
        rawPath: "/v1/chat/completions",
        rawHeaders: [["Authorization", `Bearer ${ph}`]],
      },
      { grants: [grant] },
      {
        nowMs: Date.parse("2026-12-20T00:00:00.000Z"),
        capabilities: ["scb.core"],
      },
    );
    assert.equal(unsupported.action, "reject");
    assert.equal(unsupported.status, 403);

    // Duplicate guest companion header is rejected with 400 scb_duplicate_slot.
    const dup = evaluateScbHttpRequest(
      {
        scheme: "https",
        sni: "ai-gateway.vercel.sh",
        host: "ai-gateway.vercel.sh",
        method: "POST",
        rawPath: "/v1/chat/completions",
        rawHeaders: [
          ["Authorization", `Bearer ${ph}`],
          ["x-vercel-ai-gateway-team", "team_a"],
          ["x-vercel-ai-gateway-team", "team_b"],
        ],
      },
      { grants: [grant] },
      { nowMs: Date.parse("2026-12-20T00:00:00.000Z") },
    );
    assert.equal(dup.action, "reject");
    assert.equal(dup.status, 400);
    assert.equal(dup.error, "scb_duplicate_slot");

    // Guest `Connection` header nominating a bound companion header is rejected
    // with 400 scb_duplicate_slot so hop-by-hop scrubbing cannot strip it.
    const hopByHopSmuggle = evaluateScbHttpRequest(
      {
        scheme: "https",
        sni: "ai-gateway.vercel.sh",
        host: "ai-gateway.vercel.sh",
        method: "POST",
        rawPath: "/v1/chat/completions",
        rawHeaders: [
          ["Authorization", `Bearer ${ph}`],
          ["Connection", "keep-alive, X-Vercel-AI-Gateway-Team"],
        ],
      },
      { grants: [grant] },
      { nowMs: Date.parse("2026-12-20T00:00:00.000Z") },
    );
    assert.equal(hopByHopSmuggle.action, "reject");
    assert.equal(hopByHopSmuggle.status, 400);
    assert.equal(hopByHopSmuggle.error, "scb_duplicate_slot");

    // §7.2 in-place refresh cannot flip companion status on a credential.
    const flipped = structuredClone(grant);
    flipped.profile.credentials[1]!.companion = false;
    assert.equal(validateScbInPlaceRefresh(grant, flipped).ok, false);

    // §7.2 in-place refresh cannot drop a companion credential from an endpoint
    // while keeping its triggering placeholder credential.
    const droppedCompanion = structuredClone(grant);
    droppedCompanion.profile.endpoints[0]!.credentials = ["token"];
    const dropRes = validateScbInPlaceRefresh(grant, droppedCompanion);
    assert.equal(dropRes.ok, false);
    if (!dropRes.ok) {
      assert.equal(dropRes.error, "scb_grant_conflict");
    }

    // Cross-grant collision between a companion header and a placeholder-substituted
    // header on the same request rejects with 403 scb_grant_conflict (never duplicates).
    const phHeader = "scb_ph_v1_placeholderHeaderConflict01";
    const phHeaderGrant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-ph-header",
      mode: "placeholder",
      expires_at: "2099-01-01T00:00:00Z",
      profile: {
        spec_version: "0.1",
        id: "other-header",
        credentials: [
          {
            id: "hdr",
            placements: [{ kind: "header", name: "x-vercel-ai-gateway-team" }],
          },
        ],
        endpoints: [{ host: "ai-gateway.vercel.sh", port: 443 }],
      },
      bindings: {
        hdr: {
          placeholder: phHeader,
          secret: { kind: "inline", value: "real-hdr-val" },
        },
      },
    };
    const conflictRes = evaluateScbHttpRequest(
      {
        scheme: "https",
        sni: "ai-gateway.vercel.sh",
        host: "ai-gateway.vercel.sh",
        method: "POST",
        rawPath: "/v1/chat/completions",
        rawHeaders: [
          ["Authorization", `Bearer ${ph}`],
          ["x-vercel-ai-gateway-team", phHeader],
        ],
      },
      { grants: [grant, phHeaderGrant] },
      { nowMs: Date.parse("2026-12-20T00:00:00.000Z") },
    );
    assert.equal(conflictRes.action, "reject");
    assert.equal(conflictRes.status, 403);
    assert.equal(conflictRes.error, "scb_grant_conflict");

    // Overlapping disjoint endpoints in one grant: matching cred_a on Endpoint 0
    // must NOT trigger or deny via comp_b declared only on Endpoint 1.
    const phA = "scb_ph_v1_disjointEndpointCredA00001";
    const phB = "scb_ph_v1_disjointEndpointCredB00002";
    const disjointGrant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-disjoint-comp",
      mode: "placeholder",
      expires_at: "2099-01-01T00:00:00Z",
      profile: {
        spec_version: "0.1",
        id: "disjoint-comp",
        credentials: [
          {
            id: "cred_a",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
          {
            id: "cred_b",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
          {
            id: "comp_b",
            companion: true,
            placements: [{ kind: "header", name: "x-tenant-b" }],
          },
        ],
        endpoints: [
          {
            host: "api.example.test",
            port: 443,
            credentials: ["cred_a"],
            rules: [{ action: "allow", methods: ["GET"] }],
          },
          {
            host: "*.example.test",
            port: 443,
            credentials: ["cred_b", "comp_b"],
            rules: [{ action: "allow", methods: ["POST"] }],
          },
        ],
      },
      bindings: {
        cred_a: {
          placeholder: phA,
          secret: { kind: "inline", value: "secret-a" },
        },
        cred_b: {
          placeholder: phB,
          secret: { kind: "inline", value: "secret-b" },
        },
        comp_b: {
          secret: { kind: "inline", value: "tenant-b" },
        },
      },
    };
    const resA = evaluateScbHttpRequest(
      {
        scheme: "https",
        sni: "api.example.test",
        host: "api.example.test",
        method: "GET",
        rawPath: "/v1",
        rawHeaders: [["Authorization", `Bearer ${phA}`]],
      },
      { grants: [disjointGrant] },
      { nowMs: Date.parse("2026-12-20T00:00:00.000Z") },
    );
    assert.equal(resA.action, "forward");
    if (resA.action === "forward") {
      assert.equal(getHeaderMap(resA.headers).get("authorization"), "Bearer secret-a");
      assert.equal(getHeaderMap(resA.headers).has("x-tenant-b"), false);
    }
  });
});

describe("@scb/core §7.2 lifecycle conformance corpus (LFC-01..LFC-09)", () => {
  const corpus = JSON.parse(fs.readFileSync(LIFECYCLE_CASES_PATH, "utf8"));
  const nowMs = Date.parse("2026-12-20T00:00:00.000Z");

  it("loads lifecycle conformance corpus with 9 LFC cases", () => {
    assert.equal(corpus.spec_version, "0.1");
    assert.equal(corpus.cases.length, 9);
  });

  for (const testCase of corpus.cases) {
    it(`${testCase.id}: ${testCase.name}`, () => {
      const initBatch = validateScbGrantBatch(testCase.initial_grants, {
        allowNonExpiring: false,
        requirePlaceholders: true,
      });
      assert.equal(
        initBatch.ok,
        true,
        `${testCase.id}: initial grants failed validation: ${JSON.stringify(initBatch)}`,
      );
      let activeGrants: ScbGrant[] = initBatch.grants;
      const tombstones: ScbSessionTombstone[] = [];

      for (let idx = 0; idx < testCase.steps.length; idx += 1) {
        const step: FixtureStep = testCase.steps[idx];

        if (step.action === "revoke_grant") {
          const target = activeGrants.find((g) => g.grant_id === step.grant_id);
          assert.ok(target, `${testCase.id} step ${idx}: grant ${step.grant_id} not found`);
          tombstones.push({
            grantId: target.grant_id,
            placeholders: Object.values(target.bindings)
              .map((b) => b.placeholder)
              .filter((p): p is string => typeof p === "string"),
            reason: "revoked",
          });
          activeGrants = activeGrants.filter((g) => g.grant_id !== step.grant_id);
          continue;
        }

        if (step.action === "refresh_grant") {
          const validated = validateScbGrant(step.grant, {
            allowNonExpiring: false,
            requirePlaceholders: true,
          });
          assert.equal(validated.ok, true, `${testCase.id} step ${idx}: invalid grant`);
          const existing =
            activeGrants.find((g) => g.grant_id === validated.grant.grant_id) ??
            null;
          const refresh = validateScbInPlaceRefresh(existing, validated.grant, {
            tombstones,
          });
          if (step.expect?.ok) {
            assert.equal(
              refresh.ok,
              true,
              `${testCase.id} step ${idx}: expected refresh ok, got ${JSON.stringify(refresh)}`,
            );
            const candidate = activeGrants.map((g) =>
              g.grant_id === validated.grant.grant_id ? validated.grant : g,
            );
            const batch = validateScbGrantBatch(candidate, {
              allowNonExpiring: false,
              requirePlaceholders: true,
            });
            assert.equal(batch.ok, true);
            activeGrants = batch.grants;
          } else {
            assert.equal(refresh.ok, false, `${testCase.id} step ${idx}: expected refresh failure`);
            assert.equal(refresh.error, step.expect?.error);
          }
          continue;
        }

        if (step.action === "owner_replace_grants") {
          const batch = validateScbGrantBatch(step.grants ?? [], {
            allowNonExpiring: false,
            requirePlaceholders: true,
          });
          assert.equal(batch.ok, true, `${testCase.id} step ${idx}: invalid grant batch`);
          const replace = validateScbOwnerReplace(
            activeGrants,
            batch.grants,
            tombstones,
          );
          if (step.expect?.ok) {
            assert.equal(
              replace.ok,
              true,
              `${testCase.id} step ${idx}: expected owner replace ok, got ${JSON.stringify(replace)}`,
            );
            if (step.expect.retire_grant_ids) {
              assert.deepEqual(
                replace.retireGrantIds,
                step.expect.retire_grant_ids,
              );
            }
            if (step.expect.tombstoned_placeholders) {
              const newly = replace.newlyTombstoned.flatMap(
                (t) => t.placeholders,
              );
              assert.deepEqual(newly, step.expect.tombstoned_placeholders);
            }
            tombstones.push(...replace.newlyTombstoned);
            activeGrants = batch.grants;
          } else {
            assert.equal(
              replace.ok,
              false,
              `${testCase.id} step ${idx}: expected owner replace failure`,
            );
            assert.equal(replace.error, step.expect?.error);
          }
          continue;
        }

        if (step.action === "request") {
          const decision = evaluateScbHttpRequest(
            {
              method: step.method!,
              scheme: step.scheme ?? "https",
              host: step.host!,
              port: step.port,
              sni: step.sni,
              rawPath: step.target!,
              rawHeaders: stepToRawHeaders(step),
            },
            { grants: activeGrants, tombstones },
            { nowMs },
          );
          const expect = step.expect!;
          if (expect.upstream_received === false) {
            assert.equal(decision.action, "reject");
            assert.equal(decision.status, expect.client_status);
            if (expect.error_code) {
              assert.equal(decision.error, expect.error_code);
            }
            if (expect.error_body) {
              assert.deepEqual({ error: decision.error }, expect.error_body);
            }
          } else {
            assert.equal(decision.action, "forward");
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
          }
        }
      }
    });
  }
});
