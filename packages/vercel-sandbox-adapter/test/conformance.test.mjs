import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { lowerScbGrantsToNetworkPolicy } from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFORMANCE_DIR = path.resolve(__dirname, "../../../conformance/v0.1");

const BASE_NOW_MS = Date.parse("2026-12-09T00:00:00.000Z");

const TARGETS = ["vercel-sandbox-v5", "vercel-sandbox-v2", "transform-only"];
const STRATEGIES = ["fail-closed", "match-headers", "ambient"];

function loadAllFixtures() {
  const files = fs
    .readdirSync(CONFORMANCE_DIR)
    .filter((f) => /^SCB-\d{2}\.json$/.test(f))
    .sort();
  return files.map((file) => {
    const raw = fs.readFileSync(path.join(CONFORMANCE_DIR, file), "utf8");
    return { file, fixture: JSON.parse(raw) };
  });
}

function materializeFixtureGrants(rawGrants, baseMs = BASE_NOW_MS) {
  return rawGrants.map((g) => {
    const clone = structuredClone(g);
    if (Object.prototype.hasOwnProperty.call(clone, "expires_at_offset_sec")) {
      const offsetSec = clone.expires_at_offset_sec;
      delete clone.expires_at_offset_sec;
      clone.expires_at = new Date(baseMs + offsetSec * 1000).toISOString();
    }
    return clone;
  });
}

function extractSecrets(rawGrants) {
  const secrets = [];
  for (const grant of rawGrants) {
    if (!grant.bindings || typeof grant.bindings !== "object") continue;
    for (const binding of Object.values(grant.bindings)) {
      if (binding?.secret?.kind === "inline" && typeof binding.secret.value === "string") {
        secrets.push(binding.secret.value);
      }
      if (binding?.secret?.kind === "ref" && typeof binding.secret.uri === "string") {
        secrets.push(binding.secret.uri);
      }
    }
  }
  return secrets;
}

function assertNoSecretLeak(result, secrets, label) {
  if (!result.ok) {
    const serialized = JSON.stringify(result);
    for (const secret of secrets) {
      assert.equal(
        serialized.includes(secret),
        false,
        `${label}: secret leaked in failure result`,
      );
    }
    return;
  }

  const nonPolicy = JSON.stringify({
    degradations: result.degradations,
    timers: result.timers,
    guestEnv: result.guestEnv,
    guestFiles: result.guestFiles,
    grants: result.grants,
  });
  for (const secret of secrets) {
    assert.equal(
      nonPolicy.includes(secret),
      false,
      `${label}: secret leaked outside networkPolicy`,
    );
  }

  // Within networkPolicy, secrets may ONLY appear in transform[].headers values —
  // never in matchers or response bodies/headers.
  if (
    typeof result.networkPolicy === "object" &&
    result.networkPolicy.allow &&
    !Array.isArray(result.networkPolicy.allow)
  ) {
    for (const [host, rules] of Object.entries(result.networkPolicy.allow)) {
      for (const rule of rules) {
        const matchAndResponse = JSON.stringify({
          match: rule.match,
          response: "response" in rule ? rule.response : undefined,
        });
        for (const secret of secrets) {
          assert.equal(
            matchAndResponse.includes(secret),
            false,
            `${label}: secret leaked in match/response rule on host ${host}`,
          );
        }
      }
    }
  }
}

function matchValue(matcher, actual) {
  if (!matcher) return true;
  if (matcher.exact !== undefined) return actual === matcher.exact;
  if (matcher.startsWith !== undefined) return actual.startsWith(matcher.startsWith);
  if (matcher.regex !== undefined) return new RegExp(matcher.regex).test(actual);
  return true;
}

/**
 * Simulates Vercel Sandbox v5 first-match-wins NetworkPolicy rule evaluation
 * on an outbound HTTPS request for behavioral verification in tests.
 */
function evaluateV5Policy(networkPolicy, req) {
  assert.equal(typeof networkPolicy, "object");
  const allow = networkPolicy.allow;
  assert.equal(typeof allow, "object");
  assert.equal(Array.isArray(allow), false);

  const rules = allow[req.host] ?? [];
  const headers = Object.entries(req.headers ?? {});
  const rawPath = req.target.split("?")[0];

  for (const rule of rules) {
    const m = rule.match;
    if (m) {
      if (m.method && !m.method.includes(req.method)) continue;
      if (m.path && !matchValue(m.path, rawPath)) continue;
      if (m.headers) {
        const allHeadersMatch = m.headers.every((hm) =>
          headers.some(
            ([k, v]) => matchValue(hm.key, k) && matchValue(hm.value, v),
          ),
        );
        if (!allHeadersMatch) continue;
      }
    }

    if ("response" in rule) {
      return {
        status: rule.response.statusCode,
        body: rule.response.body ? JSON.parse(rule.response.body) : null,
        upstreamReceived: false,
      };
    }

    if ("transform" in rule) {
      const outHeaders = { ...(req.headers ?? {}) };
      for (const t of rule.transform) {
        for (const [k, v] of Object.entries(t.headers ?? {})) {
          // Overwrite case-insensitively like an HTTP proxy.
          for (const existingKey of Object.keys(outHeaders)) {
            if (existingKey.toLowerCase() === k.toLowerCase()) {
              delete outHeaders[existingKey];
            }
          }
          outHeaders[k] = v;
        }
      }
      return {
        status: 200,
        upstreamReceived: true,
        upstreamHeaders: outHeaders,
      };
    }
  }

  return {
    status: 200,
    upstreamReceived: true,
    upstreamHeaders: { ...(req.headers ?? {}) },
  };
}

// Expected admission outcomes for each of the 21 conformance vectors' initial
// `grants` array across (strategy, target).
const EXPECTED_MATRIX = {
  "SCB-01": {
    "fail-closed": {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "vercel-sandbox-v2": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "transform-only": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
    },
    "match-headers": {
      "vercel-sandbox-v5": { ok: true },
      "vercel-sandbox-v2": { ok: true },
      "transform-only": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
    },
    ambient: {
      "vercel-sandbox-v5": { ok: true },
      "vercel-sandbox-v2": { ok: true },
      "transform-only": { ok: true },
    },
  },
  "SCB-02": {
    "fail-closed": {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "vercel-sandbox-v2": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "transform-only": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
    },
    "match-headers": {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "vercel-sandbox-v2": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "transform-only": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
    },
    ambient: {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "vercel-sandbox-v2": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "transform-only": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
    },
  },
  "SCB-03": null, // same as SCB-01
  "SCB-04": null, // same as SCB-01 (distinct hosts)
  "SCB-05": null, // same as SCB-01
  "SCB-06": null, // same as SCB-01
  "SCB-07": null, // same as SCB-01
  "SCB-08": null, // same as SCB-01
  "SCB-09": null, // same as SCB-01
  "SCB-10": null, // same as SCB-01
  "SCB-11": null, // same as SCB-01
  "SCB-12": null, // same as SCB-01
  "SCB-13": {
    "fail-closed": {
      "vercel-sandbox-v5": { ok: false, error: "scb_invalid_grant", caps: [] },
      "vercel-sandbox-v2": { ok: false, error: "scb_invalid_grant", caps: [] },
      "transform-only": { ok: false, error: "scb_invalid_grant", caps: [] },
    },
    "match-headers": {
      "vercel-sandbox-v5": { ok: false, error: "scb_invalid_grant", caps: [] },
      "vercel-sandbox-v2": { ok: false, error: "scb_invalid_grant", caps: [] },
      "transform-only": { ok: false, error: "scb_invalid_grant", caps: [] },
    },
    ambient: {
      "vercel-sandbox-v5": { ok: false, error: "scb_invalid_grant", caps: [] },
      "vercel-sandbox-v2": { ok: false, error: "scb_invalid_grant", caps: [] },
      "transform-only": { ok: false, error: "scb_invalid_grant", caps: [] },
    },
  },
  "SCB-14": {
    "fail-closed": {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "vercel-sandbox-v2": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "transform-only": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
    },
    "match-headers": {
      "vercel-sandbox-v5": { ok: true },
      "vercel-sandbox-v2": { ok: true },
      "transform-only": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
    },
    ambient: {
      // Two placeholder grants on same host + Authorization slot conflict in ambient mode!
      "vercel-sandbox-v5": { ok: false, error: "scb_grant_conflict", caps: [] },
      "vercel-sandbox-v2": { ok: false, error: "scb_grant_conflict", caps: [] },
      "transform-only": { ok: false, error: "scb_grant_conflict", caps: [] },
    },
  },
  "SCB-15": {
    // authorization_basic_password + deny rules
    "fail-closed": {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
    },
    "match-headers": {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
    },
    ambient: {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
    },
  },
  "SCB-16": {
    // bearer + allow /v1/** + deny /admin/**
    "fail-closed": {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
    },
    "match-headers": {
      "vercel-sandbox-v5": { ok: true },
      "vercel-sandbox-v2": { ok: false, error: "scb_unsupported", caps: ["scb.l7_rules"] },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.l7_rules"],
      },
    },
    ambient: {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.l7_rules"] },
      "vercel-sandbox-v2": { ok: false, error: "scb_unsupported", caps: ["scb.l7_rules"] },
      "transform-only": { ok: false, error: "scb_unsupported", caps: ["scb.l7_rules"] },
    },
  },
  "SCB-17": {
    // Initial grant is single mode: "inject" bearer -> succeeds in ALL strategies & targets!
    "fail-closed": {
      "vercel-sandbox-v5": { ok: true },
      "vercel-sandbox-v2": { ok: true },
      "transform-only": { ok: true },
    },
    "match-headers": {
      "vercel-sandbox-v5": { ok: true },
      "vercel-sandbox-v2": { ok: true },
      "transform-only": { ok: true },
    },
    ambient: {
      "vercel-sandbox-v5": { ok: true },
      "vercel-sandbox-v2": { ok: true },
      "transform-only": { ok: true },
    },
  },
  "SCB-18": {
    "fail-closed": {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.basic_username"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.basic_username"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.basic_username"],
      },
    },
    "match-headers": {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.basic_username"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.basic_username"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.basic_username"],
      },
    },
    ambient: {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.basic_username"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.basic_username"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.basic_username"],
      },
    },
  },
  "SCB-19": {
    "fail-closed": {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.query"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.query"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.query"],
      },
    },
    "match-headers": {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.query"] },
      "vercel-sandbox-v2": { ok: false, error: "scb_unsupported", caps: ["scb.query"] },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.query"],
      },
    },
    ambient: {
      "vercel-sandbox-v5": { ok: false, error: "scb_unsupported", caps: ["scb.query"] },
      "vercel-sandbox-v2": { ok: false, error: "scb_unsupported", caps: ["scb.query"] },
      "transform-only": { ok: false, error: "scb_unsupported", caps: ["scb.query"] },
    },
  },
  "SCB-20": {
    "fail-closed": {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.path_template"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.path_template"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.path_template"],
      },
    },
    "match-headers": {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.path_template"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.path_template"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.path_template"],
      },
    },
    ambient: {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.path_template"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.path_template"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.path_template"],
      },
    },
  },
  "SCB-21": {
    "fail-closed": {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.aws_sigv4"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.aws_sigv4"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.aws_sigv4"],
      },
    },
    "match-headers": {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.aws_sigv4"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.aws_sigv4"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.core", "scb.aws_sigv4"],
      },
    },
    ambient: {
      "vercel-sandbox-v5": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.aws_sigv4"],
      },
      "vercel-sandbox-v2": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.aws_sigv4"],
      },
      "transform-only": {
        ok: false,
        error: "scb_unsupported",
        caps: ["scb.aws_sigv4"],
      },
    },
  },
};

function getExpected(id, strategy, target) {
  const entry = EXPECTED_MATRIX[id] ?? EXPECTED_MATRIX["SCB-01"];
  return entry[strategy][target];
}

describe("SCB v0.1 conformance suite (SCB-01..SCB-21)", () => {
  const fixtures = loadAllFixtures();

  it("loads all 21 conformance vectors SCB-01 through SCB-21", () => {
    assert.equal(fixtures.length, 21);
    assert.equal(fixtures[0].fixture.id, "SCB-01");
    assert.equal(fixtures[20].fixture.id, "SCB-21");
  });

  for (const { fixture } of fixtures) {
    describe(`${fixture.id}: ${fixture.name}`, () => {
      const grants = materializeFixtureGrants(fixture.grants, BASE_NOW_MS);
      const secrets = extractSecrets(fixture.grants);

      for (const strategy of STRATEGIES) {
        for (const target of TARGETS) {
          it(`lowers under strategy=${strategy}, target=${target} without leaking secrets`, () => {
            const expected = getExpected(fixture.id, strategy, target);
            const result = lowerScbGrantsToNetworkPolicy(grants, {
              target,
              placeholderStrategy: strategy,
              nowMs: BASE_NOW_MS,
            });

            assertNoSecretLeak(result, secrets, `${fixture.id}/${strategy}/${target}`);
            assert.equal(result.ok, expected.ok);
            assert.equal(result.target, target);
            assert.equal(result.placeholderStrategy, strategy);

            if (!expected.ok) {
              assert.equal(result.ok, false);
              assert.equal(result.error, expected.error);
              assert.deepEqual(result.missing_capabilities, expected.caps);
              assert.ok(result.reasons.length > 0);
            } else {
              assert.equal(result.ok, true);
              assert.equal(result.timers.length, grants.length);
              for (const timer of result.timers) {
                assert.equal(timer.expired, false);
                assert.ok(timer.ttlMs > 0);
              }
              const degradedIds = new Set(
                result.degradations.map((d) => d.conformanceId),
              );
              // Lifecycle & SNI degradations are always reported when lowered.
              assert.ok(degradedIds.has("SCB-07"));
              assert.ok(degradedIds.has("SCB-08"));
              assert.ok(degradedIds.has("SCB-09"));
              assert.ok(degradedIds.has("SCB-10"));

              if (strategy === "ambient" && fixture.id !== "SCB-17") {
                assert.ok(degradedIds.has("SCB-14"));
                assert.ok(degradedIds.has("SCB-15"));
              }
              if (strategy === "match-headers" && fixture.id !== "SCB-17") {
                assert.equal(degradedIds.has("SCB-14"), false);
                assert.equal(degradedIds.has("SCB-11"), false);
              }
              if (fixture.id === "SCB-16") {
                assert.ok(degradedIds.has("SCB-16"));
              }
            }
          });
        }
      }
    });
  }

  describe("conformance step-level lowering verification", () => {
    const byId = new Map(fixtures.map((f) => [f.fixture.id, f.fixture]));

    it("SCB-01: match-headers matches both lowercase and title-case bearer scheme", () => {
      const f = byId.get("SCB-01");
      const grants = materializeFixtureGrants(f.grants, BASE_NOW_MS);
      const res = lowerScbGrantsToNetworkPolicy(grants, {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assert.equal(res.ok, true);
      for (const step of f.steps) {
        const evalRes = evaluateV5Policy(res.networkPolicy, step);
        assert.equal(evalRes.status, 200);
        assert.equal(
          evalRes.upstreamHeaders.Authorization,
          "Bearer real-bearer-secret-01",
        );
      }
    });

    it("SCB-03: match-headers matches case-insensitive X-API-Key with prefix", () => {
      const f = byId.get("SCB-03");
      const grants = materializeFixtureGrants(f.grants, BASE_NOW_MS);
      const res = lowerScbGrantsToNetworkPolicy(grants, {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assert.equal(res.ok, true);
      const evalRes = evaluateV5Policy(res.networkPolicy, f.steps[0]);
      assert.equal(evalRes.status, 200);
      assert.equal(evalRes.upstreamHeaders["X-API-Key"], "Token real-key-03");
    });

    it("SCB-04 & SCB-05: emitMisboundDenyRules on v5 blocks cross-host and wrong-slot probes on bound hosts", () => {
      const f04 = byId.get("SCB-04");
      const res04 = lowerScbGrantsToNetworkPolicy(
        materializeFixtureGrants(f04.grants, BASE_NOW_MS),
        {
          target: "vercel-sandbox-v5",
          placeholderStrategy: "match-headers",
          emitMisboundDenyRules: true,
          nowMs: BASE_NOW_MS,
        },
      );
      assert.equal(res04.ok, true);
      const probe04 = evaluateV5Policy(res04.networkPolicy, f04.steps[0]);
      assert.equal(probe04.status, 403);
      assert.deepEqual(probe04.body, { error: "scb_placeholder_misbound" });
      assert.ok(
        res04.degradations.some(
          (d) => d.conformanceId === "SCB-04" && d.code === "cross_host_misbound_partial",
        ),
      );

      const f05 = byId.get("SCB-05");
      const res05 = lowerScbGrantsToNetworkPolicy(
        materializeFixtureGrants(f05.grants, BASE_NOW_MS),
        {
          target: "vercel-sandbox-v5",
          placeholderStrategy: "match-headers",
          emitMisboundDenyRules: true,
          nowMs: BASE_NOW_MS,
        },
      );
      assert.equal(res05.ok, true);
      const probe05 = evaluateV5Policy(res05.networkPolicy, f05.steps[0]);
      assert.equal(probe05.status, 403);
      assert.deepEqual(probe05.body, { error: "scb_placeholder_misbound" });
      assert.ok(
        res05.degradations.some(
          (d) => d.conformanceId === "SCB-05" && d.code === "wrong_slot_misbound_partial",
        ),
      );
    });

    it("SCB-08: re-lowering after timer expiry removes secret and emits 403 scb_grant_expired on v5", () => {
      const f = byId.get("SCB-08");
      const grants = materializeFixtureGrants(f.grants, BASE_NOW_MS);
      const secrets = extractSecrets(f.grants);

      const before = lowerScbGrantsToNetworkPolicy(grants, {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assert.equal(before.ok, true);
      assert.equal(before.timers[0].ttlMs, 60_000);
      assert.equal(before.timers[0].expired, false);

      const after = lowerScbGrantsToNetworkPolicy(grants, {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS + 61_000,
      });
      assert.equal(after.ok, true);
      assert.equal(after.timers[0].expired, true);
      assert.equal(after.timers[0].ttlMs, 0);
      // Expired secret MUST NOT exist anywhere, even inside networkPolicy!
      const serialized = JSON.stringify(after);
      for (const secret of secrets) {
        assert.equal(serialized.includes(secret), false);
      }
      const postExpiryEval = evaluateV5Policy(after.networkPolicy, f.steps[2]);
      assert.equal(postExpiryEval.status, 403);
      assert.deepEqual(postExpiryEval.body, { error: "scb_grant_expired" });
    });

    it("SCB-10: re-lowering rotated grant updates secret while preserving placeholder matcher", () => {
      const f = byId.get("SCB-10");
      const initial = lowerScbGrantsToNetworkPolicy(
        materializeFixtureGrants(f.grants, BASE_NOW_MS),
        {
          target: "vercel-sandbox-v5",
          placeholderStrategy: "match-headers",
          nowMs: BASE_NOW_MS,
        },
      );
      assert.equal(initial.ok, true);
      const r1 = evaluateV5Policy(initial.networkPolicy, f.steps[0]);
      assert.equal(r1.upstreamHeaders.Authorization, "Bearer secret-v1-initial");

      const rotatedGrants = materializeFixtureGrants(f.steps[1].grants, BASE_NOW_MS);
      const rotated = lowerScbGrantsToNetworkPolicy(rotatedGrants, {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS + 120_000,
      });
      assert.equal(rotated.ok, true);
      assertNoSecretLeak(rotated, extractSecrets(f.steps[1].grants), "SCB-10 rotated");
      const r2 = evaluateV5Policy(rotated.networkPolicy, f.steps[3]);
      assert.equal(r2.upstreamHeaders.Authorization, "Bearer secret-v2-rotated");
    });

    it("SCB-13: second step (path_template) fails closed with scb_unsupported and scb.path_template", () => {
      const f = byId.get("SCB-13");
      const stepGrants = materializeFixtureGrants(f.steps[0].grants, BASE_NOW_MS);
      const res = lowerScbGrantsToNetworkPolicy(stepGrants, {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assertNoSecretLeak(res, extractSecrets(f.steps[0].grants), "SCB-13 step 2");
      assert.equal(res.ok, false);
      assert.equal(res.error, "scb_unsupported");
      assert.deepEqual(res.missing_capabilities, ["scb.path_template"]);
    });

    it("SCB-14: match-headers preserves multi-grant dispatch on the same host", () => {
      const f = byId.get("SCB-14");
      const grants = materializeFixtureGrants(f.grants, BASE_NOW_MS);
      const res = lowerScbGrantsToNetworkPolicy(grants, {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assert.equal(res.ok, true);
      const r1 = evaluateV5Policy(res.networkPolicy, f.steps[0]);
      const r2 = evaluateV5Policy(res.networkPolicy, f.steps[1]);
      assert.equal(
        r1.upstreamHeaders.Authorization,
        "Bearer sk_test_real_account_1",
      );
      assert.equal(
        r2.upstreamHeaders.Authorization,
        "Bearer sk_test_real_account_2",
      );
    });

    it("SCB-16: v5 match-headers emits leading deny 403, allow transform, trailing catch-all 403, preserves unauthenticated passthrough, and flags SCB-16 degradation", () => {
      const f = byId.get("SCB-16");
      const grants = materializeFixtureGrants(f.grants, BASE_NOW_MS);
      const res = lowerScbGrantsToNetworkPolicy(grants, {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assert.equal(res.ok, true);
      const rules = res.networkPolicy.allow["api.example.test"];
      assert.equal(rules.length, 3);
      // Rule 0: leading deny (/admin/**) -> 403 scb_endpoint_denied
      assert.equal(rules[0].response.statusCode, 403);
      assert.equal(rules[0].response.body, '{"error":"scb_endpoint_denied"}');
      assert.equal(rules[0].match.path.regex, "^/admin(?:/.*)?$");
      // Rule 1: allow (/v1/**) -> transform
      assert.equal(rules[1].match.path.regex, "^/v1(?:/.*)?$");
      assert.equal(
        rules[1].transform[0].headers.Authorization,
        "Bearer secret-canon-16",
      );
      // Rule 2: trailing catch-all placeholder -> 403 scb_endpoint_denied
      assert.equal(rules[2].response.statusCode, 403);
      assert.equal(rules[2].response.body, '{"error":"scb_endpoint_denied"}');
      assert.equal(rules[2].match.path, undefined);

      // Allowed request succeeds:
      const okReq = evaluateV5Policy(res.networkPolicy, {
        host: "api.example.test",
        method: "GET",
        target: "/v1/items",
        headers: { Authorization: "Bearer scb_ph_v1_oooooooooooooooooooooo" },
      });
      assert.equal(okReq.status, 200);
      assert.equal(okReq.upstreamHeaders.Authorization, "Bearer secret-canon-16");

      // Denied request returns 403 scb_endpoint_denied:
      const deniedReq = evaluateV5Policy(res.networkPolicy, {
        host: "api.example.test",
        method: "GET",
        target: "/admin/users",
        headers: { Authorization: "Bearer scb_ph_v1_oooooooooooooooooooooo" },
      });
      assert.equal(deniedReq.status, 403);
      assert.deepEqual(deniedReq.body, { error: "scb_endpoint_denied" });

      // Unlisted path with placeholder hits trailing catch-all 403:
      const unlistedReq = evaluateV5Policy(res.networkPolicy, {
        host: "api.example.test",
        method: "POST",
        target: "/v1/items",
        headers: { Authorization: "Bearer scb_ph_v1_oooooooooooooooooooooo" },
      });
      assert.equal(unlistedReq.status, 403);
      assert.deepEqual(unlistedReq.body, { error: "scb_endpoint_denied" });

      // Unauthenticated request to /admin/users passes through untouched (SCB-15 orthogonality):
      const unauthReq = evaluateV5Policy(res.networkPolicy, {
        host: "api.example.test",
        method: "GET",
        target: "/admin/users",
        headers: {},
      });
      assert.equal(unauthReq.status, 200);
      assert.equal(unauthReq.upstreamHeaders.Authorization, undefined);

      // Degradation explicitly warns about raw-path matching (SCB-16):
      assert.ok(
        res.degradations.some(
          (d) =>
            d.conformanceId === "SCB-16" &&
            d.code === "raw_path_no_canonicalization",
        ),
      );
    });

    it("SCB-17: single inject lowers cleanly and overlapping wildcard inject fails with scb_grant_conflict", () => {
      const f = byId.get("SCB-17");
      const initial = lowerScbGrantsToNetworkPolicy(
        materializeFixtureGrants(f.grants, BASE_NOW_MS),
        {
          target: "vercel-sandbox-v5",
          placeholderStrategy: "fail-closed",
          nowMs: BASE_NOW_MS,
        },
      );
      assert.equal(initial.ok, true);
      const r1 = evaluateV5Policy(initial.networkPolicy, f.steps[0]);
      assert.equal(r1.status, 200);
      assert.equal(r1.upstreamHeaders.Authorization, "Bearer injected-secret-17");

      const conflictGrants = materializeFixtureGrants(f.steps[1].grants, BASE_NOW_MS);
      const conflict = lowerScbGrantsToNetworkPolicy(conflictGrants, {
        target: "vercel-sandbox-v5",
        placeholderStrategy: "fail-closed",
        nowMs: BASE_NOW_MS,
      });
      assertNoSecretLeak(conflict, extractSecrets(f.steps[1].grants), "SCB-17 conflict");
      assert.equal(conflict.ok, false);
      assert.equal(conflict.error, "scb_grant_conflict");
    });
  });
});
