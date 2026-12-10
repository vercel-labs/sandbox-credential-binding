import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { lowerScbGrantsToNetworkPolicy } from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFORMANCE_DIR = path.resolve(__dirname, "../../../conformance/v0.1");

const BASE_NOW_MS = Date.parse("2026-12-09T00:00:00.000Z");
const STRATEGIES = ["fail-closed", "match-headers"];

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
    nextExpiryMs: result.nextExpiryMs,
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
 * Unit-level rule-shape model of @vercel/sandbox@5.1.0 first-match-wins
 * evaluation on an exact host entry (not a substitute for live proxy probes).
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

// Expected admission outcomes on @vercel/sandbox@5.1.0 for each of the 21
// conformance vectors across the two strategies ("fail-closed" | "match-headers").
const DEFAULT_PLACEHOLDER_OUTCOME = {
  "fail-closed": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
  "match-headers": { ok: true },
};

const EXPECTED_MATRIX = {
  "SCB-01": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-02": {
    "fail-closed": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
    "match-headers": { ok: false, error: "scb_unsupported", caps: ["scb.core"] },
  },
  "SCB-03": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-04": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-05": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-06": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-07": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-08": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-09": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-10": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-11": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-12": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-13": {
    "fail-closed": { ok: false, error: "scb_invalid_grant", caps: [] },
    "match-headers": { ok: false, error: "scb_invalid_grant", caps: [] },
  },
  "SCB-14": DEFAULT_PLACEHOLDER_OUTCOME,
  "SCB-15": {
    "fail-closed": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.core", "scb.l7_rules"],
    },
    "match-headers": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.core", "scb.l7_rules"],
    },
  },
  // SCB-16 declares deny rules -> always fails closed on v5 NetworkPolicy.
  "SCB-16": {
    "fail-closed": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.core", "scb.l7_rules"],
    },
    "match-headers": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.l7_rules"],
    },
  },
  "SCB-17": {
    "fail-closed": { ok: true },
    "match-headers": { ok: true },
  },
  "SCB-18": {
    "fail-closed": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.core", "scb.basic_username"],
    },
    "match-headers": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.basic_username"],
    },
  },
  "SCB-19": {
    "fail-closed": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.core", "scb.query"],
    },
    "match-headers": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.query"],
    },
  },
  "SCB-20": {
    "fail-closed": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.core", "scb.path_template"],
    },
    "match-headers": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.path_template"],
    },
  },
  "SCB-21": {
    "fail-closed": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.core", "scb.aws_sigv4"],
    },
    "match-headers": {
      ok: false,
      error: "scb_unsupported",
      caps: ["scb.aws_sigv4"],
    },
  },
};

describe("SCB v0.1 conformance suite (SCB-01..SCB-21) on @vercel/sandbox@5.1.0", () => {
  const fixtures = loadAllFixtures();

  it("loads all 21 conformance vectors SCB-01 through SCB-21", () => {
    assert.equal(fixtures.length, 21);
    const ids = fixtures.map((f) => f.fixture.id);
    for (let i = 1; i <= 21; i += 1) {
      const id = `SCB-${String(i).padStart(2, "0")}`;
      assert.ok(ids.includes(id), `missing conformance fixture ${id}`);
    }
  });

  for (const { fixture } of fixtures) {
    describe(`${fixture.id}: ${fixture.name}`, () => {
      const expectedByStrategy = EXPECTED_MATRIX[fixture.id];
      assert.ok(expectedByStrategy, `missing matrix entry for ${fixture.id}`);

      for (const strategy of STRATEGIES) {
        const expected = expectedByStrategy[strategy];
        it(`lowers under strategy=${strategy} without leaking secrets`, () => {
          const grants = materializeFixtureGrants(fixture.grants, BASE_NOW_MS);
          const secrets = extractSecrets(fixture.grants);

          const result = lowerScbGrantsToNetworkPolicy(grants, {
            placeholderStrategy: strategy,
            nowMs: BASE_NOW_MS,
          });

          assertNoSecretLeak(result, secrets, `${fixture.id}/${strategy}`);
          assert.equal(result.ok, expected.ok);
          assert.equal(result.placeholderStrategy, strategy);

          if (!expected.ok) {
            assert.equal(result.ok, false);
            assert.equal(result.error, expected.error);
            assert.deepEqual(result.missing_capabilities, expected.caps);
            assert.ok(result.reasons.length > 0);
          } else {
            assert.equal(result.ok, true);
            assert.equal(result.grants.length, grants.length);
            assert.ok(result.nextExpiryMs !== null && result.nextExpiryMs > BASE_NOW_MS);
            for (const g of result.grants) {
              assert.equal(g.expired, false);
              assert.ok(g.ttlMs !== null && g.ttlMs > 0);
            }

            const byId = new Map(
              result.degradations.map((d) => [d.conformanceId, d]),
            );
            // Universal high-severity lifecycle & residency degradations are always reported.
            assert.equal(byId.get("SCB-08")?.severity, "high");
            assert.equal(byId.get("SCB-09")?.severity, "high");
            assert.equal(byId.get("SCB-10")?.severity, "high");
            assert.equal(byId.get("SCB-7.4")?.severity, "high");
            assert.equal(byId.get("SCB-07")?.severity, "warning");
            assert.equal(byId.get("SCB-07")?.confidentiality, "preserved");

            if (strategy === "match-headers" && fixture.id !== "SCB-17") {
              assert.equal(byId.has("SCB-14"), false);
              assert.equal(byId.has("SCB-11"), false);
              assert.equal(byId.get("SCB-04")?.severity, "warning");
              assert.equal(byId.get("SCB-04")?.confidentiality, "preserved");
              assert.equal(byId.get("SCB-05")?.severity, "warning");
              assert.equal(byId.get("SCB-05")?.confidentiality, "preserved");
            }
          }
        });
      }
    });
  }

  describe("conformance step-level lowering verification", () => {
    const byId = new Map(fixtures.map((f) => [f.fixture.id, f.fixture]));

    it("SCB-01: matches lowercase and title-case bearer and reports scheme_casing_normalized degradation", () => {
      const f = byId.get("SCB-01");
      const grants = materializeFixtureGrants(f.grants, BASE_NOW_MS);
      const res = lowerScbGrantsToNetworkPolicy(grants, {
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assert.equal(res.ok, true);
      // Fixture expects lowercase "bearer real-bearer-secret-01" on step 0,
      // while static transform.headers normalizes to "Bearer ...". Verify both
      // the emitted transform AND the explicit SCB-01 degradation disclosure.
      const scb01Deg = res.degradations.find(
        (d) => d.conformanceId === "SCB-01" && d.code === "scheme_casing_normalized",
      );
      assert.ok(scb01Deg, "SCB-01 scheme normalization must be reported in degradations[]");
      assert.equal(scb01Deg.severity, "warning");
      assert.equal(scb01Deg.confidentiality, "preserved");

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
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assert.equal(res.ok, true);
      const evalRes = evaluateV5Policy(res.networkPolicy, f.steps[0]);
      assert.equal(evalRes.status, 200);
      assert.equal(evalRes.upstreamHeaders["X-API-Key"], "Token real-key-03");
    });

    it("SCB-04 & SCB-05: cross-host and wrong-slot replays never substitute secrets and report warning degradations", () => {
      const f04 = byId.get("SCB-04");
      const res04 = lowerScbGrantsToNetworkPolicy(
        materializeFixtureGrants(f04.grants, BASE_NOW_MS),
        { placeholderStrategy: "match-headers", nowMs: BASE_NOW_MS },
      );
      assert.equal(res04.ok, true);
      const probe04 = evaluateV5Policy(res04.networkPolicy, f04.steps[0]);
      // Secret never substitutes on cross-host replay:
      assert.equal(
        JSON.stringify(probe04).includes(extractSecrets(f04.grants)[0]),
        false,
      );
      assert.ok(
        res04.degradations.some(
          (d) =>
            d.conformanceId === "SCB-04" &&
            d.code === "cross_host_misbound_no_403" &&
            d.severity === "warning" &&
            d.confidentiality === "preserved",
        ),
      );

      const f05 = byId.get("SCB-05");
      const res05 = lowerScbGrantsToNetworkPolicy(
        materializeFixtureGrants(f05.grants, BASE_NOW_MS),
        { placeholderStrategy: "match-headers", nowMs: BASE_NOW_MS },
      );
      assert.equal(res05.ok, true);
      const probe05 = evaluateV5Policy(res05.networkPolicy, f05.steps[0]);
      assert.equal(
        JSON.stringify(probe05).includes(extractSecrets(f05.grants)[0]),
        false,
      );
      assert.ok(
        res05.degradations.some(
          (d) =>
            d.conformanceId === "SCB-05" &&
            d.code === "wrong_slot_misbound_no_403" &&
            d.severity === "warning" &&
            d.confidentiality === "preserved",
        ),
      );
    });

    it("SCB-08: re-lowering after expiry removes secret and emits 403 scb_grant_expired", () => {
      const f = byId.get("SCB-08");
      const grants = materializeFixtureGrants(f.grants, BASE_NOW_MS);
      const secrets = extractSecrets(f.grants);

      const before = lowerScbGrantsToNetworkPolicy(grants, {
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assert.equal(before.ok, true);
      assert.equal(before.grants[0].ttlMs, 60_000);
      assert.equal(before.grants[0].expired, false);
      assert.equal(before.nextExpiryMs, BASE_NOW_MS + 60_000);

      const after = lowerScbGrantsToNetworkPolicy(grants, {
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS + 61_000,
      });
      assert.equal(after.ok, true);
      assert.equal(after.grants[0].expired, true);
      assert.equal(after.grants[0].ttlMs, 0);
      assert.equal(after.nextExpiryMs, null);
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
        { placeholderStrategy: "match-headers", nowMs: BASE_NOW_MS },
      );
      assert.equal(initial.ok, true);
      const r1 = evaluateV5Policy(initial.networkPolicy, f.steps[0]);
      assert.equal(r1.upstreamHeaders.Authorization, "Bearer secret-v1-initial");

      const rotatedGrants = materializeFixtureGrants(f.steps[1].grants, BASE_NOW_MS);
      const rotated = lowerScbGrantsToNetworkPolicy(rotatedGrants, {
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
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assertNoSecretLeak(res, extractSecrets(f.steps[0].grants), "SCB-13 step 2");
      assert.equal(res.ok, false);
      assert.equal(res.error, "scb_unsupported");
      assert.deepEqual(res.missing_capabilities, ["scb.path_template"]);
    });

    it("SCB-14: match-headers preserves same-slot multi-grant dispatch on the same host", () => {
      const f = byId.get("SCB-14");
      const grants = materializeFixtureGrants(f.grants, BASE_NOW_MS);
      const res = lowerScbGrantsToNetworkPolicy(grants, {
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

    it("SCB-16: fails closed on deny rules because v5 path matchers are bypassed by // and %2e%2e", () => {
      const f = byId.get("SCB-16");
      const grants = materializeFixtureGrants(f.grants, BASE_NOW_MS);
      const res = lowerScbGrantsToNetworkPolicy(grants, {
        placeholderStrategy: "match-headers",
        nowMs: BASE_NOW_MS,
      });
      assert.equal(res.ok, false);
      assert.equal(res.error, "scb_unsupported");
      assert.deepEqual(res.missing_capabilities, ["scb.l7_rules"]);
    });

    it("SCB-17: single inject lowers cleanly and overlapping wildcard inject fails with scb_grant_conflict", () => {
      const f = byId.get("SCB-17");
      const initial = lowerScbGrantsToNetworkPolicy(
        materializeFixtureGrants(f.grants, BASE_NOW_MS),
        { placeholderStrategy: "fail-closed", nowMs: BASE_NOW_MS },
      );
      assert.equal(initial.ok, true);
      const r1 = evaluateV5Policy(initial.networkPolicy, f.steps[0]);
      assert.equal(r1.status, 200);
      assert.equal(r1.upstreamHeaders.Authorization, "Bearer injected-secret-17");

      const conflictGrants = materializeFixtureGrants(f.steps[1].grants, BASE_NOW_MS);
      const conflict = lowerScbGrantsToNetworkPolicy(conflictGrants, {
        placeholderStrategy: "fail-closed",
        nowMs: BASE_NOW_MS,
      });
      assertNoSecretLeak(conflict, extractSecrets(f.steps[1].grants), "SCB-17 conflict");
      assert.equal(conflict.ok, false);
      assert.equal(conflict.error, "scb_grant_conflict");
    });
  });
});
