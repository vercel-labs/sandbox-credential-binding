import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  lowerScbGrantsToForwardPolicy,
  type ScbCapability,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFORMANCE_DIR = path.resolve(__dirname, "../../../conformance/v0.1");

const BASE_NOW_MS = Date.parse("2026-12-09T00:00:00.000Z");
const FORWARD_URL = "https://scb-proxy.example.com/v1/egress";

type RawGrant = Record<string, unknown> & {
  expires_at_offset_sec?: number;
  expires_at?: string | null;
  bindings?: Record<
    string,
    { secret?: { kind?: string; value?: string; uri?: string } }
  >;
};

type Fixture = {
  id: string;
  name: string;
  grants: RawGrant[];
  steps?: Array<{ grants?: RawGrant[] }>;
};

function loadAllFixtures(): Array<{ file: string; fixture: Fixture }> {
  const files = fs
    .readdirSync(CONFORMANCE_DIR)
    .filter((f) => /^SCB-\d{2}\.json$/.test(f))
    .sort();
  return files.map((file) => {
    const raw = fs.readFileSync(path.join(CONFORMANCE_DIR, file), "utf8");
    return { file, fixture: JSON.parse(raw) as Fixture };
  });
}

function materializeFixtureGrants(
  rawGrants: readonly RawGrant[],
  baseMs = BASE_NOW_MS,
): RawGrant[] {
  return rawGrants.map((g) => {
    const clone = structuredClone(g);
    if (typeof clone.expires_at_offset_sec === "number") {
      const offsetSec = clone.expires_at_offset_sec;
      delete clone.expires_at_offset_sec;
      clone.expires_at = new Date(baseMs + offsetSec * 1000).toISOString();
    }
    return clone;
  });
}

function extractSecrets(rawGrants: readonly RawGrant[]): string[] {
  const secrets: string[] = [];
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

function assertZeroSecretBytes(result: unknown, secrets: readonly string[], label: string): void {
  const serialized = JSON.stringify(result);
  for (const secret of secrets) {
    assert.equal(
      serialized.includes(secret),
      false,
      `${label}: secret byte leaked in secret-free forwardURL compilation result`,
    );
  }
}

type ExpectedOutcome =
  | { ok: true }
  | { ok: false; error: "scb_invalid_grant" | "scb_unsupported" | "scb_grant_conflict"; caps: ScbCapability[] };

const EXPECTED_FORWARD_MATRIX: Record<string, ExpectedOutcome> = {
  "SCB-01": { ok: true },
  "SCB-02": { ok: true },
  "SCB-03": { ok: true },
  "SCB-04": { ok: true },
  "SCB-05": { ok: true },
  "SCB-06": { ok: true },
  "SCB-07": { ok: true },
  "SCB-08": { ok: true },
  "SCB-09": { ok: true },
  "SCB-10": { ok: true },
  "SCB-11": { ok: true },
  "SCB-12": { ok: true },
  "SCB-13": { ok: false, error: "scb_invalid_grant", caps: [] },
  "SCB-14": { ok: true },
  "SCB-15": { ok: true },
  "SCB-16": { ok: true },
  "SCB-17": { ok: true },
  "SCB-18": { ok: true },
  "SCB-19": { ok: true },
  "SCB-20": { ok: false, error: "scb_unsupported", caps: ["scb.path_template"] },
  "SCB-21": { ok: false, error: "scb_unsupported", caps: ["scb.aws_sigv4"] },
  "SCB-22": { ok: true },
};

describe("SCB v0.1 conformance suite (SCB-01..SCB-22) on RFC 0002 forwardURL compiler", () => {
  const fixtures = loadAllFixtures();

  it("loads all 22 conformance vectors SCB-01 through SCB-22", () => {
    assert.equal(fixtures.length, 22);
    const ids = fixtures.map((f) => f.fixture.id);
    for (let i = 1; i <= 22; i += 1) {
      const id = `SCB-${String(i).padStart(2, "0")}`;
      assert.ok(ids.includes(id), `missing conformance fixture ${id}`);
    }
  });

  for (const { fixture } of fixtures) {
    it(`${fixture.id}: ${fixture.name} compiles secret-free with exact admission behavior`, () => {
      const expected = EXPECTED_FORWARD_MATRIX[fixture.id];
      assert.ok(expected, `missing matrix entry for ${fixture.id}`);

      const grants = materializeFixtureGrants(fixture.grants, BASE_NOW_MS);
      const secrets = extractSecrets(fixture.grants);

      const result = lowerScbGrantsToForwardPolicy(grants, {
        forwardURL: FORWARD_URL,
        basePolicy: "allow-all",
        nowMs: BASE_NOW_MS,
      });

      // Zero raw secret bytes anywhere in the entire result (including networkPolicy!).
      assertZeroSecretBytes(result, secrets, fixture.id);
      assert.equal(result.ok, expected.ok);

      if (!expected.ok) {
        assert.equal(result.ok, false);
        assert.equal(result.error, expected.error);
        assert.deepEqual(result.missing_capabilities, expected.caps);
      } else {
        assert.equal(result.ok, true);
        assert.equal(result.grants.length, grants.length);
        assert.ok(result.forwardedHosts.length > 0);
        assert.equal(
          result.degradations.every((d) => d.severity === "warning"),
          true,
        );
      }
    });
  }

  it("SCB-13 step 2 (path_template) fails closed with scb_unsupported and SCB-17 step 2 (overlapping inject) fails with scb_grant_conflict", () => {
    const byId = new Map(fixtures.map((f) => [f.fixture.id, f.fixture]));

    const f13 = byId.get("SCB-13")!;
    const step13Grants = materializeFixtureGrants(f13.steps?.[0]?.grants ?? [], BASE_NOW_MS);
    const res13 = lowerScbGrantsToForwardPolicy(step13Grants, {
      forwardURL: FORWARD_URL,
      nowMs: BASE_NOW_MS,
    });
    assertZeroSecretBytes(res13, extractSecrets(step13Grants), "SCB-13 step 2");
    assert.equal(res13.ok, false);
    assert.equal(res13.error, "scb_unsupported");
    assert.deepEqual(res13.missing_capabilities, ["scb.path_template"]);

    const f17 = byId.get("SCB-17")!;
    const step17Grants = materializeFixtureGrants(f17.steps?.[1]?.grants ?? [], BASE_NOW_MS);
    const res17 = lowerScbGrantsToForwardPolicy(step17Grants, {
      forwardURL: FORWARD_URL,
      nowMs: BASE_NOW_MS,
    });
    assertZeroSecretBytes(res17, extractSecrets(step17Grants), "SCB-17 step 2");
    assert.equal(res17.ok, false);
    assert.equal(res17.error, "scb_grant_conflict");
  });
});
