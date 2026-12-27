import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_PLACEHOLDER_PREFIX,
  SCB_ERROR_CODES,
  canonicalizeGuestFilePath,
  isValidGuestFilePath,
  isValidRfc3339Timestamp,
  mintScbPlaceholder,
  validateScbGrant,
  validateScbGrantBatch,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const SCHEMA_DIR = path.join(REPO_ROOT, "schema/v0.1");
const CONFORMANCE_DIR = path.join(REPO_ROOT, "conformance/v0.1");
const ADMISSION_CASES_PATH = path.join(CONFORMANCE_DIR, "admission/cases.json");
const LIFECYCLE_CASES_PATH = path.join(CONFORMANCE_DIR, "lifecycle/cases.json");

type JsonSchema = {
  $ref?: string;
  const?: unknown;
  enum?: unknown[];
  type?: string | string[];
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  format?: string;
  minimum?: number;
  maximum?: number;
  minItems?: number;
  items?: JsonSchema;
  contains?: JsonSchema;
  required?: string[];
  properties?: Record<string, JsonSchema>;
  patternProperties?: Record<string, JsonSchema>;
  propertyNames?: JsonSchema;
  additionalProperties?: boolean | JsonSchema;
  allOf?: JsonSchema[];
  oneOf?: JsonSchema[];
  not?: JsonSchema;
  if?: JsonSchema;
  then?: JsonSchema;
  else?: JsonSchema;
  [key: string]: unknown;
};

const PROFILE_SCHEMA = JSON.parse(
  fs.readFileSync(path.join(SCHEMA_DIR, "profile.schema.json"), "utf8"),
) as JsonSchema;
const AUTHORING_GRANT_SCHEMA = JSON.parse(
  fs.readFileSync(path.join(SCHEMA_DIR, "authoring-grant.schema.json"), "utf8"),
) as JsonSchema;
const RESOLVED_GRANT_SCHEMA = JSON.parse(
  fs.readFileSync(path.join(SCHEMA_DIR, "resolved-grant.schema.json"), "utf8"),
) as JsonSchema;

const SCHEMAS_BY_FILE: Record<string, JsonSchema> = {
  "profile.schema.json": PROFILE_SCHEMA,
  "authoring-grant.schema.json": AUTHORING_GRANT_SCHEMA,
  "resolved-grant.schema.json": RESOLVED_GRANT_SCHEMA,
};

function resolveJsonPointer(doc: JsonSchema, pointer: string): JsonSchema {
  if (!pointer || pointer === "/") return doc;
  const parts = pointer
    .replace(/^\//, "")
    .split("/")
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  let cur: unknown = doc;
  for (const part of parts) {
    if (cur === null || typeof cur !== "object" || !(part in cur)) {
      throw new Error(`Unresolved JSON pointer #${pointer}`);
    }
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur as JsonSchema;
}

/**
 * Zero-dependency JSON Schema Draft 2020-12 structural evaluator covering every
 * keyword used by schema/v0.1/*.schema.json.
 */
function validateAgainstSchema(
  value: unknown,
  schema: JsonSchema,
  rootSchema: JsonSchema,
): boolean {
  if (schema.$ref) {
    const [filePart, pointerPart] = schema.$ref.split("#");
    const targetRoot = filePart ? SCHEMAS_BY_FILE[filePart] : rootSchema;
    if (!targetRoot) {
      throw new Error(`Unknown schema ref file: ${filePart}`);
    }
    const target = pointerPart
      ? resolveJsonPointer(targetRoot, pointerPart)
      : targetRoot;
    return validateAgainstSchema(value, target, targetRoot);
  }

  if ("const" in schema) {
    if (value !== schema.const) return false;
  }

  if (schema.enum) {
    if (!schema.enum.includes(value)) return false;
  }

  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    const okType = types.some((t) => {
      if (t === "null") return value === null;
      if (t === "array") return Array.isArray(value);
      if (t === "object")
        return typeof value === "object" && value !== null && !Array.isArray(value);
      if (t === "integer") return typeof value === "number" && Number.isInteger(value);
      return typeof value === t;
    });
    if (!okType) return false;
  }

  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) return false;
    if (schema.maxLength !== undefined && value.length > schema.maxLength) return false;
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) return false;
    if (schema.format === "date-time" && !isValidRfc3339Timestamp(value)) return false;
  }

  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) return false;
    if (schema.maximum !== undefined && value > schema.maximum) return false;
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) return false;
    if (schema.items) {
      for (const item of value) {
        if (!validateAgainstSchema(item, schema.items, rootSchema)) return false;
      }
    }
    if (schema.contains) {
      const anyMatch = value.some((item) =>
        validateAgainstSchema(item, schema.contains!, rootSchema),
      );
      if (!anyMatch) return false;
    }
  }

  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    if (schema.required) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(value, reqKey)) return false;
      }
    }

    const props = schema.properties ?? {};
    const patProps: Array<[RegExp, JsonSchema]> = schema.patternProperties
      ? Object.entries(schema.patternProperties).map(([p, s]) => [new RegExp(p), s])
      : [];

    for (const [k, v] of Object.entries(value)) {
      if (schema.propertyNames && !validateAgainstSchema(k, schema.propertyNames, rootSchema)) {
        return false;
      }
      let matched = false;
      const propSchema = Object.prototype.hasOwnProperty.call(props, k)
        ? props[k]
        : undefined;
      if (propSchema !== undefined) {
        matched = true;
        if (!validateAgainstSchema(v, propSchema, rootSchema)) return false;
      }
      for (const [re, subSchema] of patProps) {
        if (re.test(k)) {
          matched = true;
          if (!validateAgainstSchema(v, subSchema, rootSchema)) return false;
        }
      }
      if (!matched && schema.additionalProperties !== undefined) {
        if (schema.additionalProperties === false) return false;
        if (
          typeof schema.additionalProperties === "object" &&
          !validateAgainstSchema(v, schema.additionalProperties, rootSchema)
        ) {
          return false;
        }
      }
    }
  }

  if (schema.allOf) {
    for (const sub of schema.allOf) {
      if (!validateAgainstSchema(value, sub, rootSchema)) return false;
    }
  }

  if (schema.oneOf) {
    let matches = 0;
    for (const sub of schema.oneOf) {
      if (validateAgainstSchema(value, sub, rootSchema)) matches += 1;
    }
    if (matches !== 1) return false;
  }

  if (schema.not) {
    if (validateAgainstSchema(value, schema.not, rootSchema)) return false;
  }

  if (schema.if) {
    if (validateAgainstSchema(value, schema.if, rootSchema)) {
      if (schema.then && !validateAgainstSchema(value, schema.then, rootSchema)) {
        return false;
      }
    } else if (schema.else && !validateAgainstSchema(value, schema.else, rootSchema)) {
      return false;
    }
  }

  return true;
}

describe("SCB v0.1 canonical JSON Schemas and admission conformance corpus", () => {
  const admissionCorpus = JSON.parse(fs.readFileSync(ADMISSION_CASES_PATH, "utf8"));

  it("loads admission conformance corpus with 44 ADM cases", () => {
    assert.equal(admissionCorpus.spec_version, "0.1");
    assert.equal(admissionCorpus.cases.length, 44);
  });

  it("exports canonical SCB_ERROR_CODES including scb_upstream_failed (§8.1)", () => {
    assert.ok(SCB_ERROR_CODES.includes("scb_upstream_failed"));
    assert.equal(
      (SCB_ERROR_CODES as readonly string[]).includes("scb_upstream_error"),
      false,
    );
  });

  for (const testCase of admissionCorpus.cases) {
    it(`${testCase.id}: ${testCase.name}`, () => {
      const schemaMatchesAll = testCase.grants.every((g: unknown) =>
        validateAgainstSchema(g, RESOLVED_GRANT_SCHEMA, RESOLVED_GRANT_SCHEMA),
      );
      assert.equal(
        schemaMatchesAll,
        testCase.expected.schema_valid,
        `${testCase.id}: JSON Schema structural result mismatch`,
      );

      const res = validateScbGrantBatch(testCase.grants, {
        allowNonExpiring: testCase.options?.allow_non_expiring ?? false,
      });

      assert.equal(res.ok, testCase.expected.ok, `${testCase.id}: validator ok mismatch (${JSON.stringify(res)})`);
      if (res.ok) {
        assert.deepEqual(
          res.required_capabilities,
          testCase.expected.required_capabilities,
        );
      } else {
        assert.equal(res.error, testCase.expected.error);
        if (testCase.expected.forbidden_in_diagnostics) {
          const serialized = JSON.stringify(res);
          for (const secret of testCase.expected.forbidden_in_diagnostics) {
            assert.equal(
              serialized.includes(secret),
              false,
              `${testCase.id}: secret substring leaked in diagnostics`,
            );
          }
        }
      }
    });
  }

  it("validates all 22 wire conformance fixtures (SCB-01..SCB-22) against JSON Schemas", () => {
    const baseMs = Date.parse("2026-12-09T00:00:00Z");
    const files = fs
      .readdirSync(CONFORMANCE_DIR)
      .filter((f) => /^SCB-\d{2}\.json$/.test(f))
      .sort();
    assert.equal(files.length, 22);

    for (const file of files) {
      const fixture = JSON.parse(
        fs.readFileSync(path.join(CONFORMANCE_DIR, file), "utf8"),
      );
      for (const rawGrant of fixture.grants ?? []) {
        const grant = structuredClone(rawGrant);
        if ("expires_at_offset_sec" in grant) {
          grant.expires_at = new Date(
            baseMs + grant.expires_at_offset_sec * 1000,
          ).toISOString();
          delete grant.expires_at_offset_sec;
        }
        const hasRef = Object.values(
          (grant.bindings ?? {}) as Record<string, { secret?: { kind?: string } }>,
        ).some((b) => b?.secret?.kind === "ref");
        if (hasRef) {
          assert.equal(
            validateAgainstSchema(grant, AUTHORING_GRANT_SCHEMA, AUTHORING_GRANT_SCHEMA),
            true,
            `${file}: expected authoring-grant.schema.json to accept ref grant`,
          );
          assert.equal(
            validateAgainstSchema(grant, RESOLVED_GRANT_SCHEMA, RESOLVED_GRANT_SCHEMA),
            false,
            `${file}: expected resolved-grant.schema.json to reject ref grant`,
          );
        } else {
          assert.equal(
            validateAgainstSchema(grant, RESOLVED_GRANT_SCHEMA, RESOLVED_GRANT_SCHEMA),
            true,
            `${file}: expected resolved-grant.schema.json to accept fixture grant`,
          );
          assert.equal(
            validateAgainstSchema(grant.profile, PROFILE_SCHEMA, PROFILE_SCHEMA),
            true,
            `${file}: expected profile.schema.json to accept fixture profile`,
          );
        }
      }
    }

    const lifecycleCorpus = JSON.parse(
      fs.readFileSync(LIFECYCLE_CASES_PATH, "utf8"),
    );
    for (const testCase of lifecycleCorpus.cases) {
      const grantsToCheck = [
        ...(testCase.initial_grants ?? []),
        ...(testCase.steps ?? []).flatMap(
          (s: { grant?: unknown; grants?: unknown[] }) =>
            s.grant ? [s.grant] : (s.grants ?? []),
        ),
      ];
      for (const grant of grantsToCheck) {
        assert.equal(
          validateAgainstSchema(grant, RESOLVED_GRANT_SCHEMA, RESOLVED_GRANT_SCHEMA),
          true,
          `${testCase.id}: expected resolved-grant.schema.json to accept lifecycle grant`,
        );
      }
    }
  });

  it("rejects same-profile overlapping endpoints authorizing the same credential on the same port (§4.2.3)", () => {
    const injectOverlap = {
      spec_version: "0.1",
      grant_id: "gr-self-overlap",
      mode: "inject",
      expires_at: "2026-12-10T00:00:00Z",
      profile: {
        spec_version: "0.1",
        id: "multi-ep.api",
        credentials: [
          { id: "token", placements: [{ kind: "authorization", scheme: "bearer" }] },
        ],
        endpoints: [
          { host: "api.example.test", port: 443 },
          { host: "*.example.test", port: 443 },
        ],
      },
      bindings: {
        token: { secret: { kind: "inline", value: "sk_live_same_secret" } },
      },
    };
    const res = validateScbGrantBatch([injectOverlap]);
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_invalid_grant");

    // Wildcard-vs-wildcard overlap on the same port is also rejected.
    const nestedWildcard = {
      ...structuredClone(injectOverlap),
      grant_id: "gr-nested-wild",
      profile: {
        ...structuredClone(injectOverlap.profile),
        endpoints: [
          { host: "*.sub.example.test", port: 443 },
          { host: "*.example.test", port: 443 },
        ],
      },
    };
    const nestedRes = validateScbGrant(nestedWildcard);
    assert.equal(nestedRes.ok, false);
    assert.equal(nestedRes.error, "scb_invalid_grant");

    // Duplicate exact host on same port is rejected even when port is omitted vs explicit 443.
    const dupDefaultPort = {
      ...structuredClone(injectOverlap),
      grant_id: "gr-dup-port",
      profile: {
        ...structuredClone(injectOverlap.profile),
        endpoints: [
          { host: "api.example.test" },
          { host: "api.example.test", port: 443 },
        ],
      },
    };
    const dupRes = validateScbGrant(dupDefaultPort);
    assert.equal(dupRes.ok, false);
    assert.equal(dupRes.error, "scb_invalid_grant");

    // Same host on distinct ports remains valid.
    const distinctPorts = {
      ...structuredClone(injectOverlap),
      grant_id: "gr-distinct-ports",
      profile: {
        ...structuredClone(injectOverlap.profile),
        endpoints: [
          { host: "api.example.test", port: 443 },
          { host: "*.example.test", port: 8443 },
        ],
      },
    };
    assert.equal(validateScbGrant(distinctPorts).ok, true);

    // Malformed non-array endpoint credentials returns scb_invalid_grant instead of throwing.
    for (const badCreds of [null, "token", 42, {}]) {
      const malformedCreds = {
        ...structuredClone(injectOverlap),
        grant_id: "gr-malformed-ep-creds",
        profile: {
          ...structuredClone(injectOverlap.profile),
          endpoints: [
            { host: "api.example.test", port: 443, credentials: badCreds },
          ],
        },
      };
      const malformedRes = validateScbGrant(malformedCreds);
      assert.equal(malformedRes.ok, false);
      assert.equal(malformedRes.error, "scb_invalid_grant");
    }
  });

  it("mintScbPlaceholder generates valid CSPRNG placeholders matching default and custom prefixes", () => {
    const a = mintScbPlaceholder();
    const b = mintScbPlaceholder();
    assert.notEqual(a, b);
    assert.ok(a.startsWith(DEFAULT_PLACEHOLDER_PREFIX));
    assert.ok(a.length >= DEFAULT_PLACEHOLDER_PREFIX.length + 24);

    const custom = mintScbPlaceholder("ghp_scb_");
    assert.ok(custom.startsWith("ghp_scb_"));
    assert.throws(() => mintScbPlaceholder("bad prefix!"));
  });

  it("rejects CRLF/scope injection in aws_sigv4 service, region, and bound secrets", () => {
    const baseAws = {
      spec_version: "0.1",
      grant_id: "gr-aws",
      expires_at: "2099-01-01T00:00:00Z",
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "aws-s3",
        credentials: [
          {
            id: "akid",
            placements: [{ kind: "aws_sigv4", service: "s3\r\nX-Evil: 1", region: "us-east-1" }],
          },
        ],
        endpoints: [{ host: "s3.amazonaws.com", port: 443 }],
      },
      bindings: {
        akid: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "AKIA1234\r\nHost: evil.com" },
        },
      },
    };
    const res = validateScbGrant(baseAws);
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_invalid_grant");
    assert.equal(JSON.stringify(res).includes("AKIA1234"), false);

    // Valid aws_sigv4 with wildcard region still passes.
    baseAws.profile.credentials[0]!.placements[0] = {
      kind: "aws_sigv4",
      service: "s3",
      region: "*",
    };
    baseAws.bindings.akid.secret.value = "AKIAIOSFODNN7EXAMPLE";
    assert.equal(validateScbGrant(baseAws).ok, true);
  });

  it("canonicalizes guest file paths for collision checks and rejects dot/directory paths", () => {
    assert.equal(isValidGuestFilePath("/root/.npmrc"), true);
    assert.equal(isValidGuestFilePath("/root/./.npmrc"), false);
    assert.equal(isValidGuestFilePath("."), false);
    assert.equal(isValidGuestFilePath("/"), false);
    assert.equal(isValidGuestFilePath("/root/"), false);
    assert.equal(canonicalizeGuestFilePath("/root///.npmrc"), "/root/.npmrc");

    const colliding = {
      spec_version: "0.1",
      grant_id: "gr-files",
      expires_at: "2099-01-01T00:00:00Z",
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "files-prof",
        credentials: [
          {
            id: "c1",
            files: [{ path: "/root/.npmrc", content: "{{placeholder}}" }],
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
          {
            id: "c2",
            files: [{ path: "/root///.npmrc", content: "{{placeholder}}" }],
            placements: [{ kind: "header", name: "X-API-Key" }],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        c1: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "sec-1" },
        },
        c2: {
          placeholder: "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb",
          secret: { kind: "inline", value: "sec-2" },
        },
      },
    };
    const res = validateScbGrant(colliding);
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_grant_conflict");
  });

  it("rejects placeholders containing real secrets (same-credential, cross-credential, and cross-grant)", () => {
    const wrapped = {
      spec_version: "0.1",
      grant_id: "gr-wrap",
      expires_at: "2099-01-01T00:00:00Z",
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "wrap",
        credentials: [{ id: "tok", placements: [{ kind: "authorization", scheme: "bearer" }] }],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        tok: {
          placeholder: "scb_ph_v1_sk_live_REAL_SECRET_123456",
          secret: { kind: "inline", value: "sk_live_REAL_SECRET_123456" },
        },
      },
    };
    assert.equal(validateScbGrant(wrapped).ok, false);

    const g1 = {
      ...structuredClone(wrapped),
      grant_id: "gr-1",
      bindings: {
        tok: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "REAL_SECRET_CROSS_GRANT_1234" },
        },
      },
    };
    const g2 = {
      ...structuredClone(wrapped),
      grant_id: "gr-2",
      bindings: {
        tok: {
          placeholder: "scb_ph_v1_REAL_SECRET_CROSS_GRANT_1234",
          secret: { kind: "inline", value: "other-secret-value" },
        },
      },
    };
    const batchRes = validateScbGrantBatch([g1, g2]);
    assert.equal(batchRes.ok, false);
    assert.equal(batchRes.error, "scb_invalid_grant");
    assert.equal(JSON.stringify(batchRes).includes("REAL_SECRET_CROSS_GRANT"), false);

    // Mixed inject/placeholder batch in both orders must also reject secret overlap.
    const gInject = {
      ...structuredClone(wrapped),
      grant_id: "gr-inj-sec",
      mode: "inject",
      bindings: {
        tok: { secret: { kind: "inline", value: "INJECT_SECRET_CROSS_BATCH_999" } },
      },
    };
    const gPhLeakingInject = {
      ...structuredClone(wrapped),
      grant_id: "gr-ph-leak",
      bindings: {
        tok: {
          placeholder: "scb_ph_v1_INJECT_SECRET_CROSS_BATCH_999",
          secret: { kind: "inline", value: "unrelated-secret" },
        },
      },
    };
    assert.equal(validateScbGrantBatch([gInject, gPhLeakingInject]).ok, false);
    assert.equal(validateScbGrantBatch([gPhLeakingInject, gInject]).ok, false);
  });

  it("catches intra-grant inject collisions in validateScbGrant and guards Object.prototype lookup in batch", () => {
    const intraInject = {
      spec_version: "0.1",
      grant_id: "gr-intra-inject",
      mode: "inject",
      expires_at: "2099-01-01T00:00:00Z",
      profile: {
        spec_version: "0.1",
        id: "intra-inject",
        credentials: [
          { id: "c1", placements: [{ kind: "authorization", scheme: "bearer" }] },
          { id: "c2", placements: [{ kind: "authorization", scheme: "token" }] },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        c1: { secret: { kind: "inline", value: "sec-1" } },
        c2: { secret: { kind: "inline", value: "sec-2" } },
      },
    };
    const singleRes = validateScbGrant(intraInject);
    assert.equal(singleRes.ok, false);
    assert.equal(singleRes.error, "scb_grant_conflict");

    const optionalProto = {
      spec_version: "0.1",
      grant_id: "gr-proto",
      expires_at: "2099-01-01T00:00:00Z",
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "proto-prof",
        credentials: [
          { id: "tok", env: ["SHARED"], placements: [{ kind: "authorization", scheme: "bearer" }] },
          {
            id: "toString",
            required: false,
            env: ["SHARED"],
            placements: [{ kind: "header", name: "X-API-Key" }],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        tok: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "sec-1" },
        },
      },
    };
    assert.equal(validateScbGrantBatch([optionalProto]).ok, true);
  });

  it("handles null-prototype placeholder_prefix without throwing and enforces query/path_template bounds", () => {
    const nullProto = {
      spec_version: "0.1",
      grant_id: "gr-nullproto",
      expires_at: "2099-01-01T00:00:00Z",
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "p",
        credentials: [
          {
            id: "tok",
            placeholder_prefix: Object.create(null),
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        tok: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "sec" },
        },
      },
    };
    const res = validateScbGrant(nullProto);
    assert.equal(res.ok, false);
    assert.equal(res.error, "scb_invalid_grant");

    const badQuery = {
      ...structuredClone(nullProto),
      profile: {
        ...structuredClone(nullProto.profile),
        credentials: [
          { id: "tok", placements: [{ kind: "query", param: "a".repeat(129) }] },
        ],
      },
    };
    assert.equal(validateScbGrant(badQuery).ok, false);

    const encodedQuery = {
      ...structuredClone(badQuery),
      profile: {
        ...structuredClone(badQuery.profile),
        credentials: [{ id: "tok", placements: [{ kind: "query", param: "k%26x" }] }],
      },
    };
    assert.equal(validateScbGrant(encodedQuery).ok, false);

    const badPathTemplate = {
      ...structuredClone(badQuery),
      profile: {
        ...structuredClone(badQuery.profile),
        credentials: [
          { id: "tok", placements: [{ kind: "path_template", pattern: "/a/*{credential}*/b" }] },
        ],
      },
    };
    assert.equal(validateScbGrant(badPathTemplate).ok, false);

    const dotPathTemplate = {
      ...structuredClone(badQuery),
      profile: {
        ...structuredClone(badQuery.profile),
        credentials: [
          { id: "tok", placements: [{ kind: "path_template", pattern: "/{credential}/../admin" }] },
        ],
      },
    };
    assert.equal(validateScbGrant(dotPathTemplate).ok, false);
  });

  it("validates scb.companion credentials and rejects invalid companion configurations", () => {
    const validCompanion = {
      spec_version: "0.1",
      grant_id: "gr-comp-ok",
      expires_at: "2099-01-01T00:00:00Z",
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "vercel-gateway",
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
          { host: "api.vercel.com", port: 443, credentials: ["token"] },
          {
            host: "ai-gateway.vercel.sh",
            port: 443,
            credentials: ["token", "team_header"],
          },
        ],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "real-token" },
        },
        team_header: {
          secret: { kind: "inline", value: "team_123" },
        },
      },
    };
    const okRes = validateScbGrant(validCompanion);
    assert.equal(okRes.ok, true);
    if (okRes.ok) {
      assert.deepEqual(okRes.required_capabilities, ["scb.core", "scb.companion"]);
    }

    // Companion with env fails.
    const withEnv = structuredClone(validCompanion);
    (withEnv.profile.credentials[1] as Record<string, unknown>).env = ["TEAM_ID"];
    assert.equal(validateScbGrant(withEnv).ok, false);

    // Companion with placeholder in binding fails.
    const withPh = structuredClone(validCompanion);
    (withPh.bindings.team_header as Record<string, unknown>).placeholder =
      "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb";
    assert.equal(validateScbGrant(withPh).ok, false);

    // Companion with non-header placement fails.
    const withAuth = structuredClone(validCompanion);
    withAuth.profile.credentials[1]!.placements = [
      { kind: "authorization", scheme: "bearer" } as never,
    ];
    assert.equal(validateScbGrant(withAuth).ok, false);

    // Companion alone on an endpoint with no triggering placeholder credential fails.
    const aloneOnEndpoint = structuredClone(validCompanion);
    aloneOnEndpoint.profile.endpoints[1]!.credentials = ["team_header"];
    assert.equal(validateScbGrant(aloneOnEndpoint).ok, false);

    // Companion in mode: "inject" fails.
    const inInject = structuredClone(validCompanion);
    inInject.mode = "inject";
    delete (inInject.bindings.token as Record<string, unknown>).placeholder;
    assert.equal(validateScbGrant(inInject).ok, false);

    // Two companion credentials targeting the same header name on overlapping hosts fail with scb_grant_conflict.
    const dupHeader = structuredClone(validCompanion);
    dupHeader.profile.credentials.push({
      id: "team_header_2",
      companion: true,
      placements: [{ kind: "header", name: "X-Vercel-AI-Gateway-Team" }],
    });
    dupHeader.profile.endpoints[1]!.credentials = [
      "token",
      "team_header",
      "team_header_2",
    ];
    (dupHeader.bindings as Record<string, unknown>).team_header_2 = {
      secret: { kind: "inline", value: "team_456" },
    };
    const dupRes = validateScbGrant(dupHeader);
    assert.equal(dupRes.ok, false);
    if (!dupRes.ok) {
      assert.equal(dupRes.error, "scb_grant_conflict");
    }

    // Companion bound on an endpoint whose only non-companion credential is optional and unbound fails.
    const unboundTrigger = structuredClone(validCompanion);
    (unboundTrigger.profile.credentials[0] as Record<string, unknown>).required = false;
    delete (unboundTrigger.bindings as Record<string, unknown>).token;
    assert.equal(validateScbGrant(unboundTrigger).ok, false);

    // Companion colliding with a placeholder header on an overlapping endpoint of the same grant fails.
    const overlappingPhCollision = {
      spec_version: "0.1",
      grant_id: "gr-overlap-ph-comp",
      expires_at: "2099-01-01T00:00:00Z",
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "overlap-ph-comp",
        credentials: [
          {
            id: "tok",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
          {
            id: "comp",
            companion: true,
            placements: [{ kind: "header", name: "x-tenant" }],
          },
          {
            id: "hdr",
            placements: [{ kind: "header", name: "X-Tenant" }],
          },
        ],
        endpoints: [
          { host: "api.example.test", port: 443, credentials: ["tok", "comp"] },
          { host: "*.example.test", port: 443, credentials: ["hdr"] },
        ],
      },
      bindings: {
        tok: {
          placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          secret: { kind: "inline", value: "real-tok" },
        },
        comp: { secret: { kind: "inline", value: "tenant-comp" } },
        hdr: {
          placeholder: "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb",
          secret: { kind: "inline", value: "real-hdr" },
        },
      },
    };
    const overlapRes = validateScbGrant(overlappingPhCollision);
    assert.equal(overlapRes.ok, false);
    if (!overlapRes.ok) {
      assert.equal(overlapRes.error, "scb_grant_conflict");
    }

    // Non-companion placeholder-mode grant omitting placeholder still fails resolved-grant.schema.json.
    const missingPhNonCompanion = {
      spec_version: "0.1",
      grant_id: "gr-no-ph",
      expires_at: "2099-01-01T00:00:00Z",
      mode: "placeholder",
      profile: {
        spec_version: "0.1",
        id: "no-ph",
        credentials: [
          {
            id: "tok",
            placements: [{ kind: "authorization", scheme: "bearer" }],
          },
        ],
        endpoints: [{ host: "api.example.test", port: 443 }],
      },
      bindings: {
        tok: { secret: { kind: "inline", value: "real-tok" } },
      },
    };
    assert.equal(
      validateAgainstSchema(
        missingPhNonCompanion,
        RESOLVED_GRANT_SCHEMA,
        RESOLVED_GRANT_SCHEMA,
      ),
      false,
    );
  });
});
