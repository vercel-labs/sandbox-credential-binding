import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  compilePathGlobToRe2,
  hostMatchesPattern,
  hostPatternCovers,
  hostsOverlap,
  isValidHostPattern,
  isValidPathGlob,
} from "../src/index.ts";

describe("@scb/core glob and host-pattern utilities", () => {
  it("validates and compiles SCB v0.1 path globs", () => {
    assert.equal(isValidPathGlob("/"), true);
    assert.equal(isValidPathGlob("/v1/**"), true);
    assert.equal(isValidPathGlob("/v1/*/items"), true);
    assert.equal(isValidPathGlob("//"), false);
    assert.equal(isValidPathGlob("v1/items"), false);

    const re = new RegExp(compilePathGlobToRe2("/v1/**"));
    assert.equal(re.test("/v1"), true);
    assert.equal(re.test("/v1/"), true);
    assert.equal(re.test("/v1/a/b"), true);
    assert.equal(re.test("/v10/items"), false);
  });

  it("validates SCB v0.1 host patterns and computes coverage/overlap", () => {
    assert.equal(isValidHostPattern("api.example.test"), true);
    assert.equal(isValidHostPattern("*.example.test"), true);
    assert.equal(isValidHostPattern("API.Example.Test"), false);
    assert.equal(isValidHostPattern("api.example.test."), false);
    assert.equal(isValidHostPattern("*.com"), false);
    assert.equal(isValidHostPattern("*.1.2.3"), false);
    assert.equal(isValidHostPattern("*"), false);

    assert.equal(hostMatchesPattern("api.example.test", "*.example.test"), true);
    assert.equal(hostMatchesPattern("example.test", "*.example.test"), false);
    assert.equal(hostMatchesPattern("..example.test", "*.example.test"), false);
    assert.equal(hostMatchesPattern("a..example.test", "*.example.test"), false);
    assert.equal(hostPatternCovers("*.example.test", "api.example.test"), true);
    assert.equal(hostsOverlap("*.example.test", "api.example.test"), true);
    assert.equal(hostsOverlap("*", "api.example.test"), true);
    assert.equal(hostsOverlap("api.example.test", "*"), true);
    assert.equal(hostsOverlap("*", "*.example.test"), true);
    assert.equal(hostsOverlap("a.example.test", "b.example.test"), false);
  });
});
