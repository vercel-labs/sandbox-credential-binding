#!/usr/bin/env node
// Builds the unified zero-dependency `sandbox-credential-binding` package from
// the canonical workspace sources (`packages/scb-core/src` and
// `packages/vercel-sandbox-adapter/src`) with zero `@scb/core` external refs.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(pkgDir, "../..");
const coreSrcDir = path.join(repoRoot, "packages/scb-core/src");
const adapterSrcDir = path.join(repoRoot, "packages/vercel-sandbox-adapter/src");
const stageDir = path.join(pkgDir, ".build-src");
const distDir = path.join(pkgDir, "dist");

function findTscBinary() {
  const candidates = [
    path.join(repoRoot, "site/node_modules/.bin/tsc"),
    path.join(pkgDir, "node_modules/.bin/tsc"),
    "tsc",
  ];
  for (const candidate of candidates) {
    if (candidate === "tsc" || fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error("Unable to locate `tsc` binary. Run `pnpm --dir site install` first.");
}

function copyTsTree(srcDir, dstDir, transform) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyTsTree(srcPath, dstPath, transform);
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      const raw = fs.readFileSync(srcPath, "utf8");
      const content = transform ? transform(raw, srcPath, dstPath) : raw;
      fs.writeFileSync(dstPath, content, "utf8");
    }
  }
}

function rewriteCoreSpecifiers(source, _srcPath, dstPath) {
  const relToCore = path
    .relative(path.dirname(dstPath), path.join(stageDir, "core/index.ts"))
    .split(path.sep)
    .join("/");
  const specifier = relToCore.startsWith(".") ? relToCore : `./${relToCore}`;
  return source.replaceAll('from "@scb/core"', `from "${specifier}"`).replaceAll("from '@scb/core'", `from '${specifier}'`);
}

function walkFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

fs.rmSync(stageDir, { recursive: true, force: true });
fs.rmSync(distDir, { recursive: true, force: true });

try {
  copyTsTree(coreSrcDir, path.join(stageDir, "core"));
  copyTsTree(adapterSrcDir, path.join(stageDir, "vercel-sandbox"), rewriteCoreSpecifiers);
  fs.writeFileSync(
    path.join(stageDir, "index.ts"),
    'export * from "./core/index.ts";\n',
    "utf8",
  );

  const tscBin = findTscBinary();
  execFileSync(tscBin, ["-p", path.join(pkgDir, "tsconfig.build.json")], {
    cwd: pkgDir,
    stdio: "inherit",
  });

  const requiredOutputs = [
    "index.js",
    "index.d.ts",
    "vercel-sandbox/index.js",
    "vercel-sandbox/index.d.ts",
    "vercel-sandbox/proxy/index.js",
    "vercel-sandbox/proxy/index.d.ts",
  ];
  for (const rel of requiredOutputs) {
    const full = path.join(distDir, rel);
    if (!fs.existsSync(full)) {
      throw new Error(`Missing expected build output: dist/${rel}`);
    }
  }

  for (const file of walkFiles(distDir)) {
    const text = fs.readFileSync(file, "utf8");
    if (text.includes("@scb/core")) {
      throw new Error(`Forbidden internal "@scb/core" reference emitted in ${path.relative(pkgDir, file)}`);
    }
  }
} finally {
  fs.rmSync(stageDir, { recursive: true, force: true });
}
