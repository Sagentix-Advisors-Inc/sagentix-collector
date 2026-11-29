#!/usr/bin/env node
// Lays out the npm package of the collector in collector/build/ (Sagentix, 2026-10-15; used by
// .github/workflows/collector-release.yml). Run from collector/: `node scripts/stage-package.mjs`.
//
// The collector finds its data by the repository layout (src/catalog.ts reads ../../apps/sos-app/src/data/checks/,
// src/v1/rules.ts ../../../apps/sos-app/src/data/fedramp_rules.json, src/payload.ts ../package.json), so the
// package keeps that layout under its root instead of changing those paths:
//
//   build/package.json                       the published manifest (no "private", no dev dependencies)
//   build/collector/package.json             the same file, where src/payload.ts reads the version
//   build/collector/src/**.js                tsc output (tsconfig.build.json)
//   build/apps/sos-app/src/data/checks/      the check catalogues, without control mappings (public-catalogue.mjs)
//   build/apps/sos-app/src/data/fedramp_rules.json
// The OPA policies stay out: Sagentix rules are not published (2026-10-17).
//
// It never publishes. The workflow runs `npm stage publish --provenance` on build/ after its own checks; provenance is on
// in the manifest only for a run from the public mirror (scripts/publish-config.mjs).
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { publishConfig } from "./publish-config.mjs";

const here = dirname(dirname(fileURLToPath(import.meta.url)));   // collector/
const repo = dirname(here);
const out = join(here, "build");
rmSync(out, { recursive: true, force: true });
execFileSync(process.execPath, [join(here, "node_modules/typescript/bin/tsc"), "-p", join(here, "tsconfig.build.json")], { stdio: "inherit" });

const copy = (from, to) => { mkdirSync(dirname(join(out, to)), { recursive: true }); cpSync(join(repo, from), join(out, to), { recursive: true }); };
execFileSync(process.execPath, [join(here, "scripts/public-catalogue.mjs"), join(repo, "apps/sos-app/src/data/checks"), join(out, "apps/sos-app/src/data/checks")], { stdio: "inherit" });
copy("apps/sos-app/src/data/fedramp_rules.json", "apps/sos-app/src/data/fedramp_rules.json");
execFileSync(process.execPath, [join(here, "scripts/public-docs.mjs"), join(here, "README.md"), join(out, "README.md")], { stdio: "inherit" });
copy("collector/THIRD_PARTY_NOTICES.md", "THIRD_PARTY_NOTICES.md");
copy("collector/LICENSE", "LICENSE");
copy("collector/NOTICE", "NOTICE");
// Licensed content (ADR 0007): the package must hold no fingerprint of the CSA pack or its canary; the checker and the
// hash sets stay in the private tree. The public mirror has neither: sync-public-repo.sh ran the same scan over every file
// before the mirror commit, and the package is built only from those files (found on the first mirror release, 0.5.3).
const scanner = join(repo, "apps/sos-app/scripts/licensed_fingerprints.mjs");
if (existsSync(scanner)) execFileSync(process.execPath, [scanner, "scan", out], { stdio: "inherit" });
else if (process.env.PACKAGE_SOURCE_PUBLIC === "true") console.log("licensed fingerprints: scanned by sync-public-repo.sh before the mirror commit");
else throw new Error(`licensed fingerprint scanner missing: ${scanner}`);

const pkg = JSON.parse(readFileSync(join(here, "package.json"), "utf8"));
// The repository runs the .ts files through Node's type stripping, hence its own "node": ">=24". The package is
// compiled JavaScript (tsconfig.build.json, target es2024 syntax only, no newer runtime APIs), so it also runs on the
// LTS lines before 24 (W1-03, 2026-11-24: --help, doctor, keygen and a dry run checked on Node 20.20.2 and 22.23.5 in
// node:<v>-slim). The one exception is `collector agent`, which needs the built-in WebSocket of Node 22 and says so.
const PUBLISHED_ENGINES = { node: ">=20" };
const repoUrl = process.env.PACKAGE_REPOSITORY_URL;   // e.g. https://github.com/<owner>/<repo>; npm provenance checks it
const manifest = {
  name: pkg.name, version: pkg.version, description: pkg.description, type: "module", engines: PUBLISHED_ENGINES,
  license: pkg.license ?? "UNLICENSED",
  bin: { collector: "collector/src/cli.js" },
  files: ["collector/", "apps/", "README.md", "THIRD_PARTY_NOTICES.md", "LICENSE", "NOTICE"],
  dependencies: pkg.dependencies,
  ...(repoUrl ? { repository: { type: "git", url: `git+${repoUrl}.git`, directory: "collector" } } : {}),
  // provenance only from a public repository's Actions run (scripts/publish-config.mjs; npm trusted publishing).
  publishConfig: publishConfig(),
};
writeFileSync(join(out, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`);
writeFileSync(join(out, "collector/package.json"), `${JSON.stringify({ name: pkg.name, version: pkg.version, type: "module" }, null, 2)}\n`);
console.log(`staged ${pkg.name}@${pkg.version} in ${out} (provenance ${manifest.publishConfig.provenance ? "on" : "off"})`);
