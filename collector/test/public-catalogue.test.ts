// scripts/public-catalogue.mjs: what reaches the public mirror, the npm package and the runner image. It drops
// Sagentix's control mappings and keeps every field the collector itself reads. On 2026-10-21 it dropped retiredIn,
// so a mirror's collector would have scored ScubaGear 2.0.0 reports on 50 policies CISA retired; this holds both.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const catalogues = join(here, "../../apps/sos-app/src/data/checks");

test("public catalogue: no control mappings, and the retirement facts scuba.ts reads are kept", () => {
  const out = mkdtempSync(join(tmpdir(), "public-catalogue-"));
  try {
    execFileSync(process.execPath, [join(here, "../scripts/public-catalogue.mjs"), catalogues, out], { stdio: "pipe" });
    for (const f of readdirSync(out)) {
      const text = readFileSync(join(out, f), "utf8");
      assert.doesNotMatch(text, /"(hub|ksis|coverage|hubBasis|ksiBasis)":/, f);
    }
    const scuba = JSON.parse(readFileSync(join(out, "scubagear.json"), "utf8"));
    const exo = scuba.checks.find((c: { id: string }) => c.id === "scubagear.ms.exo.11.2v1");
    assert.equal(exo.retiredIn, "2.0.0");
    assert.equal(exo.replacedBy, "MS.SECURITYSUITE.2.4v1");
    assert.ok(exo.removed);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test("public catalogue: a mapping nested inside a kept field fails the run and leaves no file behind", () => {
  const dir = mkdtempSync(join(tmpdir(), "public-catalogue-leak-"));
  try {
    const from = join(dir, "in"), to = join(dir, "out");
    mkdirSync(from);
    writeFileSync(join(from, "leaky.json"), JSON.stringify({ source: "x", checks: [{ id: "x.one", title: "One", severity: { hub: ["ac-2"] } }] }));
    writeFileSync(join(from, "clean.json"), JSON.stringify({ source: "y", checks: [{ id: "y.one", title: "One", hub: ["ac-2"], hubBasis: "why" }] }));
    let code = 0, stderr = "";
    try { execFileSync(process.execPath, [join(here, "../scripts/public-catalogue.mjs"), from, to], { stdio: "pipe" }); }
    catch (e) { code = (e as { status: number }).status; stderr = String((e as { stderr: Buffer }).stderr); }
    assert.equal(code, 1);
    assert.match(stderr, /refusing: .*leaky\.json/);
    assert.ok(!existsSync(join(to, "leaky.json")), "the leaking file is removed");
    assert.doesNotMatch(readFileSync(join(to, "clean.json"), "utf8"), /hub/, "top-level mapping keys are dropped as before");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// W4-03 (2026-11-26): sync-public-repo.sh copies an allowlist. The dry run writes the mirror's content into an empty
// directory without the security gate; this reads what it wrote. It needs the private tree (collector/public-repo, the
// full catalogues), so the mirror's own copy of this test skips.
const repo = join(here, "../..");
const ALLOWED_TOP = new Set(["src", "deploy", "test", "runner", "scripts", "security", ".gitignore", "package.json", "package-lock.json",
  "collector.config.schema.json", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "README.md", "RELEASING.md", "tsconfig.json", "tsconfig.build.json"]);
const walk = (d: string): string[] => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : [join(d, f)]));

test("sync-public-repo.sh --dry-run: allowlisted files only, no mapping keys, no iac/ paths, no policies", (t) => {
  if (!existsSync(join(repo, "collector/public-repo"))) return t.skip("not the private tree");
  const out = mkdtempSync(join(tmpdir(), "mirror-dry-"));
  // A private folder the allowlist does not name must not reach the mirror, whatever it is called.
  const canary = join(here, "../zz-private-canary");
  mkdirSync(canary, { recursive: true });
  writeFileSync(join(canary, "secret.json"), '{"hubBasis": "canary"}');
  try {
    const log = execFileSync("bash", [join(here, "../scripts/sync-public-repo.sh"), "--dry-run", out], { cwd: repo, stdio: "pipe" }).toString();
    assert.match(log, /mirror content checked: allowlist only/);
    for (const top of readdirSync(join(out, "collector"))) assert.ok(ALLOWED_TOP.has(top), `collector/${top} is not on the allowlist`);
    assert.deepEqual(readdirSync(join(out, "collector/security")), ["accepted-findings.json"]);
    for (const gone of ["iac", "collector/docs", "collector/opa-policies", "collector/public-repo", "collector/zz-private-canary"]) assert.ok(!existsSync(join(out, gone)), gone);
    for (const f of readdirSync(join(out, "apps/sos-app/src/data/checks"))) {
      assert.doesNotMatch(readFileSync(join(out, "apps/sos-app/src/data/checks", f), "utf8"), /"(hub|ksis|coverage|hubBasis|ksiBasis)":/, f);
    }
    const gate = /(sync-public-repo\.sh|public-catalogue\.mjs|public-docs\.mjs|public-catalogue\.test\.ts)$/;
    for (const f of walk(out).filter((p) => !gate.test(p))) {
      const text = readFileSync(f, "utf8");
      assert.doesNotMatch(text, /hubBasis|ksiBasis|iac\/polic/, f);
      if (!f.endsWith(".md")) assert.doesNotMatch(text, /(^|[^A-Za-z0-9_.-])iac\//m, f);
    }
    assert.equal(readFileSync(join(out, "collector/src/sources/cloudflare/opa.ts"), "utf8").includes("../iac"), false);
  } finally {
    rmSync(canary, { recursive: true, force: true });
    rmSync(out, { recursive: true, force: true });
  }
});

// ADR 0007 (apps/sos-app/docs/adr/0007-licensed-content-gate.md): a CSA questionnaire or matrix name in a kept field fails
// the run, while FedRAMP 20x's own "CCM" family (Collaborative Continuous Monitoring) passes.
test("public catalogue: a CSA CCM or CAIQ name fails the run; FedRAMP's CCM family does not", () => {
  const dir = mkdtempSync(join(tmpdir(), "public-catalogue-csa-"));
  try {
    const run = (title: string) => {
      const from = join(dir, `in-${title.length}`), to = join(dir, `out-${title.length}`);
      mkdirSync(from);
      writeFileSync(join(from, "x.json"), JSON.stringify({ source: "x", checks: [{ id: "x.one", title }] }));
      try { execFileSync(process.execPath, [join(here, "../scripts/public-catalogue.mjs"), from, to], { stdio: "pipe" }); return 0; }
      catch (e) { return (e as { status: number }).status; }
    };
    assert.equal(run("Answers the CAIQ question on key rotation"), 1);
    assert.equal(run("Mapped to the Cloud Controls Matrix"), 1);
    assert.equal(run("CCM-OCR-AVL: ongoing reports are available"), 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
