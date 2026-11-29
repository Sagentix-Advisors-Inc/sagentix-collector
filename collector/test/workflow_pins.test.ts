// W4-02 (2026-11-26): the collector's workflows pin every action to a commit SHA under a read-only top-level token
// (scripts/check-workflow-pins.mjs), the release signs with cosign and attests SLSA provenance and SBOMs, and the staged
// npm manifest asks for provenance only from the public mirror (scripts/publish-config.mjs). The Ed25519 channel
// signing stays (test/release_post.test.ts).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const pins = await import(new URL("../scripts/check-workflow-pins.mjs", import.meta.url).href as string);
const { publishConfig } = await import(new URL("../scripts/publish-config.mjs", import.meta.url).href as string);
const ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1";

test("workflow pins: every collector workflow passes, the private tree's or the mirror's", () => {
  const files: string[] = pins.defaultWorkflows(ROOT);
  assert.ok(files.length >= 4, `found ${files.join(", ")}`);
  for (const f of files) assert.deepEqual(pins.checkWorkflow(f, readFileSync(f, "utf8")), [], f);
});

test("workflow pins: a tag, a short SHA, a missing comment and an unpinned image are findings", () => {
  assert.equal(pins.checkUses({ ref: "actions/checkout@v7", comment: "" }).length, 2);
  assert.match(pins.checkUses({ ref: "actions/checkout@3d3c42e", comment: "v7.0.1" })[0], /full 40-character/);
  assert.match(pins.checkUses({ ref: `actions/checkout@${SHA}`, comment: "" })[0], /version comment/);
  assert.match(pins.checkUses({ ref: "actions/checkout", comment: "" })[0], /no version/);
  assert.match(pins.checkUses({ ref: "docker://alpine:3", comment: "" })[0], /sha256/);
  assert.deepEqual(pins.checkUses({ ref: `docker://alpine@sha256:${"a".repeat(64)}`, comment: "" }), []);
  assert.deepEqual(pins.checkUses({ ref: "./.github/workflows/collector-qa.yml", comment: "" }), []);
  assert.deepEqual(pins.checkUses({ ref: `github/codeql-action/init@${SHA}`, comment: "v4.38.2" }), []);
});

test("workflow pins: uses: lines are found in list items, quoted, and with comments", () => {
  const wf = `steps:\n  - uses: "actions/checkout@${SHA}" # v7.0.1\n  - name: x\n    uses: ./local\n    # uses: not/this@v1\n`;
  assert.deepEqual(pins.usesLines(wf).map((u: { ref: string; comment: string }) => [u.ref, u.comment]),
    [[`actions/checkout@${SHA}`, "v7.0.1"], ["./local", ""]]);
});

test("workflow pins: the top-level token must be read-only", () => {
  const head = "name: x\non: push\n";
  assert.deepEqual(pins.checkPermissions(`${head}permissions: read-all\njobs: {}\n`), []);
  assert.deepEqual(pins.checkPermissions(`${head}permissions: {}\njobs: {}\n`), []);
  assert.deepEqual(pins.checkPermissions(`${head}permissions:\n  contents: read\n  actions: none\njobs:\n  a:\n    permissions:\n      contents: write\n`), []);
  assert.match(pins.checkPermissions(`${head}jobs: {}\n`)[0], /no top-level permissions/);
  assert.match(pins.checkPermissions(`${head}permissions: write-all\njobs: {}\n`)[0], /not read-only/);
  assert.match(pins.checkPermissions(`${head}permissions:\n  contents: write\njobs: {}\n`)[0], /contents: write/);
});

test("release workflow: cosign signs the image digest and the npm files, Trivy writes a CycloneDX 1.7 SBOM, SLSA v1", () => {
  const wf = read(".github/workflows/collector-release.yml");
  assert.match(wf, /sigstore\/cosign-installer@[0-9a-f]{40} # v\d/);
  assert.match(wf, /cosign sign --yes "\$IMAGE@\$DIGEST"/);
  assert.match(wf, /cosign attest --yes --type cyclonedx --predicate "\$RUNNER_TEMP\/collector-runner\.cdx\.json" "\$IMAGE@\$DIGEST"/);
  assert.match(wf, /cosign sign-blob --yes --bundle "\$f\.sigstore\.json" "\$f"/);
  assert.match(wf, /trivy" image --format cyclonedx --output "\$RUNNER_TEMP\/collector-runner\.cdx\.json"/);
  assert.match(wf, /\[ "\$v" = "1\.7" \]/);
  // actions/attest refuses a CycloneDX file without serialNumber, which --output-reproducible leaves out (2026-11-29).
  assert.match(wf, /jq --arg s "\$serial" '\.serialNumber = \$s'/);
  assert.match(wf, /provenance: mode=max,version=v1/);
  assert.match(wf, /actions\/attest-build-provenance@[0-9a-f]{40} # v4\.2\.2\n\s+with:\n\s+subject-path:/);
  assert.match(wf, /sbom-path: \$\{\{ runner\.temp \}\}\/collector-npm\.cdx\.json/);
  assert.match(wf, /npm stage publish --provenance --access public/);
  assert.match(wf, /PACKAGE_SOURCE_PUBLIC: \$\{\{ github\.event\.repository\.private == false \}\}/);
  // Keyless signing writes the repository's name to Rekor: never from the private tree. Four runner steps carry the guard
  // (build attestation, SBOM attestation, cosign install, cosign sign); the npm job's come from its `mode` step.
  assert.equal((wf.match(/if: inputs\.push_image && github\.event\.repository\.private == false/g) ?? []).length, 4);
  assert.equal((wf.match(/if: steps\.mode\.outputs\.sign == 'true'/g) ?? []).length, 4);
  assert.match(wf, /PRIVATE_REPO" = "false" \]; then\n\s+echo "sign=true"/);
  // The channel manifest keeps its Ed25519 signature.
  assert.match(wf, /node scripts\/post-release-target\.mjs --version/);
});

test("security workflow: actionlint and the pin check run in the gate", () => {
  const wf = read(".github/workflows/collector-security.yml");
  assert.match(wf, /\n  workflows:\n/);
  assert.match(wf, /ACTIONLINT_SHA256: "[0-9a-f]{64}"/);
  assert.match(wf, /node collector\/scripts\/check-workflow-pins\.mjs/);
});

test("publish config: provenance only from a public repository's GitHub Actions run", () => {
  assert.deepEqual(publishConfig({ GITHUB_ACTIONS: "true", PACKAGE_SOURCE_PUBLIC: "true" }), { access: "public", provenance: true });
  assert.equal(publishConfig({ GITHUB_ACTIONS: "true", PACKAGE_SOURCE_PUBLIC: "false" }).provenance, false);
  assert.equal(publishConfig({ PACKAGE_SOURCE_PUBLIC: "true" }).provenance, false);
  assert.equal(publishConfig({}).provenance, false);
  assert.match(read("collector/scripts/stage-package.mjs"), /publishConfig: publishConfig\(\),/);
});
