#!/usr/bin/env node
// Checks the collector's GitHub Actions workflows for two supply-chain rules (W4-02, 2026-11-26):
//
//   1. every `uses:` names a full 40-character commit SHA followed by a version comment (`@<sha> # v1.2.3`); a local
//      reusable workflow (`./...`) passes, and a `docker://` image must carry an `@sha256:` digest. GitHub: "Pin
//      actions to a full-length commit SHA", since a tag can be moved [GitHub Docs, "Secure use reference", fetched
//      2026-11-26: https://docs.github.com/en/actions/reference/security/secure-use].
//   2. the workflow's top-level `permissions:` is read-only: `read-all`, `{}`, or a map whose values are only `read` or
//      `none`. Jobs raise their own scopes [GitHub Docs, "Workflow syntax", permissions, fetched 2026-11-26:
//      https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions].
//
// Usage, from the repository root or collector/:
//   node collector/scripts/check-workflow-pins.mjs [--remote] <workflow.yml>...
// With no file it checks the collector's workflows it can find (the private tree or the public mirror). `--remote` also
// asks GitHub (`gh api`, read-only) that each SHA is the commit its version comment's tag points at. Exit 1 on a finding.
import { existsSync, readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SHA = /^[0-9a-f]{40}$/;

/** The `uses:` lines of a workflow: { line, ref, comment }. Comments and block scalars are not parsed as YAML. */
export function usesLines(text) {
  const out = [];
  text.split("\n").forEach((raw, i) => {
    const m = raw.match(/^\s*(?:-\s+)?uses:\s*["']?([^\s"'#]+)["']?\s*(?:#\s*(.*))?$/);
    if (m) out.push({ line: i + 1, ref: m[1], comment: (m[2] ?? "").trim() });
  });
  return out;
}

/** The findings for one `uses:` reference (empty when it is pinned). */
export function checkUses({ ref, comment }) {
  if (ref.startsWith("./")) return [];
  if (ref.startsWith("docker://")) return /@sha256:[0-9a-f]{64}$/.test(ref) ? [] : [`${ref}: a docker image must be pinned by @sha256 digest`];
  const at = ref.lastIndexOf("@");
  if (at < 0) return [`${ref}: no version at all`];
  const sha = ref.slice(at + 1);
  const found = [];
  if (!SHA.test(sha)) found.push(`${ref}: not pinned to a full 40-character commit SHA`);
  if (!/^v?\d+(\.\d+)*\S*$/.test(comment)) found.push(`${ref}: no version comment (write "@<sha> # vX.Y.Z")`);
  return found;
}

/** The top-level `permissions:` block (lines at indent 0 and the indented lines after it), or null when absent. */
export function topLevelPermissions(text) {
  const lines = text.split("\n");
  const i = lines.findIndex((l) => /^permissions:/.test(l));
  if (i < 0) return null;
  const inline = lines[i].replace(/^permissions:\s*/, "").replace(/\s+#.*$/, "").trim();
  if (inline) return inline;
  const map = {};
  for (const l of lines.slice(i + 1)) {
    if (/^\S/.test(l)) break;
    const m = l.match(/^\s+([a-z-]+):\s*([a-z-]+)/);
    if (m) map[m[1]] = m[2];
  }
  return map;
}

/** The findings for the top-level permissions. */
export function checkPermissions(text) {
  const p = topLevelPermissions(text);
  if (p === null) return ["no top-level permissions: (the default token may be read-write)"];
  if (typeof p === "string") return p === "read-all" || p === "{}" ? [] : [`top-level permissions: ${p} is not read-only`];
  const bad = Object.entries(p).filter(([, v]) => v !== "read" && v !== "none");
  return bad.map(([k, v]) => `top-level permissions: ${k}: ${v} is not read-only (raise it in the job that needs it)`);
}

/** Every finding in one workflow's text, each prefixed with the file and line. */
export function checkWorkflow(file, text) {
  const out = checkPermissions(text).map((f) => `${file}: ${f}`);
  for (const u of usesLines(text)) for (const f of checkUses(u)) out.push(`${file}:${u.line}: ${f}`);
  return out;
}

/** The collector workflows present here: the private tree has ci.yml under collector/public-repo, the mirror at its root. */
export function defaultWorkflows(repoRoot) {
  const names = [".github/workflows/collector-release.yml", ".github/workflows/collector-security.yml", ".github/workflows/collector-qa.yml"];
  const privateCi = join(repoRoot, "collector/public-repo/.github/workflows/ci.yml");
  // The mirror's root ci.yml only where public-repo/ is absent: the private tree's root may hold other workflows.
  const ci = existsSync(join(repoRoot, "collector/public-repo")) ? privateCi : join(repoRoot, ".github/workflows/ci.yml");
  return [...names.map((n) => join(repoRoot, n)), ci].filter((p) => existsSync(p));
}

/** With --remote: the SHA must be the commit the comment's tag resolves to (a moved or invented tag fails). */
function checkRemote(file, u) {
  if (u.ref.startsWith("./") || u.ref.startsWith("docker://")) return [];
  const [path, sha] = u.ref.split("@");
  const repo = path.split("/").slice(0, 2).join("/");
  try {
    const tagSha = execFileSync("gh", ["api", `repos/${repo}/commits/${u.comment}`, "--jq", ".sha"], { encoding: "utf8" }).trim();
    return tagSha === sha ? [] : [`${file}:${u.line}: ${u.ref}: tag ${u.comment} is ${tagSha}, not the pinned SHA`];
  } catch {
    return [`${file}:${u.line}: ${u.ref}: could not resolve tag ${u.comment} on GitHub`];
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const remote = args.includes("--remote");
  const repoRoot = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
  const files = args.filter((a) => a !== "--remote");
  const targets = files.length ? files : defaultWorkflows(repoRoot);
  const findings = [];
  let pins = 0;
  for (const f of targets) {
    const text = readFileSync(f, "utf8");
    findings.push(...checkWorkflow(f, text));
    for (const u of usesLines(text)) {
      pins++;
      if (remote) findings.push(...checkRemote(f, u));
    }
  }
  for (const f of findings) console.error(f);
  console.log(`${targets.length} workflow(s), ${pins} uses: reference(s), ${findings.length} finding(s)${remote ? " (tags checked on GitHub)" : ""}`);
  process.exit(findings.length ? 1 : 0);
}
