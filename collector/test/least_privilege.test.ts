// W4-04 (2026-11-26): child processes get an allowlisted environment; secrets are scrubbed in their encoded forms too;
// the Google token file is limited to its owner on Windows; Resend has a DNS-only way; the doctor and rotate-key say
// when a narrower credential would do.
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { NEVER_FORWARDED, childEnv } from "../src/child_env.ts";
import { scrubText, secretForms } from "../src/report.ts";
import { PROWLER_ENV, PROWLER_PROVIDERS, prowler, prowlerEnv, type ProwlerSpawner } from "../src/sources/prowler.ts";
import { spawnOpa } from "../src/sources/cloudflare/opa.ts";
import { spawnCinc } from "../src/sources/stig.ts";
import { broadAccess, readTokenFile, restrictToUser, writeTokenFile, type WinExec } from "../src/sources/google_oauth.ts";
import { RESEND_PERMISSIONS_DOC, realResendDns, resend, type ResendDns } from "../src/sources/resend.ts";
import { PROBES, DWD_DOC } from "../src/doctor.ts";
import { EXIT, main } from "../src/cli.ts";
import type { Source, SourceContext } from "../src/types.ts";
import { capture } from "./helpers.ts";

const dir = mkdtempSync(join(tmpdir(), "collector-w404-"));
const NOW = new Date("2026-11-26T12:00:00Z");
const ctxOf = (opts: Record<string, unknown>, env: NodeJS.ProcessEnv, clients: Record<string, unknown> = {}): SourceContext =>
  ({ opts, env, clients, now: NOW, warn: () => {} }) as unknown as SourceContext;

// ── Child environments ───────────────────────────────────────────────────────────────────────────

const RUN_ENV: NodeJS.ProcessEnv = {
  PATH: "/usr/bin", Path: "C:\\Windows", HOME: "/home/c", TMPDIR: "/tmp", https_proxy: "http://proxy:3128", SSL_CERT_FILE: "/ca.pem",
  SAGENTIX_COLLECTOR_KEY: "-----collector key-----", SAGENTIX_DOCUMENTS_KEY: "-----documents key-----",
  AWS_ACCESS_KEY_ID: "AKIAEXAMPLE", AWS_SECRET_ACCESS_KEY: "aws-secret-value", GITHUB_TOKEN: "github_pat_value",
  CLOUDFLARE_API_TOKEN_READONLY: "cf-token-value", OKTA_API_TOKEN: "okta-token-value", RESEND_API_KEY: "re_value",
  ENTRA_CLIENT_SECRET: "entra-secret", SAGENTIX_PROWLER_AWS_REGIONS: "ca-central-1", UNDEFINED: undefined,
};

test("childEnv: the essentials, proxies and the engine's own names only; never the collector's keys", () => {
  const e = childEnv(RUN_ENV, { names: ["GITHUB_TOKEN", "SAGENTIX_COLLECTOR_KEY", "sagentix_documents_key"], prefixes: ["AWS_", "SAGENTIX_"] });
  assert.deepEqual(Object.keys(e).sort(), ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "HOME", "PATH", "Path", "SAGENTIX_PROWLER_AWS_REGIONS", "SSL_CERT_FILE", "TMPDIR", "https_proxy"]);
  for (const k of NEVER_FORWARDED) assert.equal(e[k], undefined, k);
  assert.deepEqual(Object.keys(childEnv(RUN_ENV)).sort(), ["HOME", "PATH", "Path", "SSL_CERT_FILE", "TMPDIR", "https_proxy"]);
});

test("prowlerEnv: each provider sees its own credential, never another's or the collector's key", () => {
  const leaks = ["-----collector key-----", "-----documents key-----", "okta-token-value", "re_value"];
  for (const p of PROWLER_PROVIDERS) {
    const e = prowlerEnv(p, RUN_ENV);
    for (const v of leaks) assert.ok(!Object.values(e).includes(v), `${p} got ${v}`);
    assert.equal(e.PATH, "/usr/bin");
    assert.equal(e.SAGENTIX_PROWLER_AWS_REGIONS, undefined, `${p}: the scope variables are the collector's, read for the flags`);
    assert.ok(PROWLER_ENV[p], p);
  }
  assert.equal(prowlerEnv("aws", RUN_ENV).AWS_SECRET_ACCESS_KEY, "aws-secret-value");
  assert.equal(prowlerEnv("github", RUN_ENV).AWS_SECRET_ACCESS_KEY, undefined);
  assert.equal(prowlerEnv("github", RUN_ENV).GITHUB_PERSONAL_ACCESS_TOKEN, "github_pat_value");
  assert.equal(prowlerEnv("github", RUN_ENV).GITHUB_TOKEN, undefined, "the collector's own name is not forwarded");
  assert.equal(prowlerEnv("cloudflare", RUN_ENV).CLOUDFLARE_API_TOKEN, "cf-token-value");
  assert.equal(prowlerEnv("m365", RUN_ENV).AZURE_CLIENT_SECRET, "entra-secret");
  assert.equal(prowlerEnv("m365", RUN_ENV).ENTRA_CLIENT_SECRET, undefined);
});

test("prowler: the scan gets the filtered environment, while its scope flags come from the run's", async () => {
  const seen: { args: string[]; env: NodeJS.ProcessEnv }[] = [];
  const spawner: ProwlerSpawner = async (_bin, args, env) => { seen.push({ args, env }); return { code: 1, stderr: "stop" }; };
  await assert.rejects(prowler.run(ctxOf({ "prowler-provider": "aws" }, RUN_ENV, { prowler: spawner })), /exited 1/);
  assert.deepEqual(seen[0].args.slice(seen[0].args.indexOf("--region"), seen[0].args.indexOf("--region") + 2), ["--region", "ca-central-1"]);
  assert.equal(seen[0].env.SAGENTIX_COLLECTOR_KEY, undefined);
  assert.equal(seen[0].env.GITHUB_TOKEN, undefined);
  assert.equal(seen[0].env.AWS_SECRET_ACCESS_KEY, "aws-secret-value");
});

/** A program that writes the environment it was given to `out`, then (for opa) prints an empty result. */
function envDumper(name: string, out: string, stdout = ""): string {
  const bin = join(dir, `${name}.mjs`);
  writeFileSync(bin, `#!/usr/bin/env node\nimport { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(out)}, JSON.stringify(process.env));\nprocess.stdout.write(${JSON.stringify(stdout)});\n`);
  chmodSync(bin, 0o755);
  return bin;
}

test("opa and cinc-auditor start with the essentials only: no Cloudflare token, no collector key", async () => {
  const base = { ...RUN_ENV, PATH: process.env.PATH, CLOUDFLARE_API_TOKEN: "cf-token-value", SSH_AUTH_SOCK: "/tmp/agent.sock" };
  const opaOut = join(dir, "opa-env.json");
  const r = await spawnOpa(base, envDumper("opa", opaOut, "{}"))(["eval"]);
  assert.equal(r.code, 0);
  const opaEnv = JSON.parse(readFileSync(opaOut, "utf8"));
  for (const k of ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKEN_READONLY", "SAGENTIX_COLLECTOR_KEY", "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK"]) assert.equal(opaEnv[k], undefined, k);
  assert.equal(opaEnv.HOME, "/home/c");
  const cincOut = join(dir, "cinc-env.json");
  await spawnCinc(envDumper("cinc", cincOut), [], base);
  const cincEnv = JSON.parse(readFileSync(cincOut, "utf8"));
  for (const k of ["CLOUDFLARE_API_TOKEN", "SAGENTIX_COLLECTOR_KEY", "SAGENTIX_DOCUMENTS_KEY", "OKTA_API_TOKEN"]) assert.equal(cincEnv[k], undefined, k);
  assert.equal(cincEnv.SSH_AUTH_SOCK, "/tmp/agent.sock");
});

// ── Scrubbing encoded forms ──────────────────────────────────────────────────────────────────────

test("scrubText: a secret is cut raw, base64 and base64url at any alignment, and URL-encoded", () => {
  const s = "s3cr3t Value/with+chars&more";
  const b64 = (t: string, url = false) => Buffer.from(t).toString(url ? "base64url" : "base64");
  const lines = [s, b64(s), b64(`user:${s}`), b64(`ab${s}x`, true), b64(`a${s}`), encodeURIComponent(s), encodeURIComponent(s).replace(/%20/g, "+"), `https://x.example/?t=${encodeURI(s)}`];
  for (const l of lines) {
    const out = scrubText(`line ${l} end`, [s]);
    assert.match(out, /<secret>/, l);
    assert.ok(!out.includes(b64(s).slice(4, 20)) && !out.includes("s3cr3t") && !out.includes(encodeURIComponent(s).slice(0, 12)), `${l} -> ${out}`);
  }
  assert.deepEqual(secretForms("abc"), ["abc"], "no encoded form shorter than 8 characters");
  assert.equal(scrubText("keep this text", ["", "abc"]), "keep this text", "an empty secret cuts nothing");
});

test("--debug prints a failed source's stack with the vault's and the environment's secrets cut, in any encoding", async () => {
  const token = "00SuperSecretValue1234xyz";
  const leaky: Source = {
    name: "okta", options: {}, emits: [], describe: () => "test",
    run: async () => { const e = new Error(`HTTP 401 for ${token}`); e.stack = `Error: Basic ${Buffer.from(`u:${token}`).toString("base64")}\n    at ${encodeURIComponent(token)} (x.ts:1)`; throw e; },
  };
  const c = capture({ sources: [leaky], env: { OKTA_API_TOKEN: token } });
  await main(["run", "--endpoint", "https://sos.example.test", "--source", "okta", "--dry-run", "--debug"], c.deps);
  const err = c.stderr.join("\n");
  assert.match(err, /at <secret> \(x\.ts:1\)/);
  assert.match(err, /error in source okta: HTTP 401 for <secret>/);
  assert.ok(!err.includes(token) && !err.includes(encodeURIComponent(token)) && !err.includes(Buffer.from(`u:${token}`).toString("base64")), err);
});

test("a command that throws prints its message scrubbed of the environment's secrets", async () => {
  const c = capture({ env: { OKTA_API_TOKEN: "00SuperSecretValue1234xyz" } });
  const code = await main(["run", "--endpoint", "https://sos.example.test", "--source", "okta", "--dry-run", "--concurrency", "1"], {
    ...c.deps, sources: [{ name: "okta", options: {}, emits: [], describe: () => "x", validate: () => { throw new Error("bad 00SuperSecretValue1234xyz"); }, run: async () => [] } as unknown as Source],
  });
  assert.equal(code, EXIT.error);
  assert.match(c.stderr.join("\n"), /bad <secret>/);
});

// ── Google token file on Windows ─────────────────────────────────────────────────────────────────

const SID = "S-1-5-21-1111111111-2222222222-3333333333-1001";
function winExec(o: { sid?: string | null; grantStatus?: number; acl?: string; aclStatus?: number } = {}): WinExec & { calls: string[][] } {
  const calls: string[][] = [];
  const f = ((cmd: string, args: string[]) => {
    calls.push([cmd, ...args]);
    if (cmd === "whoami") return o.sid === null ? { status: 1, stdout: "" } : { status: 0, stdout: `"acme\\\\svc","${o.sid ?? SID}"\r\n` };
    if (args.length === 1) return { status: o.aclStatus ?? 0, stdout: o.acl ?? `${args[0]} ACME\\svc:(F)\r\n           NT AUTHORITY\\SYSTEM:(F)\r\n\r\nSuccessfully processed 1 files` };
    return { status: o.grantStatus ?? 0, stdout: "processed file" };
  }) as WinExec & { calls: string[][] };
  f.calls = calls;
  return f;
}
const CLIENT = { clientId: "123-abc.apps.googleusercontent.com" };
const SCOPES = ["https://www.googleapis.com/auth/admin.directory.user.readonly"];
const tokenDoc = { type: "sagentix_google_oauth" as const, client_id: CLIENT.clientId, refresh_token: "1//refresh-token", scopes: SCOPES, created: NOW.toISOString() };

test("Windows: the token file is limited to this account by SID before the token is written, and read back only so", () => {
  const exec = winExec();
  const path = join(dir, "win-token.json");
  writeTokenFile(path, tokenDoc, { platform: "win32", exec });
  const grant = exec.calls.find((c) => c[0] === "icacls" && c.includes("/inheritance:r"))!;
  assert.deepEqual(grant.slice(2), ["/inheritance:r", "/grant:r", `*${SID}:F`]);
  assert.match(grant[1], /\.tmp$/, "the ACL is set on the new file before it holds the token and is renamed");
  assert.equal(readTokenFile(path, CLIENT, SCOPES, { platform: "win32", exec }), "1//refresh-token");
  // A broad group on the ACL: refused, with the command that fixes it.
  for (const acl of [`${path} BUILTIN\\Users:(RX)\r\n ACME\\svc:(F)`, `${path} Everyone:(R)`, `${path} *S-1-5-11:(R)`]) {
    const r = readTokenFile(path, CLIENT, SCOPES, { platform: "win32", exec: winExec({ acl }) });
    assert.ok(typeof r === "object" && /readable by other users \(it grants access to .+\); run: icacls ".+" \/inheritance:r \/grant:r "%USERNAME%:F"/.test(r.error), JSON.stringify(r));
  }
  const unread = readTokenFile(path, CLIENT, SCOPES, { platform: "win32", exec: winExec({ aclStatus: 5 }) });
  assert.ok(typeof unread === "object" && /access list cannot be read \(icacls exit 5\)/.test(unread.error));
  assert.equal(broadAccess(path, winExec()), null);
});

test("Windows: when the ACL cannot be set, no token is written and the temporary file is removed", () => {
  for (const [exec, why] of [[winExec({ sid: null }), /whoami gave no SID/], [winExec({ grantStatus: 1332 }), /icacls could not limit .* \(exit 1332\)/]] as const) {
    const path = join(dir, `win-fail-${why.source.length}.json`);
    assert.throws(() => writeTokenFile(path, tokenDoc, { platform: "win32", exec }), why);
    assert.equal(existsSync(path), false);
    assert.deepEqual(readdirSync(dir).filter((f) => f.endsWith(".tmp")), []);
  }
  assert.throws(() => restrictToUser(join(dir, "x"), winExec({ sid: null })), /no SID/);
});

// ── Resend: DNS only ─────────────────────────────────────────────────────────────────────────────

const DKIM = "p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDexample";
const fakeDns = (records: Record<string, string[] | null>, asked: string[] = []): ResendDns =>
  ({ async txt(n) { asked.push(n); return n in records ? records[n] : []; } });

test("resend: without a key, --resend-domain judges each domain from DNS and skips the API-key checks, saying why", async () => {
  const asked: string[] = [];
  const dns = fakeDns({ "resend._domainkey.mail.acme.example": [DKIM], "send.mail.acme.example": ["v=spf1 include:amazonses.com ~all"],
    "resend._domainkey.bad.acme.example": ["v=DKIM1; k=rsa"], "outbound.bad.acme.example": [], "resend._domainkey.down.acme.example": null }, asked);
  const rs = await resend.run(ctxOf({ "resend-domain": ["mail.acme.example,BAD.acme.example", "down.acme.example"], "resend-return-path": "Outbound" }, {}, { resendDns: dns }));
  assert.ok(asked.includes("outbound.bad.acme.example"), "the Return-Path given");
  const d = rs.filter((r) => r.check === "resend.sending_domains_authenticated");
  assert.deepEqual(d.map((r) => [r.resource, r.result]), [["resend domain mail.acme.example", "fail"], ["resend domain bad.acme.example", "fail"], ["resend domain down.acme.example", "skipped"]]);
  assert.match(d[1].detail, /no DKIM key at resend\._domainkey\.bad\.acme\.example and no SPF record at outbound\.bad\.acme\.example/);
  assert.match(d[2].detail, /DNS did not answer for resend\._domainkey\.down\.acme\.example/);
  const ok = await resend.run(ctxOf({ "resend-domain": "mail.acme.example" }, {}, { resendDns: dns }));
  assert.equal(ok.find((r) => r.check === "resend.sending_domains_authenticated")!.result, "pass");
  for (const c of ["resend.api_keys_rotated", "resend.api_keys_in_use"]) {
    const r = ok.find((x) => x.check === c)!;
    assert.equal(r.result, "skipped");
    assert.ok(r.detail.includes(RESEND_PERMISSIONS_DOC), r.detail);
  }
  assert.match(resend.describe({ "resend-domain": "mail.acme.example" }), /DNS/);
  assert.equal(resend.validate!({ "resend-domain": "not a host" }), "--resend-domain takes host names: not a host");
  assert.match(resend.validate!({ "resend-domain": "a.example", "resend-return-path": "two.labels" }) ?? "", /one DNS label/);
  assert.equal(resend.validate!({ "resend-domain": "a.example", "resend-return-path": "outbound" }), undefined);
  assert.deepEqual(await realResendDns.txt("nonexistent.invalid"), []);
});

// ── Doctor and rotate-key ────────────────────────────────────────────────────────────────────────

test("doctor: DNS only for Resend needs no key; a domain-wide delegation key is flagged even beside OAuth", async () => {
  const dns = fakeDns({ "resend._domainkey.mail.acme.example": [DKIM], "resend._domainkey.gone.acme.example": [], "resend._domainkey.down.acme.example": null });
  const checks = await PROBES.resend(ctxOf({ "resend-domain": "mail.acme.example,gone.acme.example,down.acme.example", "resend-return-path": "send" }, {}, { resendDns: dns }));
  assert.deepEqual(checks.map((c) => c.verdict), ["pass", "pass", "fail", "fail"]);
  assert.match(checks[0].detail, /none needed: DNS only for 3 domain/);
  assert.match(checks[2].fix ?? "", /add the DKIM record/);
  assert.match(checks[3].fix ?? "", /DNS resolver/);
  const g = await PROBES.google_workspace(ctxOf({}, { GOOGLE_SA_KEY_FILE: "k.json", GOOGLE_ADMIN_EMAIL: "a@x.example", GOOGLE_OAUTH_CLIENT_FILE: "c.json" }, { google: null }));
  const w = g.find((c) => c.verdict === "warn")!;
  assert.ok(w.detail.includes(DWD_DOC) && /it is used even though GOOGLE_OAUTH_CLIENT_FILE is set/.test(w.detail), w.detail);
  const none = await PROBES.google_workspace(ctxOf({}, { GOOGLE_OAUTH_CLIENT_FILE: "c.json" }, { google: null }));
  assert.ok(!none.some((c) => c.verdict === "warn"), "scoped OAuth alone: no warning");
});
