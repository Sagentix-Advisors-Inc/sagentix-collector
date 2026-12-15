// W4-05 branch coverage for the core modules: the doctor's probes (src/doctor.ts), the resident agent and its session
// (src/agent.ts), references to the client's own vault (src/refs.ts), the identity-provider lookups of the HR leaver
// check (src/sources/directory.ts) and the vault deliveries (src/deliveries.ts). Each test drives one behaviour and
// asserts its verdict, its output line or its error. Fakes only: no network, no real credential.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DWD_DOC, PROBES, onPath, permissionFor } from "../src/doctor.ts";
import { AgentSession, agent, type AgentIo, type ChildRun, type SocketLike } from "../src/agent.ts";
import { applyRefs, readRef, refProblem, required } from "../src/refs.ts";
import { ENV_FILE, ack, credentialsIn, settingsOf, vaultBridge, type Credential, type DeliveryResult } from "../src/deliveries.ts";
import { DOCKER_SECRET, MAX_VALUE, VAULT_FILE, keyHolderFor } from "../src/vault.ts";
import { directoryFor, entraDirectory, googleDirectory, jumpcloudDirectory, oktaDirectory } from "../src/sources/directory.ts";
import type { HttpResponse, RestApi } from "../src/sources/readonly_http.ts";
import type { SourceContext } from "../src/types.ts";
import { generateKeyPair } from "../src/keys.ts";
import { sealInBrowser } from "./seal.ts";
import { capture, NOW } from "./helpers.ts";

const tmps: string[] = [];
const tmp = (p: string) => { const d = mkdtempSync(join(tmpdir(), p)); tmps.push(d); return d; };
test.after(() => { for (const d of tmps) rmSync(d, { recursive: true, force: true }); });

const tick = () => new Promise((r) => setImmediate(r));
const res = (status: number, body: unknown): HttpResponse => ({ status, headers: {}, body });
/** A RestApi answering by path prefix (the query cut), recording each URL asked. */
function api(routes: Record<string, HttpResponse | ((url: string) => HttpResponse)>, calls: string[] = []): RestApi {
  return {
    async get(url) {
      calls.push(url);
      const key = Object.keys(routes).sort((a, b) => b.length - a.length).find((k) => url.split("?")[0].startsWith(k));
      if (!key) return res(404, { message: "no fake" });
      const r = routes[key];
      return typeof r === "function" ? r(url) : r;
    },
  };
}

// ── src/doctor.ts ────────────────────────────────────────────────────────────────────────────────

const dctx = (clients: Record<string, unknown>, env: NodeJS.ProcessEnv = {}, opts: SourceContext["opts"] = {}): SourceContext =>
  ({ opts, env, clients: { sleep: async () => {}, ...clients }, now: NOW, warn: () => {} });

test("doctor rest probe: a client that throws is a no-answer fail; an injected null client fails the credentials", async () => {
  const throwing: RestApi = { get: async () => { throw new Error("ECONNRESET"); } };
  const s = await PROBES.stripe(dctx({ stripe: throwing }));
  assert.equal(s[0].verdict, "pass");
  assert.equal(s[1].verdict, "fail");
  assert.match(s[1].detail, /ECONNRESET/);
  assert.match(s[1].fix!, /no answer: check the network path/);
  const none = await PROBES.stripe(dctx({ stripe: null }));
  assert.deepEqual(none.map((c) => [c.what, c.verdict, c.detail]), [["credentials", "fail", "no client"]]);
});

test("doctor rest probe: without clients.sleep it still reads once per permission (no retry needed)", async () => {
  const ctx: SourceContext = { opts: {}, env: {}, clients: { rippling: api({ "/workers/": res(200, { results: [] }) }) }, now: NOW, warn: () => {} };
  const r = await PROBES.rippling(ctx);
  assert.deepEqual(r.map((c) => c.verdict), ["pass", "pass"]);
  assert.match(r[1].detail, /HTTP 200 \(needs the token scope to read workers/);
});

test("doctor vercel: a team adds the team read and scopes the projects call to it", async () => {
  const calls: string[] = [];
  const v = await PROBES.vercel(dctx({ vercel: api({ "/v2/teams/": res(200, {}), "/v10/projects": res(403, { error: { message: "forbidden" } }) }, calls) }, {}, { "vercel-team": "team_1" }));
  assert.deepEqual(calls, ["/v2/teams/team_1", "/v10/projects?limit=1&teamId=team_1"]);
  assert.equal(v[1].verdict, "pass");
  assert.equal(v[2].verdict, "fail");
  assert.match(v[2].fix!, /^grant a token scoped to the team/);
  const plain: string[] = [];
  await PROBES.vercel(dctx({ vercel: api({ "/v10/projects": res(200, {}) }, plain) }));
  assert.deepEqual(plain, ["/v10/projects?limit=1"]);
});

test("doctor workspace_one: a v3 pair, a bare client, a null client and no environment", async () => {
  const ws = api({ "/mdm/devices/search": res(200, { Devices: [] }) });
  assert.equal((await PROBES.workspace_one(dctx({ workspace_one: { v3: ws } })))[1].verdict, "pass");
  assert.equal((await PROBES.workspace_one(dctx({ workspace_one: ws })))[1].verdict, "pass");
  assert.deepEqual((await PROBES.workspace_one(dctx({ workspace_one: null }))).map((c) => c.detail), ["no client"]);
  const env = await PROBES.workspace_one(dctx({}));
  assert.equal(env[0].verdict, "fail");
  assert.match(env[0].detail, /are not all set/);
});

test("doctor cloudflare: no token fails; a zone and an account are read; errors and throws are worded", async () => {
  assert.deepEqual((await PROBES.cloudflare(dctx({}))).map((c) => [c.what, c.verdict]), [["credentials", "fail"]]);
  const seen: string[] = [];
  const cf = { get: async (p: string) => {
    seen.push(p);
    if (p.startsWith("/zones/")) return { status: 403, body: { errors: [{ message: "Authentication error" }, "not an object", { code: 1 }] } };
    throw new Error("socket hang up");
  } };
  const r = await PROBES.cloudflare(dctx({ cloudflare: cf }, {}, { zone: "z1,z2", account: "a1" }));
  assert.deepEqual(seen, ["/zones/z1", "/accounts/a1/members?per_page=5&page=1"], "the first zone only, then each account");
  assert.equal(r[1].detail, "HTTP 403: Authentication error");
  assert.match(r[1].fix!, /Zone: Zone Read/);
  assert.equal(r[2].verdict, "fail");
  assert.match(r[2].detail, /^HTTP 0: Error: socket hang up/);
});

test("doctor aws: a null client, no credentials, an unreadable web identity token, and a refused caller identity", async () => {
  assert.equal((await PROBES.aws(dctx({ aws: null })))[0].verdict, "fail");
  const none = await PROBES.aws(dctx({}));
  assert.match(none[0].detail, /AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or AWS_ROLE_ARN with AWS_WEB_IDENTITY_TOKEN_FILE: not set/);
  const bad = await PROBES.aws(dctx({}, { AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/ro", AWS_WEB_IDENTITY_TOKEN_FILE: "/nonexistent/token" }, { "aws-regions": "ca-central-1" }));
  assert.match(bad[0].detail, /cannot read AWS_WEB_IDENTITY_TOKEN_FILE \(ENOENT\)/);
  const denied = { send: async () => ({ status: 403, headers: {}, body: "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not allowed</Message></Error></ErrorResponse>" }), sleep: async () => {} };
  const r = await PROBES.aws(dctx({ aws: denied }));
  assert.equal(r.length, 1);
  assert.match(r[0].detail, /^sts:GetCallerIdentity: HTTP 403 AccessDenied: not allowed/);
  assert.match(r[0].fix!, /expired session or wrong account/);
});

test("doctor azure: no token and a null client both fail the credentials; with no subscription it lists them", async () => {
  assert.equal((await PROBES.azure(dctx({})))[0].verdict, "fail");
  assert.equal((await PROBES.azure(dctx({ azure: null })))[0].verdict, "fail");
  const urls: string[] = [];
  const r = await PROBES.azure(dctx({ azure: { get: async (u: string) => { urls.push(u); return { status: 200, headers: {}, body: "{}" }; } } }));
  assert.equal(r[1].what, "GET /subscriptions");
  assert.equal(r[1].verdict, "pass");
  assert.match(urls[0], /\/subscriptions\?api-version=/);
});

test("doctor gcp: an unreadable key file names itself; a token with no project asks for --gcp-project", async () => {
  const bad = await PROBES.gcp(dctx({}, { GCP_SA_KEY_FILE: "/nonexistent/key.json" }));
  assert.equal(bad.length, 1);
  assert.match(bad[0].detail, /GCP_SA_KEY_FILE is not a readable service account key \(ENOENT\)/);
  assert.match((await PROBES.gcp(dctx({})))[0].detail, /not set/);
  const r = await PROBES.gcp(dctx({ gcp: { request: async () => ({ status: 200, headers: {}, body: "{}" }) } }, { GCP_ACCESS_TOKEN: "ya29.test" }));
  assert.deepEqual(r.map((c) => [c.what, c.verdict]), [["credentials", "pass"], ["input", "fail"]]);
  assert.equal(r[1].fix, "give --gcp-project <id>");
});

test("doctor jira: null, missing variables, an http base, and the JQL the config gives", async () => {
  assert.equal((await PROBES.jira(dctx({ jira: null })))[0].verdict, "fail");
  assert.match((await PROBES.jira(dctx({}, { JIRA_BASE_URL: "https://acme.atlassian.net" })))[0].detail, /not set/);
  const http = await PROBES.jira(dctx({}, { JIRA_BASE_URL: "http://acme.atlassian.net", JIRA_EMAIL: "a@acme.example", JIRA_API_TOKEN: "t" }));
  assert.match(http[0].detail, /must be an https URL/);
  const asked: string[] = [];
  const t = { get: async (p: string) => { asked.push(p); return { status: 403, headers: {}, body: "" }; } };
  const r = await PROBES.jira(dctx({ jira: t }, {}, { "jira-access-jql": "project = SEC", "jira-other": "x" }));
  assert.equal(new URL(asked[0], "https://x.invalid").searchParams.get("jql"), "project = SEC");
  assert.match(r[1].fix!, /^grant the project permission Browse projects/);
  await PROBES.jira(dctx({ jira: t }));
  assert.equal(new URL(asked[1], "https://x.invalid").searchParams.get("jql"), "created >= -30d order by created DESC", "no JQL option: a recent issue (an unbounded search is refused)");
});

test("doctor files: none given fails with the option to give; a folder and a file are described", async () => {
  const d = tmp("w405-doctor-");
  const f = join(d, "report.json");
  writeFileSync(f, "{}");
  const none = await PROBES.trivy(dctx({}));
  assert.deepEqual(none.map((c) => [c.what, c.verdict, c.detail]), [["input", "fail", "no --trivy-report given"]]);
  assert.match(none[0].fix!, /give --trivy-report <file>/);
  const r = await PROBES.vulnscan(dctx({}, {}, { "vulnscan-report": f, "vulnscan-inventory": [d] }));
  assert.match(r[0].detail, /report\.json: readable, 2 bytes, modified \d{4}-\d{2}-\d{2}/);
  assert.match(r[1].detail, /: readable, a folder, /);
  assert.equal(r[1].what, "--vulnscan-inventory");
});

test("doctor onPath: Windows tries PATHEXT (or its default); an absolute path is taken as given", () => {
  const d = tmp("w405-path-");
  writeFileSync(join(d, "tool.CMD"), "@echo off\n", { mode: 0o755 });
  assert.equal(onPath("tool", { PATH: d, PATHEXT: ".EXE;.CMD" }, "win32"), join(d, "tool.CMD"));
  assert.equal(onPath("tool", { PATH: d }, "win32"), join(d, "tool.CMD"), "the default PATHEXT includes .CMD");
  assert.equal(onPath("tool", { PATH: d }, "linux"), undefined, "no extension tried on Linux");
  assert.equal(onPath(process.execPath, {}), process.execPath);
  assert.equal(onPath("node", {}), undefined, "no PATH, nothing found");
  assert.equal(onPath(d, {}), undefined, "a folder is not an executable");
});

test("doctor resend: DNS with no return path uses the default; a key that cannot list API keys draws no warning", async () => {
  const dns = { txt: async (n: string) => (n.startsWith("resend._domainkey.ok") ? ["p=MIG"] : []) };
  const r = await PROBES.resend(dctx({ resendDns: dns }, {}, { "resend-domain": "OK.acme.example" }));
  assert.equal(r[1].verdict, "pass");
  assert.match(r[1].detail, /1 TXT record\(s\); the run also reads send\.ok\.acme\.example/);
  const keyed = await PROBES.resend(dctx({ resend: api({ "/domains": res(200, { data: [] }), "/api-keys": res(401, { message: "restricted" }) }) }, { RESEND_API_KEY: "re_test" }));
  assert.ok(!keyed.some((c) => c.verdict === "warn"), "a sending_access key is narrow enough");
  assert.equal(keyed.at(-1)!.verdict, "fail");
  assert.equal(permissionFor("resend", "/domains"), "a key with full_access (Resend has no read-only key)");
});

test("doctor google_workspace: no key file means no delegation warning; the probe's paths still name permissions", async () => {
  const g = await PROBES.google_workspace(dctx({ google: api({ "/admin/": res(200, {}) }) }, { GOOGLE_WORKSPACE_CUSTOMER_ID: "C012" }));
  assert.ok(g.every((c) => c.verdict === "pass"));
  assert.ok(!g.some((c) => c.what === "least privilege"));
  assert.match(permissionFor("google_workspace", "/admin/reports/v1/activity/users/all/applications/admin")!, /admin\.reports\.audit\.readonly/);
  assert.ok(DWD_DOC.startsWith("https://cloud.google.com/"));
});

test("doctor prowler: providers missing, an output file, a test runner, and the binary looked up", async () => {
  const d = tmp("w405-prowler-");
  const out = join(d, "prowler.ocsf.json");
  writeFileSync(out, "[]");
  const none = await PROBES.prowler(dctx({}));
  assert.equal(none[0].verdict, "fail");
  assert.match(none[0].fix!, /give --prowler-provider aws/);
  const file = await PROBES.prowler(dctx({}, {}, { "prowler-provider": "aws,gcp", "prowler-output": out }));
  assert.deepEqual(file.map((c) => [c.what, c.verdict]), [["input", "pass"], ["--prowler-output", "pass"]]);
  assert.equal(file[0].detail, "providers aws, gcp");
  const runner = await PROBES.prowler(dctx({ prowler: {} }, {}, { "prowler-provider": "aws" }));
  assert.equal(runner[1].detail, "a test runner stands in for prowler");
  const bin = await PROBES.prowler(dctx({}, { PATH: "" }, { "prowler-provider": "aws", "prowler-bin": process.execPath }));
  assert.equal(bin[1].verdict, "pass");
  assert.equal(bin[1].detail, `${process.execPath}: ${process.execPath}`);
  assert.match((await PROBES.prowler(dctx({}, { PATH: "" }, { "prowler-provider": "aws" })))[1].detail, /^prowler: not on PATH/);
});

test("doctor stig: a CINC report is a file check; a target with a test runner passes; no binary fails", async () => {
  const d = tmp("w405-stig-");
  const rep = join(d, "cinc.json");
  writeFileSync(rep, "{}");
  assert.deepEqual((await PROBES.stig(dctx({}, {}, { "cinc-report": rep }))).map((c) => [c.what, c.verdict]), [["--cinc-report", "pass"]]);
  assert.deepEqual((await PROBES.stig(dctx({ cinc: {} }, {}, { "stig-target": "ssh://u@h" }))).map((c) => c.detail), ["a test runner stands in for cinc-auditor"]);
  const r = await PROBES.stig(dctx({}, { PATH: "" }, { "stig-target": "ssh://u@h", "cinc-bin": "/nonexistent/cinc" }));
  assert.equal(r[0].verdict, "fail");
  assert.match(r[0].fix!, /install Cinc Auditor/);
});

test("doctor macos and windows: a test client passes; the other platform fails naming this one", async () => {
  assert.equal((await PROBES.macos(dctx({ macos: {} })))[0].verdict, "pass");
  assert.equal((await PROBES.windows(dctx({ windows: {} })))[0].verdict, "pass");
  const mac = (await PROBES.macos(dctx({})))[0], win = (await PROBES.windows(dctx({})))[0];
  if (process.platform === "darwin") assert.equal(mac.verdict, "pass"); else assert.match(mac.detail, new RegExp(`runs ${process.platform}`));
  if (process.platform === "win32") assert.equal(win.verdict, "pass");
  else { assert.equal(win.verdict, "fail"); assert.match(win.fix!, /scheduled task/); }
});

test("doctor web: no URL fails; a bad URL fails; a proof or --web-skip-proof passes; a privacy URL alone gives no line", async () => {
  assert.equal((await PROBES.web(dctx({})))[0].detail, "no --web-url given");
  const r = await PROBES.web(dctx({}, {}, { "web-url": "not a url,https://WWW.Acme.example/", "web-proof": "www.acme.example=tok" }));
  assert.deepEqual(r.map((c) => c.verdict), ["fail", "pass"]);
  assert.equal(r[0].detail, "not a url: not a URL");
  assert.match(r[1].detail, /^www\.acme\.example: proof token given/);
  assert.equal((await PROBES.web(dctx({}, {}, { "web-url": "https://x.example/", "web-skip-proof": true })))[0].verdict, "pass");
  assert.deepEqual(await PROBES.web(dctx({}, {}, { "web-privacy-url": "https://x.example/privacy" })), []);
});

// ── src/agent.ts: the session ────────────────────────────────────────────────────────────────────

function child(): ChildRun & { end(code: number | null): void; fail(e: unknown): void; killed: boolean } {
  let end!: (c: number | null) => void, fail!: (e: unknown) => void;
  const exit = new Promise<number | null>((r, j) => { end = r; fail = j; });
  const c = { exit, killed: false, end: (code: number | null) => end(code), fail: (e: unknown) => fail(e), kill() { c.killed = true; } };
  return c;
}

test("agent session: a message without a type, an ack with no auth frame, a run that cannot start or fails, stop when idle", async () => {
  const sent: string[] = [], logs: string[] = [];
  let mode: "throw" | "kid" = "throw";
  const kids: ReturnType<typeof child>[] = [];
  const s = new AgentSession({
    send: (t) => { sent.push(t); return true; },
    startRun: () => { if (mode === "throw") throw new Error("spawn EACCES"); const k = child(); kids.push(k); return k; },
    checkin: async () => { throw new Error("offline"); },
    log: (l) => logs.push(l),
    hello: { version: "0.5.3", commit: "c", runner: "server" },
  });
  s.stop();   // nothing running: a no-op
  s.onMessage("{}");
  assert.match(logs.at(-1)!, /ignored a message of type ""/);
  s.onMessage('{"type":"ack","signature":42}');
  assert.match(logs.at(-1)!, /did not sign the connection's ack/);
  s.onMessage('{"type":"run","id":"' + "x".repeat(101) + '"}');
  assert.match(logs.at(-1)!, /without a usable id/);
  s.onMessage('{"type":"run","id":"r-1"}');
  assert.match(logs.at(-1)!, /cannot start run r-1: spawn EACCES/);
  assert.deepEqual(JSON.parse(sent.at(-1)!), { type: "status", id: "r-1", state: "failed", exitCode: null });
  s.onMessage('{"type":"checkin"}'); await tick();
  assert.match(logs.at(-1)!, /check-in failed: offline/);
  mode = "kid";
  s.onMessage('{"type":"run","id":"r-2"}');
  assert.equal(s.running, "r-2");
  s.stop();
  assert.equal(kids[0].killed, true);
  kids[0].fail(new Error("killed by SIGKILL")); await tick(); await tick();
  assert.match(logs.join("\n"), /run r-2 failed: killed by SIGKILL/);
  assert.deepEqual(JSON.parse(sent.at(-1)!), { type: "status", id: "r-2", state: "failed", exitCode: null });
  assert.equal(s.running, undefined);
});

// ── src/agent.ts: the loop ───────────────────────────────────────────────────────────────────────

type FakeSocket = SocketLike & { sent: string[]; url: string; readyState: number; throwOnSend?: boolean; throwOnClose?: boolean };
function fakeIo(o: { socketThrows?: number } = {}) {
  const sockets: FakeSocket[] = [];
  const timers: { f: () => void; ms: number; kind: "timeout" | "interval"; live: boolean }[] = [];
  let stopFn: () => void = () => {}, throwsLeft = o.socketThrows ?? 0;
  const io: AgentIo = {
    socket(url) {
      if (throwsLeft > 0) { throwsLeft--; throw new Error("ENOTFOUND sos.example.test"); }
      const s = { url, readyState: 0, sent: [] as string[], onopen: null, onmessage: null, onclose: null, onerror: null,
        send(t: string) { if (s.throwOnSend) throw new Error("socket is closing"); s.sent.push(t); },
        close() { if (s.throwOnClose) throw new Error("already closed"); s.readyState = 3; } } as FakeSocket;
      sockets.push(s);
      return s;
    },
    spawnRun() { const k = child(); setImmediate(() => k.end(0)); return k; },
    onStop(f) { stopFn = f; },
    setTimeout(f, ms) { const t = { f, ms, kind: "timeout" as const, live: true }; timers.push(t); return t; },
    clearTimeout(t) { (t as { live: boolean }).live = false; },
    setInterval(f, ms) { const t = { f, ms, kind: "interval" as const, live: true }; timers.push(t); return t; },
    clearInterval(t) { (t as { live: boolean }).live = false; },
  };
  return { io, sockets, timers, stop: () => stopFn() };
}
function writeConfig(cfg: Record<string, unknown>): string {
  const d = tmp("w405-agent-");
  const p = join(d, "sagentix-collector.config.json");
  writeFileSync(p, JSON.stringify({ sources: { cloudflare: {} }, ...cfg }));
  return p;
}
const vaultKey = (dir: string, keyId: string) => keyHolderFor(dir, keyId, { env: {}, platform: "linux", runner: "server", exists: (p) => p !== DOCKER_SECRET && existsSync(p) });

test("agent: usage and config errors exit before any socket", async () => {
  const { io, sockets } = fakeIo();
  const c = capture();
  assert.equal(await agent(["--bogus"], c.deps, io), 2);
  assert.match(c.stderr.join("\n"), /usage: collector agent --config/);
  assert.equal(await agent(["--config", writeConfig({ endpoint: "https://sos.example.test", keyId: "k-1", keyFile: "/nonexistent/k.pem" })], c.deps, io), 1);
  assert.match(c.stderr.at(-1)!, /cannot read keyFile \/nonexistent\/k\.pem: ENOENT/);
  assert.equal(await agent(["--config", writeConfig({ endpoint: "https://sos.example.test" })], c.deps, io), 2);
  assert.match(c.stderr.at(-1)!, /needs keyId and keyFile/);
  const pem = generateKeyPair().privatePem;
  const e = capture({ env: { SAGENTIX_COLLECTOR_KEY: pem } });
  assert.equal(await agent(["--config", writeConfig({ endpoint: "http://sos.example.test", keyId: "k-1" })], e.deps, io), 2);
  assert.match(e.stderr.at(-1)!, /the endpoint must be https \(http only for localhost\)/);
  assert.equal(sockets.length, 0);
});

test("agent: key from the environment, sos-app on localhost, a socket that cannot open, retried, then stopped twice", async () => {
  const { io, sockets, timers, stop } = fakeIo({ socketThrows: 1 });
  const pem = generateKeyPair().privatePem;
  const c = capture({ env: { SAGENTIX_COLLECTOR_KEY: pem }, channel: undefined, channelKeys: undefined, vaultKey });
  const cfg = writeConfig({ endpoint: "http://localhost:8787", keyId: "k-1" });
  const done = agent(["--config", cfg], c.deps, io);
  await tick();
  assert.match(c.stderr.join("\n"), /agent: cannot connect: ENOTFOUND sos\.example\.test/);
  const r1 = timers.filter((t) => t.kind === "timeout" && t.live);
  assert.deepEqual(r1.map((t) => t.ms), [1000], "one retry pending");
  r1[0].live = false; r1[0].f();
  assert.equal(sockets.length, 1);
  assert.equal(sockets[0].url, "ws://localhost:8787/api/collect/connect?key=k-1");
  const s = sockets[0];
  s.readyState = 1; s.onopen!({});
  await tick(); await tick();
  // The check-in went to deps.fetch (no channel fetch given), and its answer, unsigned, verifies against no test key.
  assert.ok(c.posts.some((p) => p.url.endsWith("/api/collect/checkin")), "check-in through deps.fetch");
  // A drop without a code, then another drop while that retry is pending: one retry only.
  s.onclose!({});
  assert.match(c.stderr.join("\n"), /agent: disconnected; retrying in 1 s/, "the backoff starts again once connected");
  const pending = timers.filter((t) => t.kind === "timeout" && t.live).length;
  s.onclose!({ code: 1011, reason: "server error" });
  assert.match(c.stderr.join("\n"), /disconnected \(1011 server error\)/);
  assert.equal(timers.filter((t) => t.kind === "timeout" && t.live).length, pending, "no second retry while one waits");
  stop(); stop();
  assert.equal(await done, 0);
  assert.equal(c.stderr.filter((l) => l === "agent: stopping").length, 1, "finish runs once");
  // A retry timer firing after the stop connects nothing; a close after the stop is quiet.
  const before = sockets.length, logs = c.stderr.length;
  timers.filter((t) => t.kind === "timeout").at(-1)!.f();
  s.onclose!({ code: 1000 });
  assert.equal(sockets.length, before);
  assert.equal(c.stderr.length, logs);
});

test("agent: a send that throws, a close that throws, a key file that disappears, and logging that throws", async () => {
  const d = tmp("w405-agent-key-");
  const kp = join(d, "k.pem");
  writeFileSync(kp, generateKeyPair().privatePem, { mode: 0o600 });
  const cfg = writeConfig({ endpoint: "https://sos.example.test", keyId: "k-1", keyFile: kp });
  const { io, sockets, timers, stop } = fakeIo();
  const logs: string[] = [];
  let explode = false;
  const c = capture({ vaultKey, err: (s) => { logs.push(s); if (explode) throw new Error("stderr closed"); } });
  const done = agent(["--config", cfg], c.deps, io);
  await tick();
  const s = sockets[0];
  s.readyState = 1;
  s.throwOnSend = true;
  s.onopen!({});
  await tick(); await tick();
  assert.match(logs.join("\n"), /agent: send failed: Error: socket is closing/);
  s.throwOnSend = false;
  // A forged ack asks for a close, which throws: still no crash.
  s.throwOnClose = true;
  s.onmessage!({ data: JSON.stringify({ type: "ack", signature: "AAAA" }) });
  assert.match(logs.join("\n"), /does not verify against a pinned sos-app channel key; disconnecting/);
  // The key file is gone (rotate-key mid-write): the agent keeps the key it has and checks in anyway.
  rmSync(kp);
  const periodic = timers.find((t) => t.kind === "interval" && t.ms === 6 * 3600_000)!;
  periodic.f(); await tick(); await tick();
  assert.ok(!logs.some((l) => /key file changed/.test(l)));
  explode = true;
  s.onmessage!({ data: '{"type":"nope"}' });   // the log line throws; the agent goes on
  explode = false;
  stop();
  assert.equal(await done, 0, "closing the thrown socket in finish is swallowed too");
});

test("agent: a key that is not a PEM fails the auth frame and the check-in, logged, without ending the agent", async () => {
  const { io, sockets, stop } = fakeIo();
  const c = capture({ env: { SAGENTIX_COLLECTOR_KEY: "not a pem" }, vaultKey });
  const done = agent(["--config", writeConfig({ endpoint: "https://sos.example.test", keyId: "k-1" })], c.deps, io);
  await tick();
  sockets[0].readyState = 1; sockets[0].onopen!({});
  await tick(); await tick();
  const err = c.stderr.join("\n");
  assert.match(err, /agent: connected to https:\/\/sos\.example\.test/);
  assert.match(err, /agent: (Error|TypeError)/, "the auth frame's failure is logged");
  assert.match(err, /check-in failed|warning/);
  stop();
  assert.equal(await done, 0);
});

// ── src/refs.ts ──────────────────────────────────────────────────────────────────────────────────

const OBJ = { JAMF_URL: "https://acme.jamfcloud.com", JAMF_CLIENT_ID: "c1", JAMF_CLIENT_SECRET: "REF-SECRET-VALUE-1" };
const JAMF: Credential = { sources: ["jamf"], secrets: ["JAMF_CLIENT_SECRET"], settings: ["JAMF_URL", "JAMF_CLIENT_ID"] };
/** A fake network keyed by host and path prefix; a route gives [status, body] or a body (200); a body string is sent as is. */
function net(routes: Record<string, (url: URL, init: RequestInit) => unknown>) {
  const seen: { url: string; init: RequestInit }[] = [];
  const f = (async (u: string, init: RequestInit = {}) => {
    const url = new URL(u);
    seen.push({ url: u, init });
    const key = Object.keys(routes).find((k) => `${url.host}${url.pathname}`.startsWith(k));
    if (!key) return new Response("not here", { status: 404 });
    const out = routes[key](url, init);
    const [status, body] = Array.isArray(out) && typeof out[0] === "number" ? out as [number, unknown] : [200, out];
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
  }) as typeof fetch;
  return { f, seen };
}
const ARN = "arn:aws:secretsmanager:ca-central-1:123456789012:secret:sagentix/jamf-AbCdEf";
const AWS_ENV = { AWS_ACCESS_KEY_ID: "AKIAEXAMPLE", AWS_SECRET_ACCESS_KEY: "s" };
const KV = "https://acme-kv.vault.azure.net/secrets/sagentix-jamf";
const VAULT = { VAULT_ADDR: "https://vault.acme.example/", VAULT_TOKEN: "t" };

test("refs: a reference that is not an object, or whose id is not text, is refused before any read", async () => {
  assert.equal(refProblem(null), "a reference is an object");
  assert.equal(refProblem("aws"), "a reference is an object");
  assert.equal(refProblem({ provider: "gcp", id: 7 }), "id must be text");
  assert.match(refProblem({ provider: "gcp", id: "projects/x/secrets/s" })!, /Secret Manager name/);
  await assert.rejects(readRef({ provider: "hashicorp", id: "../x" }, VAULT, net({}).f), /the reference is not usable: a key\/value path/);
});

test("refs AWS: a binary secret is decoded; an error status, no secret, and a role whose token file is missing fail", async () => {
  let reply: unknown = { SecretBinary: Buffer.from(JSON.stringify(OBJ)).toString("base64") };
  const { f } = net({ "secretsmanager.ca-central-1.amazonaws.com/": () => reply });
  assert.deepEqual(await readRef({ provider: "aws", id: ARN }, AWS_ENV, f), OBJ);
  reply = {};
  await assert.rejects(readRef({ provider: "aws", id: ARN }, AWS_ENV, f), /AWS Secrets Manager returned no secret/);
  reply = [400, { __type: "ResourceNotFoundException" }];
  await assert.rejects(readRef({ provider: "aws", id: ARN }, AWS_ENV, f), /GetSecretValue: HTTP 400/);
  await assert.rejects(readRef({ provider: "aws", id: ARN }, { AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/r", AWS_WEB_IDENTITY_TOKEN_FILE: "/nonexistent/t" }, f),
    /cannot read AWS_WEB_IDENTITY_TOKEN_FILE/);
});

test("refs Azure: a federated token file is the client assertion; missing tokens and values are refused", async () => {
  const d = tmp("w405-azure-");
  const fed = join(d, "fed.jwt");
  writeFileSync(fed, "  eyJfederated.token.value  \n");
  let login: unknown = { access_token: "AZ" }, mi: unknown = { access_token: "MI" }, kv: unknown = { value: JSON.stringify(OBJ) };
  const { f, seen } = net({ "login.microsoftonline.com/": () => login, "169.254.169.254/": () => mi, "acme-kv.vault.azure.net/": () => kv });
  const env = { AZURE_TENANT_ID: "t", AZURE_CLIENT_ID: "c", AZURE_FEDERATED_TOKEN_FILE: fed };
  assert.deepEqual(await readRef({ provider: "azure", id: KV }, env, f), OBJ);
  const form = new URLSearchParams(String(seen[0].init.body));
  assert.equal(form.get("client_assertion"), "eyJfederated.token.value");
  assert.equal(form.get("client_assertion_type"), "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  assert.equal(form.get("client_secret"), null);
  login = {};
  await assert.rejects(readRef({ provider: "azure", id: KV }, env, f), /Azure token: no access_token/);
  mi = { token: "x" };
  await assert.rejects(readRef({ provider: "azure", id: KV }, {}, f), /Azure managed identity: no access_token/);
  mi = { access_token: "MI" }; kv = { id: "x" };
  await assert.rejects(readRef({ provider: "azure", id: KV }, {}, f), /Azure Key Vault returned no value/);
  kv = [500, "oops"];
  await assert.rejects(readRef({ provider: "azure", id: KV }, {}, f), /Azure Key Vault: HTTP 500/);
  kv = "<html>not json</html>";
  await assert.rejects(readRef({ provider: "azure", id: KV }, {}, f), /Azure Key Vault: the answer is not JSON/);
});

test("refs GCP: a service-account key file signs for a token; a bad key, no metadata token or no payload fail", async () => {
  const d = tmp("w405-gcp-");
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const key = join(d, "sa.json");
  writeFileSync(key, JSON.stringify({ client_email: "reader@acme-prod.iam.gserviceaccount.com", private_key: privateKey.export({ type: "pkcs8", format: "pem" }) }));
  let meta: unknown = { access_token: "GCE" }, sm: unknown = { payload: { data: Buffer.from(JSON.stringify(OBJ)).toString("base64") } };
  const { f, seen } = net({ "oauth2.googleapis.com/token": () => ({ access_token: "SA-TOKEN", expires_in: 3600 }), "metadata.google.internal/": () => meta,
                           "secretmanager.googleapis.com/": () => sm });
  const id = "projects/acme-prod/secrets/sagentix-jamf";
  assert.deepEqual(await readRef({ provider: "gcp", id }, { GCP_SA_KEY_FILE: key }, f), OBJ);
  const smCall = seen.find((x) => x.url.startsWith("https://secretmanager"))!;
  assert.equal((smCall.init.headers as Record<string, string>).authorization, "Bearer SA-TOKEN");
  assert.ok(!seen.some((x) => x.url.includes("metadata.google.internal")), "the key file, not the metadata server");
  await assert.rejects(readRef({ provider: "gcp", id }, { GCP_SA_KEY_FILE: join(d, "absent.json") }, f), /not a readable service account key/);
  meta = {};
  await assert.rejects(readRef({ provider: "gcp", id }, {}, f), /Google metadata server: no access_token/);
  meta = { access_token: "GCE" }; sm = { payload: {} };
  await assert.rejects(readRef({ provider: "gcp", id }, {}, f), /Secret Manager returned no payload/);
});

test("refs HashiCorp: no token (an AppRole that gives none), no key/value data, and an object that is not one", async () => {
  let data: unknown = { data: { data: OBJ } };
  const { f, seen } = net({ "vault.acme.example/v1/auth/approle/login": () => ({ auth: {} }), "vault.acme.example/v1/secret/data/": () => data });
  const ref = { provider: "hashicorp" as const, id: "secret/sagentix/jamf" };
  await assert.rejects(readRef(ref, { VAULT_ADDR: "https://vault.acme.example", VAULT_ROLE_ID: "r", VAULT_SECRET_ID: "s" }, f), /no Vault token/);
  await assert.rejects(readRef(ref, { VAULT_ADDR: "https://vault.acme.example" }, f), /no Vault token/);
  assert.deepEqual(await readRef(ref, VAULT, f), OBJ);
  assert.equal(seen.at(-1)!.url, "https://vault.acme.example/v1/secret/data/sagentix/jamf", "the trailing slash of VAULT_ADDR is cut");
  assert.equal((seen.at(-1)!.init.headers as Record<string, string>)["X-Vault-Namespace"], undefined);
  data = { data: { data: null } };
  await assert.rejects(readRef(ref, VAULT, f), /Vault returned no key\/value data/);
  const aws = (s: string) => net({ "secretsmanager.ca-central-1.amazonaws.com/": () => ({ SecretString: s }) }).f;
  await assert.rejects(readRef({ provider: "aws", id: ARN }, AWS_ENV, aws("not json")), /not a JSON object of names and values/);
  await assert.rejects(readRef({ provider: "aws", id: ARN }, AWS_ENV, aws("[1,2]")), /not a JSON object of names and values/);
  assert.deepEqual(await readRef({ provider: "aws", id: ARN }, AWS_ENV, aws(JSON.stringify({ A: "x", N: 3, O: {} }))), { A: "x" }, "only text values are kept");
});

test("refs required: every list may be absent; a secret's alternative and a file named by an alternative count", () => {
  assert.deepEqual(required({ sources: ["x"] }).all, []);
  assert.deepEqual(required({ sources: ["x"] }).missing({}), []);
  const c: Credential = { sources: ["gcp"], secrets: ["GCP_ACCESS_TOKEN"], files: ["GCP_SA_KEY_FILE"], instead: { GCP_ACCESS_TOKEN: "GCP_SA_KEY_FILE" } };
  const r = required(c);
  assert.deepEqual(r.all, ["GCP_ACCESS_TOKEN", "GCP_SA_KEY_FILE"]);
  assert.deepEqual(r.missing({ GCP_SA_KEY_FILE: "{}" }), [], "the alternative stands in for the token");
  assert.deepEqual(r.missing({}), ["GCP_ACCESS_TOKEN"], "a file that is an alternative is never itself missing");
});

test("refs applyRefs: an unknown connector is skipped; a read that throws text is a warning; an alternative file is written; empty optional values are left out", async () => {
  const d = tmp("w405-apply-");
  const thrower = (async () => { throw "network down"; }) as unknown as typeof fetch;
  const ref = { provider: "hashicorp", id: "secret/sagentix/jamf" };
  const a = await applyRefs(d, { jamf: ref, ghost: ref }, { jamf: JAMF }, { ...VAULT }, thrower);
  assert.deepEqual(a.warnings, ["jamf: its secret in your vault could not be read: network down"]);
  assert.equal(a.used.length, 0);
  a.cleanup();
  const gcp: Credential = { sources: ["gcp"], secrets: ["GCP_ACCESS_TOKEN"], instead: { GCP_ACCESS_TOKEN: "GCP_SA_KEY_FILE" }, optional: { GCP_PROJECT_HINT: "" } };
  const { f } = net({ "vault.acme.example/v1/secret/data/": () => ({ data: { data: { GCP_SA_KEY_FILE: "{\"k\":1}\n-----BEGIN PRIVATE KEY-----", GCP_PROJECT_HINT: "" } } }) });
  const b = await applyRefs(d, { gcp: ref }, { gcp }, { ...VAULT, GCP_PROJECT_HINT: "local" }, f);
  assert.deepEqual(b.warnings, []);
  assert.deepEqual(b.used, ["GCP_SA_KEY_FILE"]);
  assert.equal(b.env.GCP_PROJECT_HINT, undefined, "the local value is dropped, the empty one not used");
  assert.ok(existsSync(b.env.GCP_SA_KEY_FILE!));
  assert.ok(b.secrets.includes("-----BEGIN PRIVATE KEY-----"), "each long line of a secret is scrubbed too");
  b.cleanup();
  assert.equal(existsSync(b.env.GCP_SA_KEY_FILE!), false);
});

// ── src/sources/directory.ts ─────────────────────────────────────────────────────────────────────

test("directory Okta: an error answer, a non-array body, a user without id, and SUSPENDED", async () => {
  const e = await oktaDirectory(api({ "/api/v1/users": res(401, { errorSummary: "Invalid token" }) })).lookup("a@x.example");
  assert.equal(e.state, "error");
  assert.match((e as { why: string }).why, /^Okta user search: HTTP 401: Invalid token/);
  assert.equal((await oktaDirectory(api({ "/api/v1/users": res(200, { users: [] }) })).lookup("a@x.example")).state, "error");
  assert.deepEqual(await oktaDirectory(api({ "/api/v1/users": res(200, [{ status: "SUSPENDED" }]) })).lookup("a@x.example"),
    { state: "disabled", id: "?", at: undefined, how: "Okta status SUSPENDED" });
  const calls: string[] = [];
  await oktaDirectory(api({ "/api/v1/users": res(200, []) }, calls)).lookup('e"vil\\@x.example');
  assert.match(decodeURIComponent(calls[0]), /profile\.email eq "evil@x\.example"/, "quotes and backslashes are dropped");
});

test("directory Entra: an error, a disable with no audit event or a refused audit, a deleted user without id, and a non-object body", async () => {
  assert.equal((await entraDirectory(api({ "/users": res(403, { error: { message: "denied" } }) })).lookup("a@x.example")).state, "error");
  const noAudit = entraDirectory(api({ "/users": res(200, { value: [{ accountEnabled: false }] }), "/auditLogs/directoryAudits": res(403, {}) }));
  assert.deepEqual(await noAudit.lookup("a@x.example"), { state: "disabled", id: "?", at: undefined, how: "Entra accountEnabled false" });
  const empty = entraDirectory(api({ "/users": res(200, { value: [{ id: "u1", accountEnabled: false }] }), "/auditLogs/directoryAudits": res(200, { value: [] }) }));
  assert.equal((await empty.lookup("a@x.example") as { at?: string }).at, undefined);
  const deleted = entraDirectory(api({ "/users": res(200, "not an object"), "/directory/deletedItems/microsoft.graph.user": res(200, { value: [{ deletedDateTime: "2026-10-02T00:00:00Z" }] }) }));
  assert.deepEqual(await deleted.lookup("a@x.example"), { state: "deleted", id: "?", at: "2026-10-02T00:00:00Z", how: "Entra deleted user" });
  const refused = entraDirectory(api({ "/users": res(200, { value: [] }), "/directory/deletedItems/microsoft.graph.user": res(403, {}) }));
  assert.deepEqual(await refused.lookup("a@x.example"), { state: "absent" });
});

test("directory Google: archived, a user without id, a refused or empty Reports API, and an event without a time", async () => {
  assert.deepEqual(await googleDirectory(api({ "/admin/directory/v1/users/": res(200, { archived: true }) })).lookup("a@x.example"),
    { state: "disabled", id: "?", how: "Google archived" });
  const gone = (reports: HttpResponse) => googleDirectory(api({ "/admin/directory/v1/users/": res(404, {}), "/admin/reports/": reports }));
  assert.deepEqual(await gone(res(403, {})).lookup("a@x.example"), { state: "absent" });
  assert.deepEqual(await gone(res(200, { items: [] })).lookup("a@x.example"), { state: "absent" });
  assert.deepEqual(await gone(res(200, { items: [{ id: "flat" }] })).lookup("a@x.example"), { state: "deleted", at: undefined, how: "Google DELETE_USER event" });
});

test("directory JumpCloud: an error, no results, a user by state alone, and an active one without id", async () => {
  assert.match((await jumpcloudDirectory(api({ "/systemusers": res(401, { message: "Unauthorized" }) })).lookup("a@x.example") as { why: string }).why, /^JumpCloud user lookup: HTTP 401/);
  assert.deepEqual(await jumpcloudDirectory(api({ "/systemusers": res(200, { totalCount: 0 }) })).lookup("a@x.example"), { state: "absent" });
  assert.deepEqual(await jumpcloudDirectory(api({ "/systemusers": res(200, { results: [{ _id: "j1", state: "SUSPENDED" }] }) })).lookup("a@x.example"),
    { state: "disabled", id: "j1", how: "JumpCloud suspended (no time recorded)" });
  assert.deepEqual(await jumpcloudDirectory(api({ "/systemusers": res(200, { results: [{ state: "ACTIVATED" }] }) })).lookup("a@x.example"), { state: "active", id: "?" });
});

test("directoryFor: one directory per provider per run; injected, null and environment clients; an unknown provider", async () => {
  const sctx = (clients: Record<string, unknown>, env: NodeJS.ProcessEnv = {}, opts: SourceContext["opts"] = {}): SourceContext =>
    ({ opts, env, clients, now: NOW, warn: () => {} });
  const calls: string[] = [];
  const okta = api({ "/api/v1/users": res(200, [{ id: "00u1", status: "ACTIVE" }]) }, calls);
  const run = sctx({ okta, entra: api({ "/users": res(200, { value: [{ id: "e1" }] }) }), google: api({ "/admin/directory/v1/users/": res(200, { id: "g1" }) }),
                     jumpcloud: api({ "/systemusers": res(200, { results: [{ _id: "j1" }] }) }) });
  const d = directoryFor("okta", run);
  assert.equal(directoryFor("okta", run), d, "the same directory for the whole run");
  assert.deepEqual(await (d as { lookup(e: string): Promise<unknown> }).lookup("A@x.example"), { state: "active", id: "00u1" });
  await (d as { lookup(e: string): Promise<unknown> }).lookup("a@X.example");
  assert.equal(calls.length, 1, "an email is looked up once, whatever its case");
  for (const [idp, id] of [["entra", "e1"], ["google_workspace", "g1"], ["jumpcloud", "j1"]] as const) {
    const x = directoryFor(idp, run);
    assert.equal(typeof x, "object", idp);
    assert.deepEqual(await (x as { lookup(e: string): Promise<unknown> }).lookup("a@x.example"), { state: "active", id }, idp);
  }
  assert.equal(directoryFor("okta", sctx({ okta: null })), "no okta client");
  assert.match(directoryFor("ldap", sctx({})) as string, /^unknown identity provider "ldap"; one of okta, entra, google_workspace, jumpcloud, atlassian, slack$/);
  assert.match(directoryFor("okta", sctx({})) as string, /OKTA_DOMAIN/);
  assert.match(directoryFor("entra", sctx({})) as string, /are not all set/);
  assert.equal(typeof directoryFor("google_workspace", sctx({})), "string");
  assert.match(directoryFor("jumpcloud", sctx({})) as string, /is not set/);
  assert.match(directoryFor("jumpcloud", sctx({}, { JUMPCLOUD_API_KEY: "k" }, { "jumpcloud-region": "mars" })) as string, /--jumpcloud-region must be one of/);
  // Built from the environment (no call made here): an object, kept per region and organization.
  const envRun = sctx({}, { JUMPCLOUD_API_KEY: "k" }, { "jumpcloud-region": "eu", "jumpcloud-org-id": "org-1" });
  const j = directoryFor("jumpcloud", envRun);
  assert.equal(typeof j, "object");
  assert.equal((j as { idp: string }).idp, "jumpcloud");
});

// ── src/deliveries.ts ────────────────────────────────────────────────────────────────────────────

const CREDS: Record<string, Credential> = {
  jamf: { sources: ["jamf"], secrets: ["JAMF_CLIENT_SECRET"], settings: ["JAMF_URL", "JAMF_CLIENT_ID"] },
  google_workspace: { sources: ["google_workspace"], files: ["GOOGLE_SA_KEY_FILE"], settings: ["GOOGLE_ADMIN_EMAIL"] },
  stripe: { sources: ["stripe"], secrets: ["STRIPE_API_KEY"] },
  gcp: { sources: ["gcp"], secrets: ["GCP_ACCESS_TOKEN"], instead: { GCP_ACCESS_TOKEN: "GCP_SA_KEY_FILE" }, optional: { GCP_REGION: "" } },
};
const now = () => new Date("2026-11-01T12:00:00Z");
function setup(creds: unknown = CREDS, test?: boolean) {
  const dir = tmp("w405-deliveries-");
  const configPath = join(dir, "sagentix-collector.config.json");
  if (creds !== null) writeFileSync(configPath, "﻿" + JSON.stringify({ endpoint: "https://sos.example.test", keyId: "k-1", sources: {}, credentials: creds }));
  const holder = vaultKey(dir, "k-1");
  const logs: string[] = [];
  const b = vaultBridge({ configPath, keyId: "k-1", holder, now, log: (s) => logs.push(s),
    ...(test ? { test: async () => ({ exit: 0, passed: 1, failed: 0, skipped: 0, errors: [] }) } : {}) });
  return { dir, configPath, b, logs };
}
const find = (r: DeliveryResult[], id: string) => r.find((x) => x.id === id)!;

test("deliveries: settingsOf and credentialsIn read alternatives and optional settings; an unreadable config has none", () => {
  assert.deepEqual(settingsOf(CREDS, "GCP_SA_KEY_FILE"), ["GCP_REGION"]);
  assert.deepEqual(settingsOf(CREDS, "STRIPE_API_KEY"), []);
  const t = setup();
  assert.deepEqual(Object.keys(credentialsIn(t.configPath)), Object.keys(CREDS), "a byte-order mark is allowed");
  assert.deepEqual(credentialsIn(join(t.dir, "absent.json")), {});
  writeFileSync(join(t.dir, "nocreds.json"), "{}");
  assert.deepEqual(credentialsIn(join(t.dir, "nocreds.json")), {});
});

test("deliveries: without a config there is nothing to read and no sealing key; a damaged vault is reported, not thrown", () => {
  const none = setup(null);
  const s = none.b.summary();
  assert.equal(s.sealKey, null);
  assert.deepEqual(s.credentials, {});
  const t = setup();
  writeFileSync(join(t.dir, VAULT_FILE), JSON.stringify({ format: "something-else" }));
  const bad = t.b.summary();
  assert.match(bad.error!, /is not a collector vault/);
  assert.deepEqual(bad.entries, []);
});

test("deliveries apply: not a list, malformed entries, a secret with no settings, a missing connector, garbage sealed data", async () => {
  const t = setup();
  assert.deepEqual(await t.b.apply({ id: "x" }, { agent: false }), []);
  assert.deepEqual(await t.b.apply([null, "x", { id: 5 }, { id: "bad id!" }], { agent: false }), [], "skipped without a word");
  const pub = t.b.summary().sealKey!;
  const sealed = await sealInBrowser(pub, "k-1", "STRIPE_API_KEY", "secret", "rk_live_STRIPE-VALUE-0001");
  const { bind: _b, ...unbound } = sealed;
  const r = await t.b.apply([
    { id: "s1", op: "set", name: "STRIPE_API_KEY", kind: "secret", sealed: unbound },
    { id: "s2", op: "set-ref" },
    { id: "s3", op: "test" },
    { id: "s4", op: "set", name: "STRIPE_API_KEY", kind: "secret", sealed: { ...sealed, data: Buffer.from("x".repeat(40)).toString("base64") } },
  ], { agent: false });
  assert.equal(find(r, "s1").ok, true, "a connector with no settings binds to none");
  assert.equal(find(r, "s2").error, " is not a connector of this collector");
  assert.equal(r.some((x) => x.id === "s3"), false, "a test is left for the agent");
  assert.match(find(r, "s4").error!, /does not open with this collector's key/);
  const agentRun = setup(CREDS, true);
  assert.equal(find(await agentRun.b.apply([{ id: "t", op: "test" }], { agent: true }), "t").error, " is not a connector of this collector");
});

test("deliveries import-env: absolute file paths, a missing file, a value too large, and nothing to move leaves the file alone", async () => {
  const t = setup();
  const abs = join(t.dir, "abs-sa.json");
  writeFileSync(abs, "{\"private_key\":\"y\"}");
  writeFileSync(join(t.dir, ENV_FILE), `export GOOGLE_SA_KEY_FILE="${abs}"\nGCP_SA_KEY_FILE=missing.json\nGOOGLE_ADMIN_EMAIL=${"a".repeat(MAX_VALUE + 1)}\n`);
  const r = find(await t.b.apply([{ id: "i", op: "import-env" }], { agent: false }), "i");
  assert.equal(r.ok, false);
  assert.deepEqual(r.moved, ["GOOGLE_SA_KEY_FILE"]);
  assert.deepEqual(r.leftFiles, [abs]);
  assert.match(r.error!, /GCP_SA_KEY_FILE: the file it names is missing or too large/);
  assert.match(r.error!, /GOOGLE_ADMIN_EMAIL: the value is larger than 64 KiB/);
  assert.match(t.logs.join("\n"), /vault: 1 value\(s\) moved from sagentix-collector\.env/);
  const big = setup();
  writeFileSync(join(big.dir, "big.json"), "x".repeat(MAX_VALUE + 1));
  writeFileSync(join(big.dir, ENV_FILE), "GOOGLE_SA_KEY_FILE=big.json\n");
  const r2 = find(await big.b.apply([{ id: "j", op: "import-env" }], { agent: false }), "j");
  assert.deepEqual(r2.moved, []);
  assert.match(r2.error!, /missing or too large/);
  assert.equal(existsSync(join(big.dir, ENV_FILE)), true, "nothing moved, nothing rewritten");
});

test("deliveries ack: a refused acknowledgement and a failed one are warnings, never thrown", async () => {
  const { privatePem } = generateKeyPair();
  const t = setup();
  const s = t.b.summary();
  const logs: string[] = [];
  const posted: string[] = [];
  const refusing = (async (u: string) => { posted.push(u); return new Response("no", { status: 503 }); }) as unknown as typeof fetch;
  await ack({ origin: "https://sos.example.test", keyId: "k-1", pem: privatePem, fetch: refusing }, [{ id: "d", ok: true }], s, (x) => logs.push(x));
  assert.deepEqual(posted, ["https://sos.example.test/api/collect/vault/ack"]);
  assert.equal(logs[0], "warning: vault ack: HTTP 503");
  const down = (async () => { throw new Error("ECONNREFUSED"); }) as unknown as typeof fetch;
  await ack({ origin: "https://sos.example.test", keyId: "k-1", pem: privatePem, fetch: down }, [], s, (x) => logs.push(x));
  assert.equal(logs[1], "warning: vault ack failed: ECONNREFUSED");
  const ok200 = (async () => new Response("{}", { status: 200 })) as unknown as typeof fetch;
  await ack({ origin: "https://sos.example.test", keyId: "k-1", pem: privatePem, fetch: ok200 }, [], s, (x) => logs.push(x));
  assert.equal(logs.length, 2, "a 200 says nothing");
});
