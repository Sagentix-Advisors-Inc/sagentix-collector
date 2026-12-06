// Audit-event forwarding for log correlation (src/forward.ts, `collector forward`, the agent's 5-minute timer;
// Sagentix SIEM P07, 2026-12-06). Nothing here touches the network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { generateKeyPairSync } from "node:crypto";
import {
  EVENTS_FORMAT, EVENTS_PATH, FIRST_LOOKBACK_MS, MAX_PUSH_EVENTS, OVERLAP_MS, STATE_FILE, bodies, categoryOf, cloudflareAudit, entraAudit, entraSignIn,
  googleActivity, opOf, readAll, readState, writeState, type Event, type SourceRead,
} from "../src/forward.ts";
import { fakeRest, res } from "./rest_fakes.ts";
import { NOW, capture, verifiesV2 } from "./helpers.ts";
import { main } from "../src/cli.ts";
import { agent, FORWARD_MS, FORWARD_OFF_MS, type AgentIo, type ChildRun } from "../src/agent.ts";
import type { CloudflareApi } from "../src/sources/cloudflare/api.ts";

const SELF = new Set(["collector-app-id"]);

test("opOf and categoryOf read the provider's own verbs and words", () => {
  assert.equal(opOf("Add member to role"), "write");
  assert.equal(opOf("List users"), "read");
  assert.equal(opOf("Sign-in"), undefined);
  assert.equal(categoryOf("Add member to role", "Global Administrator"), "admin_role_change");
  assert.equal(categoryOf("Add service principal credentials", "app"), "token_change");
  assert.equal(categoryOf("Consent to application", "app"), "scope_grant");
  assert.equal(categoryOf("AUTHORIZE_API_CLIENT"), "scope_grant");
  assert.equal(categoryOf("Update diagnostic setting"), "audit_tamper");
  assert.equal(categoryOf("Update account.audit_log retention"), "audit_tamper");
  assert.equal(categoryOf("Create account.audit_log retention"), "", "turning retention on is not tampering");
  assert.equal(categoryOf("Create members.member"), "admin_role_change", "a Cloudflare account member");
  assert.equal(categoryOf("List roles"), "", "a read changes nothing");
  assert.equal(categoryOf("Sign-in", "Office"), "");
});

test("Entra directory audit and sign-in rows become sagentix-event/1 rows", () => {
  const a = entraAudit({ id: "a1", activityDateTime: "2026-10-15T11:00:00Z", activityDisplayName: "Add member to role", category: "RoleManagement", result: "success",
    initiatedBy: { user: { userPrincipalName: "admin@contoso.example", ipAddress: "198.51.100.7" } }, targetResources: [{ userPrincipalName: "bob@contoso.example" }] }, SELF)!;
  assert.deepEqual({ ...a, raw: a.raw }, { schema: "sagentix-event/1", time: "2026-10-15T11:00:00.000Z", source: "entra_audit", event_id: "a1", class: "account_change",
    actor: "admin@contoso.example", actor_type: "user", ip: "198.51.100.7", action: "Add member to role", resource: "bob@contoso.example", outcome: "success",
    summary: "admin@contoso.example: Add member to role on bob@contoso.example", ref: "entra_audit:a1", user_agent: "", country: "", raw: { category: "admin_role_change", op: "write" } });
  const app = entraAudit({ id: "a2", activityDateTime: "2026-10-15T11:00:00Z", activityDisplayName: "Update application", result: "failure", initiatedBy: { app: { appId: "collector-app-id" } } }, SELF)!;
  assert.equal(app.actor_type, "service");
  assert.equal(app.outcome, "failure");
  assert.deepEqual(app.raw, { op: "write", self: true }, "a write by the collector's own app is marked");
  assert.equal(entraAudit({ id: "x" }, SELF), null, "no time, no row");
  const s = entraSignIn({ id: "s1", createdDateTime: "2026-10-15T11:01:00Z", userPrincipalName: "bob@contoso.example", appDisplayName: "Office", ipAddress: "203.0.113.4",
    status: { errorCode: 50126, failureReason: "Invalid username or password" }, location: { countryOrRegion: "ca" } }, SELF)!;
  assert.equal(s.class, "authentication");
  assert.equal(s.outcome, "failure");
  assert.equal(s.country, "CA");
  assert.match(s.summary, /failed \(Invalid username or password\)/);
  assert.equal(entraSignIn({ id: "s2", createdDateTime: "2026-10-15T11:01:00Z", status: { errorCode: 0 } }, SELF)!.outcome, "success");
  assert.equal(entraSignIn({ id: "s3", createdDateTime: "2026-10-15T11:01:00Z" }, SELF)!.outcome, "unknown");
  assert.equal(entraSignIn({}, SELF), null);
});

test("Google admin and login activities become one row per event", () => {
  const rows = googleActivity("login", { id: { time: "2026-10-15T10:00:00.000Z", uniqueQualifier: "q1" }, actor: { email: "a@corp.example" }, ipAddress: "192.0.2.5",
    networkInfo: { regionCode: "CA" }, events: [{ name: "login_failure", parameters: [] }, { name: "login_success" }] }, SELF);
  assert.deepEqual(rows.map((r) => [r.event_id, r.outcome, r.class, r.country]), [["q1-0", "failure", "authentication", "CA"], ["q1-1", "success", "authentication", "CA"]]);
  const admin = googleActivity("admin", { id: { time: "2026-10-15T10:00:00Z", uniqueQualifier: "q2" }, actor: { callerType: "KEY", key: "svc" },
    events: [{ name: "ASSIGN_ROLE", parameters: [{ name: "ROLE_NAME", value: "_SEED_ADMIN_ROLE" }, { name: "USER_EMAIL", value: "b@corp.example" }] }] }, SELF);
  assert.equal(admin[0].actor_type, "token");
  assert.equal(admin[0].resource, "b@corp.example");
  assert.equal(admin[0].raw.category, "admin_role_change");
  assert.deepEqual(googleActivity("admin", { id: {} }, SELF), []);
});

test("Cloudflare audit log v2 rows keep the actor, address, user agent and result", () => {
  const r = cloudflareAudit({ id: "c1", action: { time: "2026-10-15T09:00:00Z", type: "create", result: "success", description: "token" },
    actor: { email: "ops@corp.example", type: "user", context: "api_token", ip_address: "2001:db8::1" }, resource: { product: "api_tokens", type: "token", id: "t-9" },
    raw: { user_agent: "curl/8.1" } }, SELF)!;
  assert.equal(r.action, "Create api_tokens.token");
  assert.equal(r.actor_type, "token");
  assert.equal(r.ip, "2001:db8::1");
  assert.equal(r.user_agent, "curl/8.1");
  assert.equal(r.raw.category, "token_change");
  assert.equal(r.class, "account_change");
  assert.equal(cloudflareAudit({ id: "c2", action: { time: "2026-10-15T09:00:00Z", type: "view", result: "failure" }, actor: { type: "system" }, resource: {} }, SELF)!.outcome, "failure");
  assert.equal(cloudflareAudit({ id: "c3", action: {} }, SELF), null);
});

const graph = "https://graph.microsoft.com/v1.0";
function cf(pages: Record<string, unknown>[], calls: string[] = [], status = 200): CloudflareApi {
  let n = 0;
  return { async get(path: string) { calls.push(path); const b = pages[Math.min(n++, pages.length - 1)]; return { status, body: b }; } };
}

test("readAll pages each provider from its cursor, reports errors per source, and moves only the good cursors", async () => {
  const calls: string[] = [];
  const entra = fakeRest(graph, {
    "/auditLogs/directoryAudits": (_u, n) => res(200, n === 1
      ? { value: [{ id: "a1", activityDateTime: "2026-10-15T11:00:00Z", activityDisplayName: "Add member to role" }], "@odata.nextLink": `${graph}/auditLogs/directoryAudits?page=2` }
      : { value: [{ id: "a2", activityDateTime: "2026-10-15T11:02:00Z", activityDisplayName: "Update user" }] }),
    "/auditLogs/signIns": res(403, { error: { code: "Authorization_RequestDenied" } }),
  }, calls);
  const google = fakeRest("https://admin.googleapis.com", {
    "/admin/reports/v1/activity/users/all/applications/admin": (_u, n) => res(200, n === 1 ? { items: [{ id: { time: "2026-10-15T10:00:00Z", uniqueQualifier: "g" }, events: [{ name: "CREATE_USER" }] }], nextPageToken: "p2" } : { items: [] }),
    "/admin/reports/v1/activity/users/all/applications/login": res(200, {}),
  }, calls);
  const cfCalls: string[] = [];
  const reads = await readAll({ entra, google, cloudflare: cf([{ success: true, result: [{ id: "c1", action: { time: "2026-10-15T09:00:00Z", type: "update" }, actor: {}, resource: {} }], result_info: { cursor: "nx" } },
    { success: true, result: [], result_info: {} }], cfCalls) },
    { sources: ["entra", "google_workspace", "cloudflare"], cloudflareAccounts: ["acc1"], googleCustomer: "C01", selfIds: [], now: NOW,
      cursors: { entra_audit: "2026-10-15T11:30:00.000Z" } });
  const by = Object.fromEntries(reads.map((r) => [r.source, r]));
  assert.deepEqual(Object.keys(by), ["entra_audit", "entra_signin", "google_workspace:admin", "google_workspace:login", "cloudflare_audit"]);
  assert.equal(by.entra_audit.events.length, 2);
  assert.equal(by.entra_audit.cursor, NOW.toISOString());
  assert.match(calls[0], new RegExp(`activityDateTime ge ${new Date(Date.parse("2026-10-15T11:30:00Z") - OVERLAP_MS).toISOString()}`.replace(/ /g, "%20").replace(/:/g, "%3A")), "from the cursor less the overlap");
  assert.equal(by.entra_signin.status, "error");
  assert.equal(by.entra_signin.cursor, "", "a failed source keeps its old cursor");
  assert.ok(calls.some((c) => c.includes(`startTime=${encodeURIComponent(new Date(NOW.getTime() - FIRST_LOOKBACK_MS).toISOString())}`)), "a first read looks back an hour");
  assert.ok(calls.some((c) => c.includes("customerId=C01") && c.includes("pageToken=p2")));
  assert.equal(by["google_workspace:admin"].events.length, 1);
  assert.equal(by.cloudflare_audit.events.length, 1);
  assert.ok(cfCalls[1].includes("cursor=nx") && cfCalls[0].startsWith("/accounts/acc1/logs/audit?since="));
});

test("readAll says why a source could not be read", async () => {
  const reads = await readAll({ entra: "ENTRA_TENANT_ID is not set", cloudflare: cf([{ success: false }], [], 403) },
    { sources: ["entra", "google_workspace", "cloudflare"], cloudflareAccounts: ["a"], selfIds: [], now: NOW, cursors: {} });
  assert.deepEqual(reads.map((r) => [r.source, r.status, r.error]), [
    ["entra_audit", "error", "ENTRA_TENANT_ID is not set"], ["entra_signin", "error", "ENTRA_TENANT_ID is not set"],
    ["google_workspace:admin", "error", "no Google client"], ["google_workspace:login", "error", "no Google client"], ["cloudflare_audit", "error", "HTTP 403"]]);
  const noAccount = await readAll({ cloudflare: cf([]) }, { sources: ["cloudflare"], cloudflareAccounts: [], selfIds: [], now: NOW, cursors: {} });
  assert.match(noAccount[0].error!, /no account id/);
  const thrown = await readAll({ entra: { get: async () => { throw new Error("socket hang up"); } } }, { sources: ["entra"], cloudflareAccounts: [], selfIds: [], now: NOW, cursors: { entra_audit: "x" } });
  assert.equal(thrown[0].error, "socket hang up");
});

test("bodies split at the push limit and list every source read in each", () => {
  const ev = (i: number) => ({ event_id: String(i) }) as unknown as Event;
  const reads: SourceRead[] = [{ source: "entra_audit", status: "ok", events: Array.from({ length: MAX_PUSH_EVENTS + 1 }, (_, i) => ev(i)), cursor: "" },
    { source: "cloudflare_audit", status: "error", error: "HTTP 403", events: [], cursor: "" }];
  const b = bodies(reads, NOW, 5).map((x) => JSON.parse(new TextDecoder().decode(x)));
  assert.equal(b.length, 2);
  assert.equal(b[0].format, EVENTS_FORMAT);
  assert.deepEqual(b.map((x) => x.events.length), [MAX_PUSH_EVENTS, 1]);
  assert.deepEqual(b[1].sources, [{ source: "entra_audit", cadenceMinutes: 5, status: "ok" }, { source: "cloudflare_audit", cadenceMinutes: 5, status: "error", error: "HTTP 403" }]);
  assert.equal(bodies([], NOW, 5).length, 1, "a quiet run still reports");
});

test("the cursor file is private and survives a bad file", () => {
  const dir = mkdtempSync(join(tmpdir(), "fwd-state-"));
  assert.deepEqual(readState(dir), {});
  writeState(dir, { entra_audit: "2026-10-15T12:00:00.000Z" }, NOW);
  assert.deepEqual(readState(dir), { entra_audit: "2026-10-15T12:00:00.000Z" });
  writeFileSync(join(dir, STATE_FILE), "{not json");
  assert.deepEqual(readState(dir), {});
});

// ── The command ──────────────────────────────────────────────────────────────────────────────────────────────

function setup(status = 202, text = '{"accepted":1}') {
  const dir = mkdtempSync(join(tmpdir(), "fwd-cli-"));
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(join(dir, "k.pem"), privateKey.export({ type: "pkcs8", format: "pem" }));
  const cfg = join(dir, "c.json");
  writeFileSync(cfg, JSON.stringify({ endpoint: "https://sos.example.test", keyId: "k-1", keyFile: join(dir, "k.pem"), sources: { cloudflare: { account: ["acc1"] } } }));
  const posted: { path: string; body: string; headers: Record<string, string> }[] = [];
  const provider = (async (url: string | URL | Request) => {
    const u = String(url);
    if (u.includes("/logs/audit")) return new Response(JSON.stringify({ success: true, result: [{ id: "c1", action: { time: "2026-10-15T11:59:00Z", type: "create" },
      actor: { email: "ops@corp.example", type: "user" }, resource: { product: "members", type: "member" } }], result_info: {} }), { status: 200 });
    return new Response("{}", { status: 404 });
  }) as typeof fetch;
  const c = capture({
    fetch: provider, env: { CLOUDFLARE_API_TOKEN_READONLY: "cf-token-123456" },
    channel: (async (url: string | URL | Request, init?: RequestInit) => {
      posted.push({ path: new URL(String(url)).pathname, body: String(init?.body instanceof Uint8Array ? new TextDecoder().decode(init.body) : init?.body), headers: init?.headers as Record<string, string> });
      return new Response(text, { status });
    }) as typeof fetch,
  });
  const pub = publicKey.export({ type: "spki", format: "der" }).subarray(12).toString("base64");
  return { dir, cfg, c, posted, pub };
}

test("collector forward reads the cursor, signs one push to /api/collect/events, then moves the cursor", async () => {
  const { dir, cfg, c, posted, pub } = setup();
  assert.equal(await main(["forward", "--config", cfg], c.deps), 0);
  assert.equal(posted.length, 1);
  assert.equal(posted[0].path, EVENTS_PATH);
  const body = JSON.parse(posted[0].body);
  assert.equal(body.events.length, 1);
  assert.equal(body.events[0].tenant_id, undefined, "the collector never names the organization");
  assert.equal(body.events[0].raw.category, "admin_role_change");
  assert.deepEqual(body.sources, [{ source: "cloudflare_audit", cadenceMinutes: 1440, status: "ok" }]);
  assert.ok(verifiesV2(pub, posted[0].headers, "POST", EVENTS_PATH, new TextEncoder().encode(posted[0].body)));
  assert.deepEqual(readState(dir), { cloudflare_audit: NOW.toISOString() });
  assert.match(c.stdout.join("\n"), /"forwarded":1/);
  assert.ok(!c.stderr.join("\n").includes("cf-token-123456"));
});

test("collector forward stops on LOGCORR_OFF without moving the cursor, and reports a refusal", async () => {
  const off = setup(409, '{"code":"LOGCORR_OFF"}');
  assert.equal(await main(["forward", "--config", off.cfg], off.c.deps), 3);
  assert.equal(existsSync(join(off.dir, STATE_FILE)), false);
  assert.match(off.c.stderr.join("\n"), /log correlation is off/);
  const bad = setup(400, '{"error":"format"}');
  assert.equal(await main(["forward", "--config", bad.cfg], bad.c.deps), 4);
  const down = setup(503, "down");
  assert.equal(await main(["forward", "--config", down.cfg], down.c.deps), 1);
});

test("collector forward needs a key, an endpoint and a source it can forward", async () => {
  const c = capture();
  assert.equal(await main(["forward", "--source", "cloudflare"], c.deps), 2);
  assert.equal(await main(["forward", "--endpoint", "https://sos.example.test", "--source", "cloudflare"], c.deps), 2);
  const dir = mkdtempSync(join(tmpdir(), "fwd-none-"));
  writeFileSync(join(dir, "k.pem"), generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }));
  assert.equal(await main(["forward", "--endpoint", "https://sos.example.test", "--key-id", "k", "--key", join(dir, "k.pem"), "--source", "web"], c.deps), 3);
  assert.equal(await main(["forward", "--endpoint", "https://sos.example.test", "--key-id", "k", "--key", join(dir, "absent.pem"), "--source", "cloudflare"], c.deps), 1);
  assert.equal(await main(["forward", "--endpoint", "ftp://x", "--key-id", "k", "--key", join(dir, "k.pem"), "--source", "cloudflare"], c.deps), 2);
});

// ── The agent ────────────────────────────────────────────────────────────────────────────────────────────────

test("the agent forwards every 5 minutes, one child at a time, and backs off an hour after an off answer", async () => {
  const { cfg, c } = setup();
  const timers: { f: () => void; ms: number; live: boolean }[] = [];
  const kids: { end: (code: number) => void }[] = [];
  let stopFn = () => {};
  const io: AgentIo = {
    socket: () => ({ readyState: 0, onopen: null, onmessage: null, onclose: null, onerror: null, send() {}, close() {} }),
    spawnRun: () => ({ exit: Promise.resolve(0), kill() {} }),
    spawnForward() {
      let end!: (code: number) => void;
      const exit = new Promise<number | null>((r) => { end = r; });
      kids.push({ end });
      return { exit, kill() {} } as ChildRun;
    },
    onStop(f) { stopFn = f; },
    setTimeout(f, ms) { const t = { f, ms, live: true }; timers.push(t); return t; },
    clearTimeout(t) { (t as { live: boolean }).live = false; },
    setInterval(f, ms) { const t = { f, ms, live: true }; timers.push(t); return t; },
    clearInterval(t) { (t as { live: boolean }).live = false; },
  };
  const done = agent(["--config", cfg], c.deps, io);
  const fwd = timers.find((t) => t.ms === FORWARD_MS)!;
  fwd.f(); fwd.f();
  assert.equal(kids.length, 1, "one forward at a time");
  kids[0].end(3);
  await new Promise((r) => setImmediate(r));
  fwd.f();
  assert.equal(kids.length, 1, `off: the next try waits ${FORWARD_OFF_MS} ms`);
  stopFn();
  assert.equal(await done, 0);
  assert.equal(fwd.live, false);
  assert.ok(readFileSync(cfg, "utf8").length > 0);
});
