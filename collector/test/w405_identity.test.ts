// W4-05 branch coverage for the identity, code-hosting and on-call sources (Entra ID, GitHub, Jira, PagerDuty,
// Vercel) and the retry plumbing they share (readonly_http.ts, shared-cloud.ts). Every test drives one behaviour
// through a fake API and checks the outcome or detail it gives. No network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  odataNext, odataValues, optList, optStr, retryDelayMs, withRetry, type HttpResponse, type RestApi,
} from "../src/sources/readonly_http.ts";
import { withRetry as cloudRetry, type HttpReply } from "../src/sources/shared-cloud.ts";
import { GLOBAL_ADMIN_ROLE, GRAPH_BASE, MAX_MEMBER_LOOKUPS, entra, entraFromEnv } from "../src/sources/entra.ts";
import { GITHUB_BASE, github, githubFromEnv } from "../src/sources/github.ts";
import { jira, type JiraTransport } from "../src/sources/jira.ts";
import { PAGERDUTY_BASE, pagerduty, pagerdutyFromEnv } from "../src/sources/pagerduty.ts";
import { VERCEL_BASE, vercel, vercelFromEnv } from "../src/sources/vercel.ts";
import type { Result } from "../src/types.ts";
import { daysAgo, fakeRest, of, res, runWith, type Routes } from "./rest_fakes.ts";
import { NOW } from "./helpers.ts";
import * as EN from "./fixtures/rest/entra.ts";
import * as GH from "./fixtures/rest/github.ts";
import * as PD from "./fixtures/rest/pagerduty.ts";
import * as VC from "./fixtures/rest/vercel.ts";
import { NOW as JNOW, OPTS as JOPTS, ago, fakeJira, reply, strong as jStrong } from "./fixtures/cloud/jira.ts";

const one = (rs: Result[], id: string) => { const m = of(rs, id); assert.equal(m.length, 1, `${id}: ${JSON.stringify(m)}`); return m[0]; };
const answers = (list: (HttpResponse | Error)[]): RestApi => {
  let i = 0;
  return { get: async () => { const a = list[Math.min(i++, list.length - 1)]; if (a instanceof Error) throw a; return a; } };
};
const r = (status: number, headers: Record<string, string> = {}): HttpResponse => ({ status, headers, body: {} });

// ── readonly_http.ts: retryDelayMs and withRetry ─────────────────────────────────────────────────────

test("retryDelayMs: equal jitter keeps a computed wait between half the step and the step", () => {
  // attempt 2: step 4000 ms.
  assert.equal(retryDelayMs({}, 2, 0, () => 0), 2000);
  assert.equal(retryDelayMs({}, 2, 0, () => 0.999999), 4000);
  assert.equal(retryDelayMs({}, 2, 0, () => 0.5), 3000);
  // A fake that returns NaN, a negative, 1 or more is clamped into [0, 1).
  assert.equal(retryDelayMs({}, 2, 0, () => NaN), 2000);
  assert.equal(retryDelayMs({}, 2, 0, () => -3), 2000);
  assert.equal(retryDelayMs({}, 2, 0, () => 5), 4000);
  assert.equal(retryDelayMs({}, 2, 0, () => 1), 4000);
  // The step is capped before the jitter: attempt 10 would be 1,024 s.
  assert.equal(retryDelayMs({}, 10, 0, () => 0.999999), 60_000);
  assert.equal(retryDelayMs({}, 10, 0, () => 0, 8000), 4000);
});

test("retryDelayMs: a wait the server names is kept as given, never jittered, and capped", () => {
  const rnd = () => 0;
  assert.equal(retryDelayMs({ "retry-after": "7" }, 0, 0, rnd), 7000);
  assert.equal(retryDelayMs({ "retry-after": "-4" }, 0, 0, rnd), 0);
  assert.equal(retryDelayMs({ "retry-after": "999" }, 0, 0, rnd, 5000), 5000);
  const now = Date.parse("2026-11-26T12:00:00Z");
  assert.equal(retryDelayMs({ "retry-after": "Thu, 26 Nov 2026 12:00:09 GMT" }, 0, now, rnd), 9000);
  assert.equal(retryDelayMs({ "retry-after": "Thu, 26 Nov 2026 11:00:00 GMT" }, 0, now, rnd), 0);
  // An unreadable Retry-After falls through to the reset header, then to the computed step.
  assert.equal(retryDelayMs({ "retry-after": "soon", "x-ratelimit-reset": String(now / 1000 + 4) }, 0, now, rnd), 5000);
  assert.equal(retryDelayMs({ "x-rate-limit-reset": String(now / 1000 - 100) }, 0, now, rnd), 1000);
  assert.equal(retryDelayMs({ "retry-after": "soon" }, 1, now, rnd), 1000);
});

test("withRetry: maxDelayMs caps both a named and a computed wait", async () => {
  const waits: number[] = [];
  const api = withRetry(answers([r(429, { "retry-after": "30" }), r(429), r(200)]), async (ms) => { waits.push(ms); },
    { maxDelayMs: 1500, random: () => 0.999999 });
  assert.equal((await api.get("/x")).status, 200);
  assert.deepEqual(waits, [1500, 1500]);
});

test("withRetry: transient 0 turns off the retry of a 502, 503, 504 or a network failure", async () => {
  let waits = 0;
  const sleep = async () => { waits++; };
  assert.equal((await withRetry(answers([r(503), r(200)]), sleep, { transient: 0 }).get("/x")).status, 503);
  const thrown = await withRetry(answers([new Error("ECONNRESET"), r(200)]), sleep, { transient: 0 }).get("/x");
  assert.equal(thrown.status, 0);
  assert.match(String((thrown.body as { message: string }).message), /request failed: Error: ECONNRESET/);
  assert.equal(waits, 0);
  // A rate limit still gets its own budget with transient 0.
  assert.equal((await withRetry(answers([r(429), r(200)]), sleep, { transient: 0, random: () => 0 }).get("/x")).status, 200);
  assert.equal(waits, 1);
});

test("withRetry: rateLimit 0 hands back the first 429; a negative budget is held at 0", async () => {
  let waits = 0;
  const sleep = async () => { waits++; };
  assert.equal((await withRetry(answers([r(429), r(200)]), sleep, { rateLimit: 0 }).get("/x")).status, 429);
  assert.equal((await withRetry(answers([r(429), r(200)]), sleep, { rateLimit: -2 }).get("/x")).status, 429);
  assert.equal(waits, 0);
  // Transient retries are unaffected by rateLimit 0.
  assert.equal((await withRetry(answers([r(502), r(200)]), sleep, { rateLimit: 0, random: () => 0 }).get("/x")).status, 200);
  assert.equal(waits, 1);
});

test("withRetry: a bare number is still the rate-limit budget; the computed waits use the jitter given", async () => {
  const waits: number[] = [];
  const sleep = async (ms: number) => { waits.push(ms); };
  // Budget 2: two retries, then the third 429 is the answer.
  assert.equal((await withRetry(answers([r(429), r(429), r(429), r(200)]), sleep, 2).get("/x")).status, 429);
  assert.equal(waits.length, 2);
  for (const [i, w] of waits.entries()) assert.ok(w >= 500 * 2 ** i && w <= 1000 * 2 ** i, `wait ${i}: ${w}`);
  waits.length = 0;
  await withRetry(answers([r(429), r(429), r(200)]), sleep, { rateLimit: 2, random: () => 0 }, () => 0).get("/x");
  assert.deepEqual(waits, [500, 1000]);
});

test("optStr, optList, odataNext and odataValues read options and OData pages", () => {
  assert.equal(optStr("  acme "), "acme");
  assert.equal(optStr("   "), undefined);
  assert.equal(optStr(true), undefined);
  assert.deepEqual(optList(["a, b", " c ", ""]), ["a", "b", "c"]);
  assert.deepEqual(optList("x,,y"), ["x", "y"]);
  assert.deepEqual(optList(undefined), []);
  assert.deepEqual(optList(true), []);
  assert.equal(odataNext({ status: 200, headers: {}, body: { "@odata.nextLink": "https://graph/next" } }), "https://graph/next");
  assert.equal(odataNext({ status: 200, headers: {}, body: { "@odata.nextLink": 7 } }), undefined);
  assert.equal(odataNext({ status: 200, headers: {}, body: [1] }), undefined);
  assert.deepEqual(odataValues({ value: [1, 2] }), [1, 2]);
  assert.equal(odataValues({ value: "x" }), undefined);
  assert.equal(odataValues(null), undefined);
});

// ── shared-cloud.ts withRetry ────────────────────────────────────────────────────────────────────────

test("cloud withRetry: the computed backoff is jittered by `random`; Retry-After is kept and capped by maxMs", async () => {
  const seq = (list: HttpReply[]) => { let i = 0; return async () => list[Math.min(i++, list.length - 1)]; };
  const h = (status: number, headers: Record<string, string> = {}): HttpReply => ({ status, headers, body: "" });
  const waits: number[] = [];
  const sleep = async (ms: number) => { waits.push(ms); };
  await cloudRetry(seq([h(429), h(429), h(200)]), { sleep, baseMs: 1000, random: () => 0 });
  assert.deepEqual(waits, [500, 1000]);
  waits.length = 0;
  await cloudRetry(seq([h(429), h(429), h(200)]), { sleep, baseMs: 1000, random: () => 0.999999 });
  assert.deepEqual(waits, [1000, 2000]);
  waits.length = 0;
  await cloudRetry(seq([h(429), h(200)]), { sleep, baseMs: 1000, random: () => NaN });
  assert.deepEqual(waits, [500], "NaN is taken as 0");
  waits.length = 0;
  await cloudRetry(seq([h(429), h(200)]), { sleep, baseMs: 1000, random: () => 7 });
  assert.deepEqual(waits, [1000], "a value past 1 is held under 1");
  waits.length = 0;
  await cloudRetry(seq([h(429, { "retry-after": "3" }), h(429, { "retry-after": "90" }), h(200)]), { sleep, maxMs: 10_000, random: () => 0 });
  assert.deepEqual(waits, [3000, 10_000]);
});

test("cloud withRetry: transient 0 gives no retry to a 502 or a thrown error; the throttle budget is still used", async () => {
  let calls = 0;
  const seq = (list: (HttpReply | Error)[]) => async () => { const a = list[Math.min(calls++, list.length - 1)]; if (a instanceof Error) throw a; return a; };
  const h = (status: number): HttpReply => ({ status, headers: {}, body: "" });
  const sleep = async () => {};
  assert.equal((await cloudRetry(seq([h(502), h(200)]), { sleep, transient: 0 })).status, 502);
  assert.equal(calls, 1);
  calls = 0;
  const e = await cloudRetry(seq([new Error("timeout"), h(200)]), { sleep, transient: 0 });
  assert.equal(e.status, 0); assert.match(e.body, /request failed: Error: timeout/);
  calls = 0;
  assert.equal((await cloudRetry(seq([h(503), h(503), h(200)]), { sleep, transient: 0, random: () => 0 })).status, 200, "a 503 is a throttle by default");
  calls = 0;
  // A transient failure on the last attempt is returned without a sleep.
  let slept = 0;
  assert.equal((await cloudRetry(seq([h(429), h(504)]), { sleep: async () => { slept++; }, attempts: 2, transient: 3, random: () => 0 })).status, 504);
  assert.equal(slept, 1);
});

// ── PagerDuty ────────────────────────────────────────────────────────────────────────────────────────

const pd = (over: Routes = {}, opts: Record<string, string | string[]> = {}, calls: string[] = []) =>
  runWith(PD.C, fakeRest(PAGERDUTY_BASE, { ...PD.strong(), ...over }, calls), { opts });

test("pagerduty: no token, from the environment, skips every check; the source builds its own client otherwise", async () => {
  assert.equal(pagerdutyFromEnv({}), "PAGERDUTY_TOKEN is not set");
  const rs = await pagerduty.run({ opts: {}, env: {}, clients: {}, now: NOW, warn: () => {} });
  assert.equal(rs.length, 4);
  for (const x of rs) { assert.equal(x.result, "skipped"); assert.equal(x.detail, "PAGERDUTY_TOKEN is not set"); }
});

test("pagerduty: without a sleep client and without a token in env the run still judges and redacts nothing it was not given", async () => {
  const rs = await pagerduty.run({ opts: {}, env: {}, clients: { pagerduty: fakeRest(PAGERDUTY_BASE, PD.strong()) }, now: NOW, warn: () => {} });
  assert.equal(one(rs, "pagerduty.incident_reviews_linked").result, "pass");
  assert.equal(one(rs, "pagerduty.oncall_24x7").result, "pass");
});

test("pagerduty: describe names the services and caps the lookback at 180 days", () => {
  assert.equal(pagerduty.describe!({ "pagerduty-service": ["PSVC1", "PSVC2"], "pagerduty-lookback-days": "400" }), "pagerduty services PSVC1, PSVC2; incidents of the last 180 days");
  assert.equal(pagerduty.describe!({}), "pagerduty every service; incidents of the last 90 days");
});

test("pagerduty: --pagerduty-urgency all and low change the query and the detail", async () => {
  const calls: string[] = [];
  const all = one(await pd({}, { "pagerduty-urgency": " ALL " }, calls), "pagerduty.incident_reviews_linked");
  assert.match(all.detail, /^2 resolved incident\(s\) in the last 90 days/);
  assert.ok(!calls.find((c) => c.startsWith("/incidents?"))!.includes("urgencies"));
  calls.length = 0;
  const low = one(await pd({ "/incidents": PD.page("incidents", []) }, { "pagerduty-urgency": "low" }, calls), "pagerduty.incident_reviews_linked");
  assert.equal(low.result, "skipped");
  assert.match(low.detail, /^no resolved low-urgency incident/);
  assert.deepEqual(new URL(`https://x${calls.find((c) => c.startsWith("/incidents?"))!}`).searchParams.getAll("urgencies[]"), ["low"]);
  const allEmpty = one(await pd({ "/incidents": PD.page("incidents", []) }, { "pagerduty-urgency": "all" }), "pagerduty.incident_reviews_linked");
  assert.match(allEmpty.detail, /^no resolved incident in the last 90 days/);
});

test("pagerduty: a custom --pagerduty-review-note is used; an invalid one gives skipped", async () => {
  const custom = one(await pd({}, { "pagerduty-review-note": "restarted" }), "pagerduty.incident_reviews_linked");
  assert.equal(custom.result, "fail");
  assert.match(custom.detail, /2 without \(incidents #101, #102\)/);
  const bad = one(await pd({}, { "pagerduty-review-note": "(unclosed" }), "pagerduty.incident_reviews_linked");
  assert.equal(bad.result, "skipped");
  assert.equal(bad.detail, "--pagerduty-review-note is not a valid regular expression");
});

test("pagerduty: an incident without a number is named by id; notes without content, or a body that is not an object, do not count", async () => {
  const rs = await pd({
    "/incidents": PD.page("incidents", [{ id: "PINCX" }, { id: "PINCY", incident_number: 7 }]),
    "/incidents/PINCX/notes": PD.ok({ notes: [{ id: "n" }] }),
    "/incidents/PINCY/notes": PD.ok("not json"),
  });
  const x = one(rs, "pagerduty.incident_reviews_linked");
  assert.equal(x.result, "fail");
  assert.match(x.detail, /incidents #PINCX, #7/);
});

test("pagerduty: unreadable notes or custom fields give skipped with the reason", async () => {
  const notes = one(await pd({ "/incidents/PINC1/notes": res(403, { error: { message: "Access Denied" } }) }), "pagerduty.incident_reviews_linked");
  assert.equal(notes.result, "skipped");
  assert.match(notes.detail, /^incident notes not readable: HTTP 403: Access Denied/);
  const cf = one(await pd({ "/incidents/PINC1/custom_fields/values": res(500, { error: { message: "boom" } }) }, { "pagerduty-review-field": "pm" }), "pagerduty.incident_reviews_linked");
  assert.equal(cf.result, "skipped");
  assert.match(cf.detail, /^incident custom fields not readable: HTTP 500/);
});

test("pagerduty: a custom field matched by display name counts; an empty, false or empty-list value does not", async () => {
  const fields = (v: unknown) => PD.ok({ custom_fields: [{ name: "x", display_name: "Postmortem", value: v }] });
  const set = one(await pd({ ...PD.C.fails.incident_reviews_linked,
    "/incidents/PINC1/custom_fields/values": fields("https://wiki/1"), "/incidents/PINC2/custom_fields/values": fields(["a"]) },
    { "pagerduty-review-field": " Postmortem " }), "pagerduty.incident_reviews_linked");
  assert.equal(set.result, "pass", set.detail);
  assert.match(set.detail, /0 with a review note, 2 with Postmortem set, 0 without/);
  for (const empty of ["  ", false, [], null]) {
    const x = one(await pd({ ...PD.C.fails.incident_reviews_linked, "/incidents/PINC1/custom_fields/values": fields("ok"),
      "/incidents/PINC2/custom_fields/values": fields(empty) }, { "pagerduty-review-field": "Postmortem" }), "pagerduty.incident_reviews_linked");
    assert.equal(x.result, "fail", `${JSON.stringify(empty)}: ${x.detail}`);
    assert.match(x.detail, /1 with Postmortem set, 1 without \(incidents #102\)/);
  }
  const noBody = one(await pd({ ...PD.C.fails.incident_reviews_linked, "/incidents/PINC1/custom_fields/values": PD.ok(null),
    "/incidents/PINC2/custom_fields/values": PD.ok(null) }, { "pagerduty-review-field": "Postmortem" }), "pagerduty.incident_reviews_linked");
  assert.match(noBody.detail, /1 with a review note, 0 with Postmortem set, 1 without/);
});

test("pagerduty: --pagerduty-max-incidents judges the first N and says so", async () => {
  const x = one(await pd({}, { "pagerduty-max-incidents": "1" }), "pagerduty.incident_reviews_linked");
  assert.equal(x.result, "pass");
  assert.match(x.detail, /^1 resolved high-urgency incident\(s\).*; the first 1 of 2 judged \(--pagerduty-max-incidents\)/);
});

test("pagerduty: a services list that pages by more without offset or limit is followed", async () => {
  const calls: string[] = [];
  const rs = await pd({ "/services": (url) => (url.includes("offset=100")
    ? PD.page("services", [{ id: "PSVC2", status: "active", escalation_policy: { id: "PEP2" } }])
    : PD.ok({ services: [{ id: "PSVC1", status: "active", escalation_policy: { id: "PEP1" } }], more: true })) }, {}, calls);
  assert.ok(calls.includes("/services?limit=100&offset=100"), JSON.stringify(calls));
  assert.match(one(rs, "pagerduty.escalation_multi_level").detail, /^2 service/);
});

test("pagerduty: an unreadable service or policy list skips the two policy checks, naming which list", async () => {
  const svc = await pd({ "/services": res(403, { error: { message: "no services.read" } }) });
  for (const c of ["escalation_multi_level", "oncall_24x7"]) {
    const x = one(svc, `pagerduty.${c}`);
    assert.equal(x.result, "skipped"); assert.match(x.detail, /^services not readable: HTTP 403/);
  }
  const pol = await pd({ "/escalation_policies": PD.ok({ unexpected: true }) });
  for (const c of ["escalation_multi_level", "oncall_24x7"]) assert.match(one(pol, `pagerduty.${c}`).detail, /^escalation policies not readable: HTTP 200/);
});

test("pagerduty: no enabled service, or none of the named ones, is skipped with the reason", async () => {
  const none = await pd({ "/services": PD.page("services", [{ id: "PSVC9", status: "disabled" }]) });
  assert.equal(one(none, "pagerduty.escalation_multi_level").detail, "the account has no enabled service; nothing to judge");
  const named = await pd({}, { "pagerduty-service": "PNOPE" });
  assert.equal(one(named, "pagerduty.oncall_24x7").detail, "none of the services PNOPE exists or is enabled; nothing to judge");
});

test("pagerduty: a service without a policy, or whose policy is missing, fails both policy checks", async () => {
  const rs = await pd({ "/services": PD.page("services", [{ id: "PA", status: "active" }, { id: "PB", status: "active", escalation_policy: { id: "PEPX" } }]) });
  const esc = one(rs, "pagerduty.escalation_multi_level");
  assert.equal(esc.result, "fail"); assert.match(esc.detail, /service:levels PA:no policy, PB:no policy/);
  const oc = one(rs, "pagerduty.oncall_24x7");
  assert.equal(oc.result, "fail"); assert.match(oc.detail, /PA:no first level, PB:no first level/);
});

test("pagerduty.oncall_24x7: a v3 schedule or an unreadable schedule is skipped; partial coverage alongside fails", async () => {
  const pols = (targets: { id: string; type: string }[]) => PD.page("escalation_policies", [PD.policy("PEP1", [targets, [{ id: "U", type: "user_reference" }]]), PD.policy("PEP2", [[{ id: "U", type: "user" }], [{ id: "U", type: "user" }]])]);
  const v3 = one(await pd({ "/escalation_policies": pols([{ id: "PV3", type: "schedule_v3_reference" }]) }), "pagerduty.oncall_24x7");
  assert.equal(v3.result, "skipped");
  assert.match(v3.detail, /coverage not shown for 1 service\(s\) \(PSVC1 \(schedule PV3 is a v3 schedule/);
  const unread = one(await pd({ "/schedules/PSCH1": res(403, { error: { message: "schedules.read missing" } }) }), "pagerduty.oncall_24x7");
  assert.equal(unread.result, "skipped");
  assert.match(unread.detail, /schedule PSCH1: HTTP 403: schedules.read missing/);
  const odd = one(await pd({ "/schedules/PSCH1": PD.ok({ schedule: { final_schedule: "n/a" } }) }), "pagerduty.oncall_24x7");
  assert.match(odd.detail, /schedule PSCH1: HTTP 200/);
  // Two services: one on a 50% schedule, one unreadable: fail, and the unreadable one is counted.
  const mixed = one(await pd({
    "/escalation_policies": PD.page("escalation_policies", [PD.policy("PEP1", [[{ id: "PS50", type: "schedule_reference" }]]), PD.policy("PEP2", [[{ id: "PSX", type: "schedule_reference" }]])]),
    "/schedules/PS50": PD.ok({ schedule: { final_schedule: { rendered_coverage_percentage: 50 } } }),
  }), "pagerduty.oncall_24x7");
  assert.equal(mixed.result, "fail");
  assert.match(mixed.detail, /PSVC1:50%\); 1 not readable; 100% required$/);
});

test("pagerduty.response_automation: automation actions are paged by cursor; either list unreadable is named; both unreadable is skipped", async () => {
  const calls: string[] = [];
  const paged = one(await pd({ ...PD.C.fails.response_automation,
    "/automation_actions/actions": (url) => (url.includes("cursor=c2") ? PD.ok({ actions: [{ id: "A2" }] }) : PD.ok({ actions: [{ id: "A1" }], next_cursor: "c2" })) }, {}, calls), "pagerduty.response_automation");
  assert.equal(paged.result, "pass");
  assert.match(paged.detail, /0 enabled incident workflow\(s\), 2 automation action\(s\)/);
  assert.ok(calls.includes("/automation_actions/actions?limit=100&cursor=c2"));
  const noWf = one(await pd({ "/incident_workflows": res(403, { error: { message: "denied" } }) }), "pagerduty.response_automation");
  assert.equal(noWf.result, "fail");
  assert.match(noWf.detail, /^incident workflows not readable \(HTTP 403: denied.*\), 0 automation action\(s\)/);
  const noAa = one(await pd({ "/automation_actions/actions": PD.ok({ nothing: 1 }) }), "pagerduty.response_automation");
  assert.equal(noAa.result, "pass");
  assert.match(noAa.detail, /1 enabled incident workflow\(s\), automation actions not readable \(HTTP 200\)/);
  const both = one(await pd({ "/incident_workflows": res(403, { error: { message: "denied" } }), "/automation_actions/actions": res(403, {}) }), "pagerduty.response_automation");
  assert.equal(both.result, "skipped");
  assert.match(both.detail, /^incident workflows and automation actions not readable: HTTP 403/);
});

// ── Vercel ───────────────────────────────────────────────────────────────────────────────────────────

const vc = (over: Routes = {}, opts: Record<string, string | string[]> = {}, calls: string[] = []) =>
  runWith(VC.C, fakeRest(VERCEL_BASE, { ...VC.strong(), ...over }, calls), { opts });
const MEMBERS = `/v3/teams/${VC.TEAM}/members`;

test("vercel: describe names the team and projects, or the personal account", () => {
  assert.equal(vercel.describe!({ "vercel-team": "acme", "vercel-project": ["web", "api"] }), "team acme / projects web,api");
  assert.equal(vercel.describe!({}), "personal account / every project");
});

test("vercel: without a client in clients the token comes from env; none set skips everything", async () => {
  const rs = await vercel.run({ opts: { "vercel-team": " acme " }, env: {}, clients: {}, now: NOW, warn: () => {} });
  assert.equal(rs.length, 8);
  for (const x of rs) { assert.equal(x.result, "skipped"); assert.equal(x.detail, "VERCEL_TOKEN is not set"); }
  assert.equal(of(rs, "vercel.team_saml_enforced")[0].resource, "vercel team acme");
  const nul = await vercel.run({ opts: {}, env: {}, clients: { vercel: null }, now: NOW, warn: () => {} });
  assert.equal(nul[0].detail, "no Vercel client");
  assert.equal(nul[0].resource, "vercel personal account");
});

test("vercel: a run without a sleep client still judges a well-kept team", async () => {
  const rs = await vercel.run({ opts: { "vercel-team": VC.TEAM }, env: {}, clients: { vercel: fakeRest(VERCEL_BASE, VC.strong()) }, now: NOW, warn: () => {} });
  for (const x of rs) assert.equal(x.result, "pass", `${x.check}: ${x.detail}`);
});

test("vercel.team_owners_limited: members are paged by until while hasNext; a member without uid is shown as ?", async () => {
  const calls: string[] = [];
  const x = one(await vc({ [MEMBERS]: (url) => (url.includes("until=1700")
    ? VC.ok({ members: [{ role: "OWNER" }, { uid: "u5", role: "OWNER" }], pagination: { hasNext: true, next: null } })
    : VC.ok({ members: [{ uid: "u1", role: "OWNER" }, { uid: "u2", role: "OWNER" }], pagination: { hasNext: true, next: 1700 } })) }, {}, calls), "vercel.team_owners_limited");
  assert.ok(calls.includes(`${MEMBERS}?limit=100&until=1700&teamId=${VC.TEAM}`), JSON.stringify(calls));
  assert.equal(x.result, "fail");
  assert.match(x.detail, /^4 owner\(s\) among 4 member\(s\); user ids \(u1, u2, \?, u5\)/);
});

test("vercel.team_owners_limited: a list cut at 20 pages says so; a body without members is skipped", async () => {
  let n = 0;
  const cut = one(await vc({ [MEMBERS]: () => VC.ok({ members: [{ uid: `m${n++}`, role: "MEMBER" }], pagination: { hasNext: true, next: n } }) }), "vercel.team_owners_limited");
  assert.equal(cut.result, "pass");
  assert.match(cut.detail, /^0 owner\(s\) among 20 member\(s\).*; the member list was cut at 20 pages$/);
  const bad = one(await vc({ [MEMBERS]: VC.ok({ team: "x" }) }), "vercel.team_owners_limited");
  assert.equal(bad.result, "skipped");
  assert.match(bad.detail, /^team members not readable: HTTP 200/);
  const noPage = one(await vc({ [MEMBERS]: VC.ok({ members: [{ uid: "u1", role: "OWNER" }] }) }), "vercel.team_owners_limited");
  assert.equal(noPage.result, "pass");
});

test("vercel.activity_log_available: an event without a timestamp passes with ?; a missing events array is skipped", async () => {
  const x = one(await vc({ "/v3/events": VC.ok({ events: [{ id: "e1" }] }) }), "vercel.activity_log_available");
  assert.equal(x.result, "pass");
  assert.equal(x.detail, "team activity log readable; latest event at ?");
  assert.equal(one(await vc({ "/v3/events": VC.ok({}) }), "vercel.activity_log_available").result, "skipped");
});

test("vercel: an unreadable project skips its four checks; one without name, fork or firewall fields is judged by id", async () => {
  const rs = await vc({
    [VC.W]: res(404, { error: { message: "Project not found" } }),
    "/v9/projects/prj_api": VC.ok({ id: "prj_api", ssoProtection: { deploymentType: "preview" } }),
    "/v10/projects/prj_api/env": VC.ok({ envs: [{ type: "plain" }, { key: "API_KEY", type: "plain" }] }),
  });
  for (const c of ["deployment_protection", "git_fork_protection", "no_plain_secret_envs", "firewall_enabled"]) {
    const w = of(rs, `vercel.${c}`).find((x) => x.resource === "vercel project prj_web")!;
    assert.equal(w.result, "skipped"); assert.match(w.detail, /^project not readable: HTTP 404/);
  }
  const at = (c: string) => of(rs, `vercel.${c}`).find((x) => x.resource === "vercel project prj_api")!;
  assert.equal(at("deployment_protection").result, "pass");
  assert.equal(at("git_fork_protection").result, "skipped");
  assert.match(at("git_fork_protection").detail, /no Git repository connected/);
  assert.equal(at("firewall_enabled").result, "skipped");
  assert.equal(at("no_plain_secret_envs").result, "fail");
  assert.match(at("no_plain_secret_envs").detail, /^2 environment variable\(s\), 2 of type plain, 1 of them named like a credential \(API_KEY\)/);
});

test("vercel.no_plain_secret_envs: an unreadable variable list is skipped for that project", async () => {
  const x = of(await vc({ "/v10/projects/prj_web/env": res(403, { error: { message: "forbidden" } }) }), "vercel.no_plain_secret_envs").find((y) => y.resource === "vercel project web")!;
  assert.equal(x.result, "skipped");
  assert.match(x.detail, /^environment variables not readable: HTTP 403/);
});

test("vercel: the project list as a bare array, ids from name, no projects, or an unreadable list", async () => {
  const LIST = `/v10/projects?limit=100&teamId=${VC.TEAM}`;
  const bare = await vc({ [LIST]: VC.ok([{ name: "web" }, {}]), "/v9/projects/web": VC.ok(VC.project("web", "web")), "/v10/projects/web/env": VC.ok({ envs: [] }) });
  assert.equal(of(bare, "vercel.firewall_enabled").find((x) => x.resource === "vercel project web")?.result, "pass");
  assert.equal(of(bare, "vercel.firewall_enabled").find((x) => x.resource === "vercel project ?")?.result, "skipped");
  const empty = await vc({ [LIST]: VC.ok({ projects: [] }) });
  for (const c of ["deployment_protection", "firewall_enabled"]) assert.equal(one(empty, `vercel.${c}`).detail, "no project the token can see");
  const unread = await vc({ [LIST]: VC.ok({ nope: 1 }) });
  const x = one(unread, "vercel.git_fork_protection");
  assert.equal(x.resource, "vercel project (list)");
  assert.match(x.detail, /^the project list not readable: HTTP 200/);
});

// ── Jira ─────────────────────────────────────────────────────────────────────────────────────────────

const jrun = (t: JiraTransport | null, opts = JOPTS, env: NodeJS.ProcessEnv = {}): Promise<Result[]> =>
  jira.run({ opts, env, clients: { jira: t }, now: JNOW, warn: () => {} });
const jq = (p: string) => new URL(`https://x${p}`).searchParams.get("jql") ?? "";

test("jira: describe lists every query given, or says none was", () => {
  const d = jira.describe!(JOPTS);
  assert.match(d, /^jira changes, incidents, access requests, security issues, log reviews, deletion requests, disaster recovery tests, access reviews, /);
  assert.match(d, /, availability and recovery design reviews; last 90 days$/);
  assert.equal(jira.describe!({ "jira-lookback-days": "30", "jira-change-jql": " " }), "jira (no query given); last 30 days");
});

test("jira: a non-JSON answer, or Jira's errors object, gives skipped with the reason", async () => {
  const html = await jrun(fakeJira(jStrong(), [], () => ({ status: 200, headers: {}, body: "<html>login</html>" })));
  for (const x of html) { assert.equal(x.result, "skipped", x.check); assert.match(x.detail, /search not readable: HTTP 200$|^give |^permission schemes not readable: HTTP 200$/); }
  const errs = one(await jrun(fakeJira(jStrong(), [], (p) => (jq(p).includes("CHG") ? reply(400, { errors: { jql: "Field 'x' does not exist" } }) : undefined))), "jira.change_approval");
  assert.equal(errs.result, "skipped");
  assert.equal(errs.detail, "search not readable: HTTP 400: Field 'x' does not exist");
});

test("jira: a long JQL is shortened in the resource; more than 50 keys are counted, not listed", async () => {
  const long = `project = CHG AND ${"labels != noise AND ".repeat(8)}type = Change`;
  const f = jStrong();
  f.changes = Array.from({ length: 53 }, (_, k) => ({ key: `CHG-${k}`, fields: { created: ago(5) } }));
  const x = one(await jrun(fakeJira(f), { ...JOPTS, "jira-change-jql": long }), "jira.change_approval");
  assert.equal(x.result, "fail");
  assert.equal(x.resource, `jira changes (${long.slice(0, 117)}...)`);
  assert.match(x.detail, /CHG-49, and 3 more\); all required$/);
});

test("jira: issues without a key take their id, else ?; issues without fields count as empty", async () => {
  const f = jStrong();
  f.changes = [{ id: "10001", fields: { created: ago(5), customfield_10050: "ok" } } as never, { fields: "x" } as never, { key: "CHG-9", fields: { created: ago(5), customfield_10050: [] } }, { key: "CHG-8", fields: { created: ago(5), customfield_10050: "  " } }];
  const x = one(await jrun(fakeJira(f)), "jira.change_approval");
  assert.equal(x.result, "fail");
  assert.match(x.detail, /^4 change\(s\).*, 1 with customfield_10050 set, 3 without \(\?, CHG-9, CHG-8\)/);
});

test("jira.incident_sla: unreadable created or resolution dates are counted apart", async () => {
  const f = jStrong();
  f.incidents = [{ key: "INC-1", fields: { created: ago(20), resolutiondate: ago(10) } }, { key: "INC-2", fields: {} }, { key: "INC-3", fields: { created: ago(10), resolutiondate: "someday" } }];
  const x = one(await jrun(fakeJira(f)), "jira.incident_sla");
  assert.equal(x.result, "pass");
  assert.match(x.detail, /^3 incident\(s\).*: 1 resolved within 72 h, 0 open .*, 0 past 72 h, 2 with an unreadable date; none past the SLA required$/);
});

test("jira.data_deletion_requests: unreadable dates are counted; a request closed late fails", async () => {
  const f = jStrong();
  f.DELREQ = [{ key: "P-1", fields: { created: ago(24 * 50), resolutiondate: ago(24 * 5) } }, { key: "P-2", fields: { resolutiondate: ago(1) } }, { key: "P-3", fields: { created: ago(5), resolutiondate: "n/a" } }];
  const x = one(await jrun(fakeJira(f)), "jira.data_deletion_requests");
  assert.equal(x.result, "fail");
  assert.match(x.detail, /0 closed within 30 days, 0 open and still inside 30 days, 1 past 30 days \(P-1\), 2 with an unreadable date/);
});

test("jira.post_incident_reviews: an inward link counts; a linked issue without a type name does not", async () => {
  const f = jStrong();
  f.incidents = [
    { key: "INC-1", fields: { resolutiondate: ago(1), issuelinks: [{ inwardIssue: { key: "PIR-2", fields: { issuetype: { name: "post-incident REVIEW" }, status: {} } } }] } },
    { key: "INC-2", fields: { resolutiondate: ago(1), issuelinks: [{ outwardIssue: { key: "T", fields: { issuetype: {} } } }, { outwardIssue: { key: "U" } }] } },
  ];
  const x = one(await jrun(fakeJira(f)), "jira.post_incident_reviews");
  assert.equal(x.result, "fail");
  assert.match(x.detail, /1 linked to a "Post-incident review" issue \(0 of those reviews done\), 1 not \(INC-2\)/);
});

test("jira: a review with no resolution date passes without naming the latest; log reviews without dates fail the cadence", async () => {
  const noDate = (p: string) => (jq(p).includes("DRTEST") || jq(p).includes("LOGREV") ? reply(200, { issues: [{ key: "OPS-1", fields: {} }], isLast: true }) : undefined);
  const rs = await jrun(fakeJira(jStrong(), [], noDate));
  const dr = one(rs, "jira.dr_test_recent");
  assert.equal(dr.result, "pass");
  assert.equal(dr.detail, "1 disaster recovery test(s) resolved in the last 365 days (OPS-1); one at least every 365 days required");
  const lr = one(rs, "jira.log_review_cadence");
  assert.equal(lr.result, "fail");
  assert.match(lr.detail, /^0 log review\(s\) resolved in the last 90 days; the longest stretch without one is 90 days/);
});

// ── GitHub ───────────────────────────────────────────────────────────────────────────────────────────

const gh = (over: Routes = {}, opts: Record<string, string | string[]> = {}, calls: string[] = [], warns?: string[]) =>
  github.run({ opts: { "github-org": "acme", ...opts }, env: { GITHUB_TOKEN: "x" },
    clients: { github: fakeRest(GITHUB_BASE, { ...GH.strong(), ...over }, calls), sleep: async () => {} }, now: NOW, warn: (s) => warns?.push(s) });
const A = GH.A;
const apiOf = (rs: Result[], c: string) => of(rs, `github.${c}`).find((x) => x.resource.startsWith("repo acme/api"))!;

test("github: describe names the organization, repositories and extra repositories", () => {
  assert.equal(github.describe!({ "github-org": "acme", "github-repo": ["api"], "github-also-repo": "me/site" }), "organization acme / repos api + me/site");
  assert.equal(github.describe!({}), "organization (no --github-org) / every active repository");
});

test("github: githubFromEnv needs GITHUB_TOKEN; the source then builds its own client and skips everything without one", async () => {
  assert.equal(githubFromEnv({}), "GITHUB_TOKEN is not set");
  const rs = await github.run({ opts: { "github-org": "acme" }, env: {}, clients: {}, now: NOW, warn: () => {} });
  for (const x of rs) { assert.equal(x.result, "skipped"); assert.equal(x.detail, "GITHUB_TOKEN is not set"); }
});

test("github: a URL that does not parse is never sent", async () => {
  let sent = 0;
  const api = githubFromEnv({ GITHUB_TOKEN: "github_pat_ORG_0123456789", GITHUB_TOKEN_BOB: "github_pat_BOB_0123456789" },
    (async () => { sent++; return new Response("[]", { status: 200 }); }) as unknown as typeof fetch);
  assert.ok(typeof api !== "string");
  await assert.rejects(api.get("http://[bad"));
  assert.equal(sent, 0);
});

test("github: a run without a sleep client judges a well-kept organization", async () => {
  const rs = await github.run({ opts: { "github-org": "acme" }, env: {}, clients: { github: fakeRest(GITHUB_BASE, GH.strong()) }, now: NOW, warn: () => {} });
  assert.equal(one(rs, "github.org_requires_2fa").result, "pass");
});

test("github.actions_allowed_restricted: missing optional fields are shown as null", async () => {
  const x = one(await gh({ "/orgs/acme/actions/permissions": GH.ok({ enabled_repositories: "all", allowed_actions: "selected" }),
    "/orgs/acme/actions/permissions/selected-actions": GH.ok({ patterns_allowed: ["docker/*"] }) }), "github.actions_allowed_restricted");
  assert.equal(x.result, "pass");
  assert.match(x.detail, /sha_pinning_required null; 1 allowed pattern\(s\), github_owned_allowed null, verified_allowed null/);
  const off = one(await gh({ "/orgs/acme/actions/permissions": GH.ok({ enabled_repositories: "none" }) }), "github.actions_allowed_restricted");
  assert.equal(off.result, "pass");
  assert.match(off.detail, /allowed_actions null/);
  const unread = one(await gh({ "/orgs/acme/actions/permissions": res(403, { message: "denied" }) }), "github.actions_allowed_restricted");
  assert.equal(unread.result, "skipped");
});

test("github: owners and outside collaborators without an id are shown as ?; a non-list answer is skipped", async () => {
  const rs = await gh({ "/orgs/acme/members?role=admin&per_page=100": GH.ok([{}, {}, {}, { id: 4 }]), "/orgs/acme/outside_collaborators": GH.ok([{ login: "c" }]) });
  assert.match(one(rs, "github.org_owners_limited").detail, /user ids \(\?, \?, \?, 4\)/);
  assert.match(one(rs, "github.outside_collaborators").detail, /^1 outside collaborator\(s\); user ids \(\?\)/);
  const odd = await gh({ "/orgs/acme/members?role=admin&per_page=100": GH.ok({ members: [] }), "/orgs/acme/outside_collaborators": res(403, { message: "no" }) });
  assert.equal(one(odd, "github.org_owners_limited").result, "skipped");
  assert.match(one(odd, "github.org_owners_limited").detail, /^organization owners not readable: HTTP 200/);
  assert.equal(one(odd, "github.outside_collaborators").result, "skipped");
});

test("github.org_public_repos_restricted: an unset create flag is shown as null", async () => {
  const x = one(await gh({ "/orgs/acme": GH.ok({ ...GH.ORG, members_can_create_repositories: undefined }) }), "github.org_public_repos_restricted");
  assert.equal(x.result, "pass");
  assert.match(x.detail, /^members_can_create_repositories null, members_can_create_public_repositories false/);
});

test("github.audit_log_available: created_at stands in for @timestamp; an unreadable time is ?", async () => {
  const at = Date.parse("2026-10-01T00:00:00Z");
  assert.match(one(await gh({ "/orgs/acme/audit-log": GH.ok([{ created_at: at }]) }), "github.audit_log_available").detail, /latest event at 2026-10-01T00:00:00.000Z$/);
  assert.match(one(await gh({ "/orgs/acme/audit-log": GH.ok([{ "@timestamp": "yesterday" }]) }), "github.audit_log_available").detail, /latest event at \?$/);
  assert.match(one(await gh({ "/orgs/acme/audit-log": GH.ok(["event"]) }), "github.audit_log_available").detail, /latest event at \?$/);
});

test("github: a repository without default_branch is read as main; rules without parameters do not pass", async () => {
  const calls: string[] = [];
  const rs = await gh({ [A]: GH.ok({ full_name: "acme/api" }),
    [`${A}/branches/main/protection`]: res(404, { message: "Branch not protected" }),
    [`${A}/rules/branches/main`]: GH.ok([{ type: "pull_request" }, { type: "required_status_checks" }]) }, { "github-repo": "acme/api" }, calls);
  assert.ok(calls.includes(`${A}/branches/main/protection`));
  const rev = apiOf(rs, "default_branch_reviews");
  assert.equal(rev.result, "fail");
  assert.match(rev.detail, /classic protection off, rulesets 2 active rule\(s\)/);
  // security_and_analysis is not shown: both secret checks skipped.
  for (const c of ["secret_scanning", "push_protection"]) {
    assert.equal(apiOf(rs, c).result, "skipped");
    assert.match(apiOf(rs, c).detail, /GitHub shows it to repository admins/);
  }
});

test("github: both protection views unreadable are named; a non-404 CODEOWNERS refusal is skipped", async () => {
  const rs = await gh({ [`${A}/branches/main/protection`]: res(403, { message: "needs admin" }),
    [`${A}/rules/branches/main`]: GH.ok({ not: "a list" }),
    [`${A}/contents/.github/CODEOWNERS`]: res(403, { message: "no contents read" }) }, { "github-repo": "api" });
  const rev = apiOf(rs, "default_branch_reviews");
  assert.equal(rev.result, "skipped");
  assert.match(rev.detail, /classic protection not readable \(HTTP 403: needs admin.*\), rulesets not readable \(HTTP 200\)/);
  const co = apiOf(rs, "codeowners");
  assert.equal(co.result, "skipped");
  assert.match(co.detail, /^repository contents not readable: HTTP 403: no contents read/);
});

test("github: Dependabot alerts unreadable are skipped; an aged alert without a number shows #?", async () => {
  const un = apiOf(await gh({ [`${A}/dependabot/alerts`]: res(403, { message: "no alerts" }) }, { "github-repo": "api" }), "dependabot_aged_critical_high");
  assert.equal(un.result, "skipped");
  const aged = apiOf(await gh({ [`${A}/dependabot/alerts`]: GH.ok([{ created_at: daysAgo(99) }]) }, { "github-repo": "api" }), "dependabot_aged_critical_high");
  assert.equal(aged.result, "fail");
  assert.match(aged.detail, /1 open longer than 30 days \(#\?\)/);
});

test("github.code_scanning_enabled: an empty list fails; an odd analysis shows ?; another error is skipped", async () => {
  const at = (route: ReturnType<typeof res>) => gh({ [`${A}/code-scanning/analyses`]: route }, { "github-repo": "api" }).then((rs) => apiOf(rs, "code_scanning_enabled"));
  const empty = await at(GH.ok([]));
  assert.equal(empty.result, "fail"); assert.equal(empty.detail, "code scanning returned no analysis");
  assert.equal((await at(GH.ok([{ created_at: "t1" }]))).detail, "code scanning analyses present; latest by ? at t1");
  assert.equal((await at(GH.ok(["x"]))).detail, "code scanning analyses present; latest by ? at ?");
  assert.equal((await at(res(403, { message: "Advanced Security must be enabled" }))).result, "skipped");
});

test("github: more repositories than --github-max-repos warns; none active gives skipped; extra repositories are deduplicated", async () => {
  const warns: string[] = [];
  const capped = await gh({}, { "github-max-repos": "1" }, [], warns);
  assert.ok(warns.some((w) => /2 repositories; checking the first 1/.test(w)), JSON.stringify(warns));
  assert.deepEqual([...new Set(of(capped, "github.codeowners").map((x) => x.resource))], ["repo acme/api"]);
  const none = await gh({ [GH.REPOS1]: GH.ok([{ full_name: "acme/old", archived: true }, { full_name: "acme/off", disabled: true }]) });
  assert.equal(one(none, "github.codeowners").resource, "repo acme/(none)");
  assert.equal(one(none, "github.codeowners").detail, "the organization has no active repository the token can see");
  const calls: string[] = [];
  const also = await gh({}, { "github-repo": "api", "github-also-repo": ["acme/api", "noslash"] }, calls);
  assert.deepEqual([...new Set(of(also, "github.codeowners").map((x) => x.resource))], ["repo acme/api"]);
});

test("github: an unreadable repository list still checks the extra repositories", async () => {
  const rs = await gh({ [GH.REPOS1]: res(403, { message: "no repo list" }), ...GH.repoRoutes("me/site", "main") }, { "github-also-repo": "me/site" });
  const cos = of(rs, "github.codeowners");
  assert.equal(cos.find((x) => x.resource === "repo acme/(list)")?.result, "skipped");
  assert.equal(cos.find((x) => x.resource === "repo me/site")?.result, "pass");
});

// ── Entra ID ─────────────────────────────────────────────────────────────────────────────────────────

const en = (over: Routes = {}, opts: Record<string, string | string[]> = {}, calls: string[] = []) =>
  runWith(EN.C, fakeRest(GRAPH_BASE, { ...EN.strong(), ...over }, calls), { opts });
const COV = "entra.users_mfa_covered";
const policies = (...ps: unknown[]) => ({ "/identity/conditionalAccess/policies": EN.page([...ps, EN.caLegacy, EN.caRisk]) });
const mfaPolicy = (users: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({ ...EN.caMfa, conditions: { ...EN.caMfa.conditions, users }, ...extra });

test("entra: a certificate file without a PEM certificate gives a 401 with the reason, and nothing reaches Graph", async () => {
  const dir = mkdtempSync(join(tmpdir(), "w405-entra-"));
  const file = join(dir, "bad.pem");
  writeFileSync(file, "not a certificate");
  const seen: string[] = [];
  const api = entraFromEnv({ ENTRA_TENANT_ID: EN.TENANT, ENTRA_CLIENT_ID: "cert-app", ENTRA_CLIENT_CERT_FILE: file },
    (async (u: string) => { seen.push(u); return new Response("{}", { status: 200 }); }) as unknown as typeof fetch);
  assert.ok(typeof api !== "string");
  const x = await api.get("/subscribedSkus");
  assert.equal(x.status, 401);
  assert.match(String((x.body as { message: string }).message), /holds no PEM certificate/);
  assert.deepEqual(seen, []);
  assert.match(String(entraFromEnv({ ENTRA_TENANT_ID: EN.TENANT, ENTRA_CLIENT_ID: "a" })), /ENTRA_CLIENT_SECRET or ENTRA_CLIENT_CERT_FILE are not all set/);
});

test("entra: a run without a sleep client still judges", async () => {
  const rs = await entra.run({ opts: {}, env: { ENTRA_TENANT_ID: EN.TENANT }, clients: { entra: fakeRest(GRAPH_BASE, EN.strong()) }, now: NOW, warn: () => {} });
  assert.equal(one(rs, COV).result, "pass");
});

test("entra: Conditional Access policies without conditions or grant controls are counted but credit nothing, named by id or ?", async () => {
  const rs = await en({ "/identity/conditionalAccess/policies": EN.page([{ id: "bare", state: "enabled" }, { state: "enabled", grantControls: { builtInControls: ["mfa"] } }]),
    "/policies/identitySecurityDefaultsEnforcementPolicy": res(200, { isEnabled: false }) });
  const mfa = one(rs, "entra.ca_mfa_all_users");
  assert.equal(mfa.result, "fail");
  assert.match(mfa.detail, /^2 Conditional Access polic\(ies\), 0 report-only; 0 enabled/);
  assert.equal(one(rs, "entra.security_defaults").result, "fail");
  const named = await en(policies({ ...EN.caMfa, displayName: undefined }));
  assert.match(one(named, "entra.ca_mfa_all_users").detail, /\("ca1" with 1 exclusion\(s\)\)/);
  const anon = await en(policies({ ...EN.caMfa, displayName: undefined, id: undefined }));
  assert.match(one(anon, "entra.ca_mfa_all_users").detail, /\("\?" with 1 exclusion\(s\)\)/);
});

test("entra.users_mfa_covered: a group referenced twice is read once; a role holder may be a user directly", async () => {
  const role = "role-1";
  const calls: string[] = [];
  const x = one(await en({ ...policies(mfaPolicy({ includeGroups: ["grpA"], includeRoles: [role] }), mfaPolicy({ includeGroups: ["grpA"], includeRoles: [role] }, { id: "ca9" })),
    "/groups/grpA/transitiveMembers": EN.page([{ id: "u1" }]),
    "/roleManagement/directory/roleAssignments": (url) => (url.includes(role) ? EN.page([{ principalId: "u2" }, { roleDefinitionId: role }]) : EN.page([])) }, {}, calls), COV);
  assert.equal(x.result, "pass", x.detail);
  assert.match(x.detail, /2 are in scope of MFA: 2 enabled Conditional Access polic/);
  assert.equal(calls.filter((c) => c === "/groups/grpA/transitiveMembers").length, 1);
  assert.equal(calls.filter((c) => c.includes(enc(role))).length, 1);
});
const enc = encodeURIComponent;

test("entra.users_mfa_covered: more than MAX_MEMBER_LOOKUPS groups leaves members unshown, so skipped with the reason", async () => {
  const groups = Array.from({ length: MAX_MEMBER_LOOKUPS + 1 }, (_, k) => `grp${k}`);
  const x = one(await en(policies(mfaPolicy({ includeGroups: groups }))), COV);
  assert.equal(x.result, "skipped", x.detail);
  assert.match(x.detail, /2 not shown covered \(u1, u2\), but more than 100 group and role lookups were needed/);
  // The same budget applies to roles: one role over the budget drops an exclusion.
  const roles = Array.from({ length: MAX_MEMBER_LOOKUPS + 1 }, (_, k) => `role${k}`);
  const y = one(await en(policies(mfaPolicy({ includeUsers: ["All"], excludeRoles: roles }))), COV);
  assert.equal(y.result, "skipped", y.detail);
  assert.match(y.detail, /has exclusions that could not be resolved/);
});

test("entra.users_mfa_covered: a group list truncated at 200 pages, or unreadable role assignments, are not credited", async () => {
  const trunc = one(await en({ ...policies(mfaPolicy({ includeUsers: ["All"], excludeGroups: ["big"] })),
    "/groups/big/transitiveMembers": (_u, n) => EN.page([{ id: `m${n}` }], `${GRAPH_BASE}/groups/big/transitiveMembers?$skiptoken=${n}`) }), COV);
  assert.equal(trunc.result, "skipped", trunc.detail);
  assert.match(trunc.detail, /a group's member list was truncated at 200 pages/);
  const roleErr = one(await en({ ...policies(mfaPolicy({ includeUsers: ["All"], excludeRoles: ["r-x"] })),
    "/roleManagement/directory/roleAssignments": (url) => (url.includes("r-x") ? res(403, { error: { message: "no RoleManagement" } }) : EN.page([])) }), COV);
  assert.equal(roleErr.result, "skipped", roleErr.detail);
  assert.match(roleErr.detail, /role assignments not readable: HTTP 403: no RoleManagement/);
  const roleGroupErr = one(await en({ ...policies(mfaPolicy({ includeUsers: ["All"], excludeRoles: ["r-g"] })),
    "/roleManagement/directory/roleAssignments": (url) => (url.includes("r-g") ? EN.page([{ principalId: "rag" }]) : EN.page([])),
    "/groups/rag/transitiveMembers": res(500, { error: { message: "oops" } }) }), COV);
  assert.equal(roleGroupErr.result, "skipped", roleGroupErr.detail);
  assert.match(roleGroupErr.detail, /group members not readable: HTTP 500: oops/);
});

test("entra.users_mfa_covered: a registration report cut at 200 pages makes a clean result skipped", async () => {
  const REG = "/reports/authenticationMethods/userRegistrationDetails";
  const x = one(await en({ [REG]: (_u, n) => EN.page(n === 1 ? [{ id: "u1", isMfaRegistered: true, isMfaCapable: true, isAdmin: true, methodsRegistered: ["fido2"] }, { id: "u2", isMfaRegistered: true, isMfaCapable: true }] : [], `${GRAPH_BASE}${REG}?$skiptoken=p${n}`) }), COV);
  assert.equal(x.result, "skipped", x.detail);
  assert.match(x.detail, /but a list was truncated at 200 pages, so not every account was seen/);
});

test("entra: report rows and users without ids are shown as ?; the fallback from the report keeps them", async () => {
  const REG = "/reports/authenticationMethods/userRegistrationDetails";
  const rs = await en({ [REG]: EN.page([{ isMfaRegistered: false, isAdmin: true, methodsRegistered: [] }, { id: "u1", isMfaRegistered: true, isMfaCapable: true }]),
    "/users": (url) => (url.includes("signInActivity") ? EN.page([{ accountEnabled: true, createdDateTime: daysAgo(400) }]) : url.includes("$filter=") ? EN.page([]) : res(403, { error: { message: "no" } })) });
  assert.match(one(rs, "entra.mfa_registered").detail, /1 member\(s\) not \(\?\)/);
  assert.match(one(rs, "entra.admins_phishing_resistant").detail, /1 do not \(\?\)/);
  assert.match(one(rs, "entra.stale_accounts").detail, /^1 of 1 enabled account\(s\).*\(\?\)/);
  const cov = one(rs, COV);
  assert.equal(cov.result, "fail");
  assert.match(cov.detail, /1 without a strong method \(\?\)/);
});

test("entra: security defaults unreadable leave users_mfa_covered to Conditional Access", async () => {
  const rs = await en({ "/policies/identitySecurityDefaultsEnforcementPolicy": res(403, { error: { message: "no Policy.Read.All" } }) });
  assert.equal(one(rs, "entra.security_defaults").result, "skipped");
  assert.equal(one(rs, COV).result, "pass");
  const both = await en({ "/policies/identitySecurityDefaultsEnforcementPolicy": res(403, {}), "/identity/conditionalAccess/policies": res(403, {}) });
  assert.match(one(both, COV).detail, /security defaults are not readable and Conditional Access is not readable/);
});

test("entra.global_admins_limited: an assignment without roleDefinitionId counts; one without a principal is ?", async () => {
  const x = one(await en({ "/roleManagement/directory/roleAssignments": EN.page([{ principalId: "a" }, { principalId: "b" }, { principalId: "c" }, { principalId: "d" }, { roleDefinitionId: GLOBAL_ADMIN_ROLE }, { principalId: "z", roleDefinitionId: "other" }]) }), "entra.global_admins_limited");
  assert.equal(x.result, "fail");
  assert.match(x.detail, /^5 principal\(s\) hold Global Administrator as an active assignment \(a, b, c, d, \?\)/);
});

test("entra.pim_no_permanent_admins: eligibility unreadable is skipped; a schedule without expiry info is permanent", async () => {
  const elig = one(await en({ "/roleManagement/directory/roleEligibilitySchedules": res(403, { error: { message: "no PIM" } }) }), "entra.pim_no_permanent_admins");
  assert.equal(elig.result, "skipped");
  assert.match(elig.detail, /^role eligibility schedules not readable: HTTP 403/);
  const act = one(await en({ "/roleManagement/directory/roleAssignmentSchedules": res(403, {}) }), "entra.pim_no_permanent_admins");
  assert.match(act.detail, /^role assignment schedules not readable/);
  const perm = one(await en({ "/roleManagement/directory/roleAssignmentSchedules": EN.page([
    { roleDefinitionId: GLOBAL_ADMIN_ROLE, assignmentType: "Assigned" },
    { principalId: "p2", roleDefinitionId: GLOBAL_ADMIN_ROLE, assignmentType: "Assigned", scheduleInfo: {} },
    { principalId: "p3", roleDefinitionId: GLOBAL_ADMIN_ROLE, assignmentType: "Assigned", scheduleInfo: { expiration: { type: "noExpiration" } } },
    { principalId: "p4", roleDefinitionId: GLOBAL_ADMIN_ROLE, assignmentType: "Assigned", scheduleInfo: { expiration: { type: "afterDateTime" } } },
  ]) }), "entra.pim_no_permanent_admins");
  assert.equal(perm.result, "fail");
  assert.match(perm.detail, /^3 permanent active and 1 eligible Global Administrator assignment\(s\) \(\?, p2, p3\)/);
});

test("entra.guest_invites_restricted: the policy read from a value list; an unreadable guest count is said so", async () => {
  const x = one(await en({ "/policies/authorizationPolicy": res(200, { value: [{ allowInvitesFrom: "none" }] }),
    "/users": (url) => (url.includes("$filter=") ? res(403, { error: { message: "no" } }) : EN.strong()["/users"] as never) }), "entra.guest_invites_restricted");
  assert.equal(x.result, "pass", x.detail);
  assert.match(x.detail, /"none" or "adminsAndGuestInviters" required; guest count not readable$/);
});

test("entra.stale_accounts: a user without signInActivity is judged by creation; a truncated list says so", async () => {
  const x = one(await en({ "/users": (url, n) => (url.includes("signInActivity")
    ? EN.page([{ id: `s${n}`, accountEnabled: true, createdDateTime: daysAgo(5) }], `${GRAPH_BASE}/users?$select=signInActivity&$skiptoken=${n}`)
    : EN.page([])) }), "entra.stale_accounts");
  assert.equal(x.result, "pass");
  assert.match(x.detail, /^0 of 200 enabled account\(s\).*; list truncated at 200 pages$/);
  assert.equal(x.complete, false);
});

test("entra.audit_log_available: an entry that is not an object shows ?; an empty log with licences unreadable is skipped", async () => {
  assert.equal(one(await en({ "/auditLogs/directoryAudits": EN.page(["x"]) }), "entra.audit_log_available").detail, "directory audit log readable; latest entry at ?");
  const x = one(await en({ "/auditLogs/directoryAudits": EN.page([]), "/subscribedSkus": res(403, {}) }), "entra.audit_log_available");
  assert.equal(x.result, "skipped");
  assert.match(x.detail, /licences not readable \(\/subscribedSkus\), and Entra ID Free keeps audit entries seven days/);
});

test("entra.risk_policies: no risk policy with licences unreadable is skipped, not failed", async () => {
  const x = one(await en({ "/subscribedSkus": res(403, {}), "/identity/conditionalAccess/policies": EN.page([EN.caMfa, EN.caLegacy]) }), "entra.risk_policies");
  assert.equal(x.result, "skipped");
  assert.equal(x.detail, "no risk-based policy; licences not readable, so P2 cannot be confirmed (/subscribedSkus)");
});

test("entra.users_mfa_covered: a /users row without an id is judged as ? and fails as missing from the report", async () => {
  const x = one(await en({ "/users": (url) => (url.includes("signInActivity") || url.includes("$filter=") ? EN.page([]) : EN.page([...EN.MEMBERS, { accountEnabled: true, userType: "Member" }])) }), COV);
  assert.equal(x.result, "fail");
  assert.match(x.detail, /1 without a strong method \(1 missing from the registration report\) \(\?\)/);
});

// ── readonly_http.ts and shared-cloud.ts helpers seen through results ───────────────────────────────

test("why: an OAuth error string with its description, an error code, and a 403 whose body names a rate limit", async () => {
  const { why, isRateLimited, firstIds } = await import("../src/sources/readonly_http.ts");
  assert.equal(why({ status: 400, headers: {}, body: { error: "invalid_client", error_description: "bad secret" } }), "HTTP 400: invalid_client: bad secret");
  assert.equal(why({ status: 400, headers: {}, body: { error: "invalid_client" } }), "HTTP 400: invalid_client");
  assert.equal(why({ status: 404, headers: {}, body: { error: { code: "Request_ResourceNotFound" } } }), "HTTP 404: Request_ResourceNotFound");
  assert.equal(why({ status: 502, headers: {}, body: "Bad   Gateway" }), "HTTP 502: Bad Gateway (the provider is unavailable; retried, try the run again later)");
  assert.equal(isRateLimited({ status: 403, headers: {}, body: { message: "You have exceeded a secondary rate limit" } }), true);
  assert.equal(isRateLimited({ status: 403, headers: {}, body: undefined }), false);
  assert.equal(firstIds(Array.from({ length: 12 }, (_, k) => `i${k}`)), " (first 10: i0, i1, i2, i3, i4, i5, i6, i7, i8, i9)");
});

test("shared-cloud: Retry-After as an HTTP date or junk, ageDays and httpWhy", async () => {
  const { retryAfterMs, ageDays, httpWhy } = await import("../src/sources/shared-cloud.ts");
  const now = Date.parse("2026-11-26T12:00:00Z");
  assert.equal(retryAfterMs({ "Retry-After": "2.5" }, now), 2500);
  assert.equal(retryAfterMs({ "retry-after": "Thu, 26 Nov 2026 12:00:04 GMT" }, now), 4000);
  assert.equal(retryAfterMs({ "retry-after": "later" }, now), undefined);
  assert.equal(retryAfterMs({}, now), undefined);
  assert.equal(ageDays(undefined, new Date(now)), undefined);
  assert.equal(ageDays("not a date", new Date(now)), undefined);
  assert.equal(ageDays("2026-11-24T12:00:00Z", new Date(now)), 2);
  assert.equal(httpWhy({ status: 403, headers: {}, body: "" }), "HTTP 403 (the identity may lack the read permission for this call)");
  assert.equal(httpWhy({ status: 500, headers: {}, body: "" }, "  disk\n full "), "HTTP 500: disk full");
});
