// The Gusto source against a fake shaped like Gusto's list-employees and terminations references, joined with the fake
// Okta of the HR fixtures.
import { test } from "node:test";
import assert from "node:assert/strict";
import { GUSTO_API_VERSION, GUSTO_CHECKS, GUSTO_DEFAULTS, PER, employeesPath, gusto, gustoFromEnv, personOf } from "../src/sources/gusto.ts";
import { PROBES } from "../src/doctor.ts";
import type { RestApi } from "../src/sources/readonly_http.ts";
import type { OptionValue, Result } from "../src/types.ts";
import { NOW } from "./helpers.ts";
import { fakeRest, of, res } from "./rest_fakes.ts";
import { okta, q, trainingCsv } from "./fixtures/local/hris.ts";
import { COMPANY, EMPLOYEES, GOPTS, GUSTO, GUSTO_TOKEN, current, gustoRoutes, ok, terminated } from "./fixtures/local/gusto.ts";

async function run(api: RestApi | null, opts: Record<string, OptionValue | undefined> = {}, env: Record<string, string> = { GUSTO_ACCESS_TOKEN: GUSTO_TOKEN }): Promise<Result[]> {
  return gusto.run({ opts: { ...GOPTS, ...opts } as Record<string, OptionValue>, env, clients: { gusto: api, okta: okta(), sleep: async () => {} }, now: NOW, warn: () => {} });
}

test("gusto: reads current and terminated employees, asking for custom fields only when a field is named", async () => {
  const calls: string[] = [];
  const rs = await run(fakeRest(GUSTO, gustoRoutes(), calls));
  assert.deepEqual(calls.slice(0, 2), [employeesPath(COMPANY, false, 1, true), employeesPath(COMPANY, true, 1, true)]);
  assert.equal(q(calls[0]).get("per"), String(PER));
  assert.ok(calls.includes("/v1/employees/emp-5/terminations"), "a leaver without a termination in the list is looked up");
  assert.ok(!calls.includes("/v1/employees/emp-3/terminations"), "a leaver with one is not");
  for (const id of GUSTO_CHECKS) assert.ok(of(rs, `gusto.${id}`).length >= 1, id);
  const plain: string[] = [];
  await run(fakeRest(GUSTO, gustoRoutes(), plain), { "gusto-ack-field": undefined, "gusto-background-field": undefined });
  assert.ok(!plain[0].includes("include="), plain[0]);
});

test("gusto: a strong company passes every check it can judge, and nothing personal or secret reaches a result", async () => {
  const rs = await run(fakeRest(GUSTO, gustoRoutes()), { "training-csv": trainingCsv("emp-2,Security Awareness 2026,2026-06-10\n") });
  for (const r of rs) assert.equal(r.result, "pass", `${r.check} [${r.resource}]: ${r.detail}`);
  assert.deepEqual(of(rs, "gusto.leaver_access_removed").map((r) => r.resource), [`gusto company ${COMPANY} employee emp-3 left 2026-09-30`]);
  assert.match(of(rs, "gusto.termination_recorded")[0].detail, /2 terminated employee\(s\), 1 of them since 2025-10-15: 0 without/);
  // The people list (P17-b) carries work emails only: never a name, a personal email or a birth date.
  const all = JSON.stringify(rs.map(({ population: _, ...r }) => r));
  for (const s of ["Dana", "Fay", "personal.example", "1980-04-02", "acme.example", GUSTO_TOKEN]) assert.ok(!all.includes(s), `${s} leaked`);
  const list = JSON.stringify(of(rs, "gusto.people")[0].population);
  assert.match(list, /acme\.example/);
  for (const s of ["Dana", "Fay", "personal.example", "1980-04-02", GUSTO_TOKEN]) assert.ok(!list.includes(s), `${s} in the people list`);
});

test("gusto: the client sends GET with a bearer token and the API version, to production or the demo host only", async () => {
  const seen: { url: string; method?: string; headers: Record<string, string> }[] = [];
  const f = (async (url: string, init: RequestInit) => {
    seen.push({ url, method: init.method, headers: init.headers as Record<string, string> });
    return new Response("[]", { status: 200 });
  }) as typeof fetch;
  for (const demo of [false, true]) {
    const api = gustoFromEnv({ GUSTO_ACCESS_TOKEN: GUSTO_TOKEN }, demo, f);
    assert.ok(typeof api !== "string");
    await api.get("/v1/token_info");
    assert.equal((await api.get("https://evil.example.com/v1/token_info")).status, 0);
  }
  assert.deepEqual(seen.map((s) => s.url), ["https://api.gusto.com/v1/token_info", "https://api.gusto-demo.com/v1/token_info"]);
  for (const s of seen) {
    assert.equal(s.method, "GET");
    assert.equal(s.headers.authorization, `Bearer ${GUSTO_TOKEN}`);
    assert.equal(s.headers["x-gusto-api-version"], GUSTO_API_VERSION);
  }
  assert.equal(gustoFromEnv({}), "GUSTO_ACCESS_TOKEN is not set");
});

test("gusto.onboarding_complete: a hire still inside the window is skipped, an overdue one fails, an older incomplete one fails the summary", async () => {
  const late = { ...current()[1], uuid: "emp-6", hired_at: "2026-08-01", onboarded: false, onboarding_status: "self_onboarding_invited_overdue" };
  const fresh = { ...current()[1], uuid: "emp-7", hired_at: "2026-10-01", onboarded: false, onboarding_status: "self_onboarding_invited" };
  const old = { ...current()[0], uuid: "emp-8", manager_uuid: "emp-1", onboarded: false, onboarding_status: "admin_onboarding_incomplete" };
  const rs = await run(fakeRest(GUSTO, gustoRoutes({ current: [...current(), late, fresh, old] })));
  const byRes = new Map(of(rs, "gusto.onboarding_complete").map((r) => [r.resource.replace(`gusto company ${COMPANY}`, "").trim(), r]));
  assert.equal(byRes.get("employee emp-2 started 2026-06-01")!.result, "pass");
  assert.equal(byRes.get("employee emp-6 started 2026-08-01")!.result, "fail");
  assert.match(byRes.get("employee emp-6 started 2026-08-01")!.detail, /self_onboarding_invited_overdue.*within 30 days/);
  assert.equal(byRes.get("employee emp-7 started 2026-10-01")!.result, "skipped");
  assert.equal(byRes.get("")!.result, "fail");
  assert.match(byRes.get("")!.detail, /2 active employee\(s\).*1 with onboarding incomplete \(emp-8\)/);
  // A longer window turns the overdue hire into a skip.
  const wide = await run(fakeRest(GUSTO, gustoRoutes({ current: [...current(), late] })), { "gusto-onboarding-days": "90" });
  assert.equal(of(wide, "gusto.onboarding_complete").find((r) => r.resource.includes("emp-6"))!.result, "skipped");
  // Nobody active: nothing to judge. Only hires: no summary line.
  assert.equal(of(await run(fakeRest(GUSTO, gustoRoutes({ current: [] }))), "gusto.onboarding_complete")[0].result, "skipped");
  const hiresOnly = of(await run(fakeRest(GUSTO, gustoRoutes({ current: [current()[1]] }))), "gusto.onboarding_complete");
  assert.equal(hiresOnly.length, 1);
});

test("gusto.termination_recorded: a leaver with no last day fails; refused terminations skip; no leaver skips", async () => {
  let rs = await run(fakeRest(GUSTO, gustoRoutes({ extra: { "/v1/employees/emp-5/terminations": ok([]) } })));
  assert.equal(of(rs, "gusto.termination_recorded")[0].result, "fail");
  assert.match(of(rs, "gusto.termination_recorded")[0].detail, /1 without a termination effective date \(emp-5\)/);
  rs = await run(fakeRest(GUSTO, gustoRoutes({ extra: { "/v1/employees/emp-5/terminations": res(403, { errors: [{ message: "missing scope" }] }) } })));
  const r = of(rs, "gusto.termination_recorded")[0];
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /employments:read/);
  assert.equal(r.apiError?.status, 403);
  // A transient failure on one lookup leaves that leaver without a last day, judged as such.
  rs = await run(fakeRest(GUSTO, gustoRoutes({ extra: { "/v1/employees/emp-5/terminations": res(500, {}) } })));
  assert.equal(of(rs, "gusto.termination_recorded")[0].result, "fail");
  rs = await run(fakeRest(GUSTO, gustoRoutes({ terminated: [] })));
  assert.equal(of(rs, "gusto.termination_recorded")[0].result, "skipped");
});

test("gusto: leavers past the lookup cap are counted, and the result is marked incomplete", async () => {
  const many = Array.from({ length: GUSTO_DEFAULTS.maxTerminationLookups + 2 }, (_, i) => ({ uuid: `x-${i}`, terminated: true }));
  const calls: string[] = [];
  const rs = await run(fakeRest(GUSTO, gustoRoutes({ terminated: many.slice(0, 99), extra: {
    [EMPLOYEES]: (url) => {
      if (q(url).get("terminated") !== "true") return ok(current());
      return q(url).get("page") === "1" ? ok(many.slice(0, PER)) : q(url).get("page") === "2" ? ok(many.slice(PER, 2 * PER)) : ok(many.slice(2 * PER));
    } } }), calls));
  assert.ok(calls.includes(employeesPath(COMPANY, true, 3, true)), "pages are followed while full");
  const r = of(rs, "gusto.termination_recorded")[0];
  assert.match(r.detail, /\(2 not looked up: at most 200 per run\)/);
  assert.equal(r.complete, false);
});

test("gusto: X-Total-Pages ends paging on a full page", async () => {
  const full = Array.from({ length: PER }, (_, i) => ({ uuid: `a-${i}`, terminated: false, onboarded: true, manager_uuid: "emp-1", jobs: [{ title: "Staff", hire_date: "2020-01-01" }] }));
  const calls: string[] = [];
  await run(fakeRest(GUSTO, gustoRoutes({ extra: {
    [EMPLOYEES]: (url) => (q(url).get("terminated") === "true" ? ok(terminated()) : ok(full, { "x-total-pages": "1" })) } }), calls));
  assert.ok(!calls.includes(employeesPath(COMPANY, false, 2, true)));
});

test("gusto: a custom field no employee carries is reported as misnamed; an unreadable list skips every check without the token", async () => {
  let rs = await run(fakeRest(GUSTO, gustoRoutes()), { "gusto-ack-field": "Handbook signed" });
  assert.deepEqual(of(rs, "gusto.hire_acknowledgement").map((r) => r.result), ["skipped"]);
  assert.match(of(rs, "gusto.hire_acknowledgement")[0].detail, /no employee carries the custom field "Handbook signed"/);
  assert.equal(of(rs, "gusto.hire_background_check")[0].result, "pass");
  rs = await run({ get: async () => res(401, { message: `invalid token ${GUSTO_TOKEN}` }) });
  assert.equal(rs.length, GUSTO_CHECKS.length);
  assert.ok(rs.every((r) => r.result === "skipped" && /employees \(current\) not readable: HTTP 401/.test(r.detail) && r.apiError?.status === 401));
  assert.ok(!JSON.stringify(rs).includes(GUSTO_TOKEN));
});

test("gusto: missing company, token, client or a bad period skip every check; validate refuses a bad uuid or field", async () => {
  for (const [opts, env, client, why] of [
    [{ "gusto-company": undefined }, undefined, fakeRest(GUSTO, gustoRoutes()), /--gusto-company is not given/],
    [{ "gusto-company": "acme" }, undefined, fakeRest(GUSTO, gustoRoutes()), /--gusto-company is not given/],
    [{ "gusto-since": "soon" }, undefined, fakeRest(GUSTO, gustoRoutes()), /--gusto-since must be a date/],
    [{}, {}, undefined, /GUSTO_ACCESS_TOKEN is not set/],
    [{}, undefined, null, /no Gusto client/],
  ] as const) {
    const rs = client === undefined
      ? await gusto.run({ opts: { ...GOPTS }, env: { ...(env ?? {}) }, clients: {}, now: NOW, warn: () => {} })
      : await run(client, opts as Record<string, OptionValue | undefined>);
    assert.equal(rs.length, GUSTO_CHECKS.length);
    for (const r of rs) { assert.equal(r.result, "skipped"); assert.match(r.detail, why); }
  }
  assert.match(gusto.validate!({ "gusto-company": "acme" })!, /company uuid/);
  assert.match(gusto.validate!({ "gusto-company": COMPANY, "gusto-ack-field": "bad;field" })!, /--gusto-ack-field must be a custom field name/);
  assert.equal(gusto.validate!({ "gusto-company": COMPANY, "gusto-background-field": "Background check" }), undefined);
  assert.match(gusto.describe({ "gusto-company": COMPANY, "gusto-demo": true }), /demo API/);
  assert.match(gusto.describe({}), /company \(none\) \(production/);
});

test("gusto personOf: the primary job's title, the latest hire and termination dates, and nothing else kept", () => {
  const p = personOf({ uuid: "u", work_email: " w@x.example ", email: "home@personal.example", first_name: "Ann", terminated: true, onboarding_status: "onboarding_completed",
    jobs: [{ title: "Old", hire_date: "2018-01-01" }, { title: " Lead ", hire_date: "2024-05-01", primary: true }],
    terminations: [{ effective_date: "2020-01-01" }, { effective_date: "2025-03-31" }] });
  assert.deepEqual(p, { id: "u", email: "w@x.example", status: "terminated", hired: "2024-05-01", left: "2025-03-31", managerId: undefined, title: "Lead",
    dates: { ack: undefined, background: undefined }, onboarded: true, onboardingStatus: "onboarding_completed", terminated: true });
  const bare = personOf({});
  assert.equal(bare.id, "?");
  assert.equal(bare.status, "active");
  assert.equal(bare.title, undefined);
  assert.equal(bare.onboarded, false);
});

test("doctor gusto: token_info, then the employees read; the company must match and write scopes warn", async () => {
  const dctx = (routes = gustoRoutes(), opts: Record<string, OptionValue> = { "gusto-company": COMPANY }, calls: string[] = []) =>
    ({ opts, env: {}, clients: { gusto: fakeRest(GUSTO, routes, calls), sleep: async () => {} }, now: NOW, warn: () => {} });
  const calls: string[] = [];
  let out = await PROBES.gusto(dctx(gustoRoutes(), { "gusto-company": COMPANY }, calls));
  assert.deepEqual(out.map((c) => [c.what, c.verdict]), [["credentials", "pass"], ["GET /v1/token_info", "pass"], [`GET ${EMPLOYEES}`, "pass"]]);
  assert.ok(calls.some((c) => /[?&]per=1$/.test(c)), calls.join(" "));
  out = await PROBES.gusto(dctx(gustoRoutes({ extra: { "/v1/token_info": ok({ scope: "employees:read employees:write companies:write", resource: { type: "Company", uuid: "0b1d3f0e-2a4c-4e8b-9f61-0c5d2e8a9b10" } }) } })));
  assert.equal(out.find((c) => c.what === "company")!.verdict, "fail");
  assert.match(out.find((c) => c.what === "least privilege")!.detail, /employees:write, companies:write/);
  out = await PROBES.gusto(dctx(gustoRoutes(), {}));
  assert.deepEqual(out.map((c) => [c.what, c.verdict]), [["credentials", "pass"], ["GET /v1/token_info", "pass"], ["input", "fail"]]);
  assert.match(out[2].fix!, new RegExp(COMPANY));
  out = await PROBES.gusto(dctx(gustoRoutes({ extra: { "/v1/token_info": res(401, {}) } })));
  assert.deepEqual(out.map((c) => c.verdict), ["pass", "fail"]);
  out = await PROBES.gusto(dctx(gustoRoutes({ extra: { "/v1/token_info": ok("not json") } }), {}));
  assert.match(out.at(-1)!.fix!, /<company uuid>/);
  const noEnv = await PROBES.gusto({ opts: {}, env: {}, clients: {}, now: NOW, warn: () => {} });
  assert.deepEqual(noEnv.map((c) => c.verdict), ["fail"]);
});

test("doctor gitlab: the group and its projects, or only the token when no group is given", async () => {
  const { GITLAB_API, strong, GROUP, PROJECTS1 } = await import("./fixtures/rest/gitlab.ts");
  const calls: string[] = [];
  const out = await PROBES.gitlab({ opts: { "gitlab-group": "acme" }, env: {}, clients: { gitlab: fakeRest(GITLAB_API, { ...strong(), "/groups/acme/projects?include_subgroups=true&archived=false&per_page=1": ok([]) }, calls), sleep: async () => {} }, now: NOW, warn: () => {} });
  assert.deepEqual(out.map((c) => c.verdict), ["pass", "pass", "pass"]);
  assert.deepEqual(calls, [GROUP, PROJECTS1.replace("per_page=100", "per_page=1")]);
  const bare: string[] = [];
  await PROBES.gitlab({ opts: {}, env: {}, clients: { gitlab: fakeRest(GITLAB_API, { "/groups": ok([]) }, bare), sleep: async () => {} }, now: NOW, warn: () => {} });
  assert.deepEqual(bare, ["/groups?per_page=1"]);
  const none = await PROBES.gitlab({ opts: {}, env: {}, clients: {}, now: NOW, warn: () => {} });
  assert.match(none[0].detail, /GITLAB_TOKEN is not set/);
});
