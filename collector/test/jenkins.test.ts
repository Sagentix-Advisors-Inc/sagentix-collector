import { test } from "node:test";
import assert from "node:assert/strict";
import { COMPUTERS, jenkins, jenkinsFromEnv, jenkinsUrl, PLUGINS, ROOT, warningsOf } from "../src/sources/jenkins.ts";
import { contractSuite, fakeRest, of, res, runWith, type Routes } from "./rest_fakes.ts";
import { BASE, C, H, JOB, SIGNUP, build, builds, ok, strong } from "./fixtures/rest/jenkins.ts";
import { NOW } from "./helpers.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const one = (rs: Awaited<ReturnType<typeof run>>, c: string) => { const m = of(rs, `jenkins.${c}`); assert.equal(m.length, 1, c); return m[0]; };
const ENV = { JENKINS_USER: "u", JENKINS_API_TOKEN: "11-0123456789" };

test("jenkins: a token never travels over http, except to the same machine; the https check fails without a call", async () => {
  assert.equal(jenkinsUrl("http://127.0.0.1:8080/jenkins/")?.base, "http://127.0.0.1:8080/jenkins");
  for (const bad of ["ftp://x", "nope", "https://a:b@x", "https://x?y=1", undefined]) assert.equal(jenkinsUrl(bad), undefined);
  assert.match(String(jenkinsFromEnv({ ...ENV, JENKINS_URL: "http://jenkins.corp" })), /it was not sent/);
  const rs = await jenkins.run({ opts: {}, env: { ...ENV, JENKINS_URL: "http://jenkins.corp" }, clients: {}, now: NOW, warn: () => {} });
  assert.equal(one(rs, "https_only").result, "fail");
  assert.ok(rs.filter((r) => r.check !== "jenkins.https_only").every((r) => r.result === "skipped")); assert.equal(rs.length, jenkins.emits.length);
  let auth = "";
  const api = jenkinsFromEnv({ ...ENV, JENKINS_URL: BASE }, (async (_u: string, i: RequestInit) => { auth = (i.headers as Record<string, string>).authorization; assert.equal(i.method, "GET"); return new Response("{}", { status: 200 }); }) as typeof fetch);
  assert.ok(typeof api !== "string"); await api.get(ROOT);
  assert.equal(auth, `Basic ${Buffer.from("u:11-0123456789").toString("base64")}`);
});

test("jenkins: a proxy that answers for Jenkins is never read as Jenkins refusing or allowing", async () => {
  const login = res(200, "<html>Sign in to Acme</html>");
  const rs = await run({ "anonymous:/api/json": login, "anonymous:/signup": login });
  assert.equal(one(rs, "no_anonymous_access").result, "skipped"); assert.equal(one(rs, "signup_closed").result, "skipped");
  // The sign-up page sends no X-Jenkins header: seen live on 2.541.1 and 2.580.3.
  assert.equal(one(await run({ "anonymous:/signup": res(200, SIGNUP, {}) }), "signup_closed").result, "fail");
  assert.equal(one(await run({ "anonymous:/signup": res(403, "", H) }), "signup_closed").result, "skipped");
});

test("jenkins: without Overall/SystemRead the plugin checks are skipped, and the web page Jenkins answers with stays out", async () => {
  const rs = await run({ [PLUGINS]: res(403, '<!DOCTYPE html><html><head data-crumb-value="SECRETCRUMB">', H) });
  for (const c of ["plugins_no_known_vulnerabilities", "audit_plugin_active"]) { assert.equal(one(rs, c).result, "skipped"); assert.match(one(rs, c).detail, /SystemRead.*HTTP 403/); }
  assert.ok(!JSON.stringify(rs).includes("SECRETCRUMB"));
});

test("jenkins: an unreadable update centre, or a pattern that is not valid, skips; a warning without a range covers every version", async () => {
  for (const u of [res(503, {}), ok({ warnings: [{ id: "x", type: "core", name: "core", versions: [{ pattern: "(" }] }] }), ok({})]) {
    const rs = await run({ "updates:/update-center.actual.json": u });
    for (const c of ["core_no_known_vulnerabilities", "plugins_no_known_vulnerabilities"]) assert.equal(one(rs, c).result, "skipped");
  }
  assert.equal(warningsOf({ warnings: [{ id: "x", type: "core", name: "core" }] })![0].patterns.length, 0);
  assert.equal(one(await run({ "updates:/update-center.actual.json": ok({ warnings: [{ id: "x", type: "core", name: "core" }] }) }), "core_no_known_vulnerabilities").result, "fail");
});

test("jenkins: values not shown are skipped, never passed", async () => {
  const rs = await run({ [ROOT]: res(200, { url: null }), [COMPUTERS]: ok({ computer: [] }) });
  for (const c of ["security_enabled", "csrf_protection", "agent_controller_security", "core_no_known_vulnerabilities", "builtin_node_no_executors"]) assert.equal(one(rs, c).result, "skipped", c);
});

test("jenkins.deployments_attributable: pages of 100 to the start of the period, a running build left out, each line says how it began and never who", async () => {
  const calls: string[] = [];
  const full = Array.from({ length: 100 }, (_, i) => build(200 - i, 1 + i / 10, i ? "hudson.model.Cause$UserIdCause" : "com.cloudbees.jenkins.GitHubPushCause"));
  const rs = await runWith(C, fakeRest(C.base, { ...strong(), [JOB]: (u) => (decodeURIComponent(u).includes("{0,100}") ? builds([{ ...build(201, 0), building: true }, ...full.slice(0, 99)]) : builds([build(101, 300, "hudson.triggers.TimerTrigger$TimerTriggerCause"), build(100, 400)])) }, calls));
  const r = one(rs, "deployments_attributable"), p = r.population!;
  assert.equal(r.result, "pass"); assert.equal(p.complete, true); assert.equal(p.items.length, 100);
  assert.match(p.items[0], /^platform\/deploy-prod#200 \| [\d-]+ \| SUCCESS \| started by a change in the repository$/);
  assert.match(p.items[99], /started by a schedule/);
  const remote = one(await run({ [JOB]: builds([build(1, 2, "hudson.model.Cause$RemoteCause"), build(2, 3, "jenkins.branch.BranchEventCause"), build(3, 4, "org.example.OtherCause")]) }), "deployments_attributable");
  assert.equal(remote.result, "fail"); assert.match(remote.detail, /\(#1\)/); assert.match(remote.population!.items[0], /a remote call with a shared token$/);
  assert.equal(one(await run({}, { "jenkins-deploy-job": undefined }), "deployments_attributable").result, "skipped");
  assert.equal(one(await run({ [JOB]: res(404, "") }), "deployments_attributable").result, "skipped");
  assert.equal(one(await run({ [JOB]: builds([build(1, 200)]) }), "deployments_attributable").result, "skipped");
});

test("jenkins: a 403 that does not come from Jenkins is a proxy's, and is skipped", async () => {
  assert.equal(one(await run({ "anonymous:/api/json": res(403, "blocked", {}) }), "no_anonymous_access").result, "skipped");
});

test("jenkins.deployments_attributable: an anonymous person or a cause Jenkins does not know is no cause; the user id stays home", async () => {
  const anon = { ...build(2, 2), actions: [{ causes: [{ _class: "hudson.model.Cause$UserIdCause", userId: null }] }] };
  const r = one(await run({ [JOB]: builds([anon, build(1, 3, "hudson.model.Cause$LegacyCodeCause")]) }), "deployments_attributable");
  assert.equal(r.result, "fail"); assert.match(r.detail, /\(#2, #1\)/);
  assert.ok(!JSON.stringify(await run()).includes("someone"));
});

test("jenkins: builds that were deleted make the list incomplete; the numbers show it", async () => {
  const held = async (bs: unknown[], next?: number) => one(await run({ [JOB]: builds(bs, next) }), "deployments_attributable");
  assert.equal((await held([build(3, 2), build(2, 30), build(1, 200)])).population!.complete, true);
  const kept = await held([build(950, 2), build(949, 10), build(948, 20)]);   // a retention rule of three builds
  assert.equal(kept.result, "pass"); assert.equal(kept.complete, false); assert.equal(kept.population!.complete, false); assert.match(kept.detail, /no longer held/);
  assert.equal((await held([build(3, 2), build(1, 200)])).population!.complete, false);   // #2 is gone
  assert.equal((await held([build(3, 2), build(2, 5), build(1, 200)], 5)).complete, false);   // #4, the newest, is gone
  const old = await held([build(950, 2), build(949, 100), build(948, 120)]);   // whole for the 90 days judged, not for the year listed
  assert.equal(old.complete, true); assert.equal(old.population!.complete, false);
});
