// W4-05 branch coverage for the device sources: Defender for Endpoint, Configuration Manager, Endpoint Central,
// JumpCloud, Ivanti Neurons for MDM and Jamf Pro. Each test drives one real behaviour (a pass, fail or skipped outcome,
// a detail text or an error path) against the same hand-written fakes as the per-source tests.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { OptionValue, Result, Source } from "../src/types.ts";
import type { Run } from "../src/sources/windows.ts";
import { NOW } from "./helpers.ts";
import { daysAgo, fakeRest, of, res, runWith, type Routes } from "./rest_fakes.ts";

import { DEFAULTS as DEF_DEFAULTS, DEFENDER_BASE, MAX_PAGES, MAX_VULN_ROWS, PAGE_MAX, defenderChecks, defenderFromEnv, defender_endpoint, pages } from "../src/sources/defender_endpoint.ts";
import * as DF from "./fixtures/rest/defender_endpoint.ts";
import { PATHS, configmgr, configmgrFromEnv } from "../src/sources/configmgr.ts";
import * as CM from "./fixtures/rest/configmgr.ts";
import { endpoint_central, endpointCentralFromEnv } from "../src/sources/endpoint_central.ts";
import * as EC from "./fixtures/rest/endpoint_central.ts";
import { jumpcloud, jumpcloudFromEnv, osVersionOf, platformOf } from "../src/sources/jumpcloud.ts";
import * as JC from "./fixtures/rest/jumpcloud.ts";
import { PAGE as IV_PAGE, detailPath, ivanti_mdm, ivantiMdmFromEnv } from "../src/sources/ivanti_mdm.ts";
import * as IV from "./fixtures/rest/ivanti_mdm.ts";
import { PAGE as JAMF_PAGE, jamf, jamfChecks, jamfFromEnv } from "../src/sources/jamf.ts";
import * as JF from "./fixtures/rest/jamf.ts";

type Row = Record<string, unknown>;
const noSleep = async () => {};
/** Runs a source with exactly the clients given (no client key means the source builds its own from env). */
const runRaw = (s: Source, clients: Record<string, unknown>, env: Record<string, string> = {}, opts: Record<string, OptionValue> = {}) =>
  s.run({ opts, env, clients: { sleep: noSleep, ...clients }, now: NOW, warn: () => {} });
const one = (rs: Result[], id: string) => { const r = of(rs, id); assert.equal(r.length, 1, `${id}: ${JSON.stringify(r)}`); return r[0]; };

// ---------------------------------------------------------------------------------------------------------------------
// Defender for Endpoint
// ---------------------------------------------------------------------------------------------------------------------

test("w405 defender: pages() stops at maxPages with the list marked truncated; the defaults are 100,000 devices and 1000 pages", async () => {
  assert.equal(DEF_DEFAULTS.maxDevices, 100_000);
  assert.equal(MAX_PAGES, 1000);
  const calls: string[] = [];
  const api = fakeRest(DEFENDER_BASE, { "/api/x": DF.page([{ id: "a" }]) }, calls);   // every page full (size 1)
  const r = await pages(api, "/api/x", 1, 100, false, 3);
  assert.ok(!("error" in r));
  assert.equal(r.items.length, 3);
  assert.equal(r.truncated, true);
  assert.equal(calls.length, 3, "no fourth page is asked");
  assert.deepEqual(calls, ["/api/x?$top=1&$skip=0", "/api/x?$top=1&$skip=1", "/api/x?$top=1&$skip=2"]);
});

test("w405 defender: pages() reading exactly maxItems from a short last page is complete; a page past it is truncated", async () => {
  const rows = [{ id: "a" }, { id: "b" }, { id: "c" }, { id: "d" }];
  const skipRoute = (n: number) => (u: string) => {
    const q = new URL(`https://x${u}`).searchParams, top = Number(q.get("$top")), skip = Number(q.get("$skip"));
    return DF.page(rows.slice(0, n).slice(skip, skip + top));
  };
  const exact = await pages(fakeRest(DEFENDER_BASE, { "/api/x": skipRoute(3) }), "/api/x", 2, 3);
  assert.ok(!("error" in exact));
  assert.deepEqual(exact.items.map((i) => i.id), ["a", "b", "c"]);
  assert.equal(exact.truncated, false);
  const over = await pages(fakeRest(DEFENDER_BASE, { "/api/x": skipRoute(4) }), "/api/x", 2, 3);
  assert.ok(!("error" in over));
  assert.equal(over.items.length, 3);
  assert.equal(over.truncated, true);
  // A page size above the item cap is cut to the cap, and a refusal comes back as the error.
  const calls: string[] = [];
  const denied = await pages(fakeRest(DEFENDER_BASE, { "/api/x": res(403, {}) }, calls), "/api/x?$filter=a", PAGE_MAX, 5);
  assert.ok("error" in denied && denied.error.status === 403);
  assert.deepEqual(calls, ["/api/x?$filter=a&$top=5&$skip=0"]);
});

test("w405 defender: a truncated antivirus list adds one skipped tenant result per antivirus check, complete false", async () => {
  const [a, b] = DF.avRows();
  const c = { ...a, id: "m3", machineId: "m3" };
  const routes: Routes = {
    ...DF.strong(),
    [DF.M]: DF.page([DF.machines()[0]]),   // one machine, a short page: not truncated
    [DF.AV]: (_u, n) => (n === 1 ? DF.page([a, b], `${DEFENDER_BASE}${DF.AV}?$skiptoken=next`) : DF.page([c])),
  };
  const calls: string[] = [];
  const rs = await defenderChecks(fakeRest(DEFENDER_BASE, routes, calls), "tenant-9",
    { seenDays: 14, maxExposure: 0, maxDevices: 2, allowPassive: false, pageSize: 2 }, NOW);
  assert.ok(!calls.some((u) => u.includes("skiptoken")), "the cap stops before the next link");
  for (const check of ["av_active_mode", "av_signatures_current"]) {
    const all = of(rs, `defender_endpoint.${check}`);
    assert.equal(all.length, 3, check);
    const cut = all.find((r) => r.resource === "defender tenant tenant-9")!;
    assert.equal(cut.result, "skipped");
    assert.equal(cut.complete, false);
    assert.match(cut.detail, /the antivirus health list stopped at 2 row\(s\) with an @odata\.nextLink or a full page still left \(--defender-max-devices 2\)/);
    for (const r of all.filter((x) => x !== cut)) assert.equal(r.complete, false, `${check} ${r.resource} is stamped incomplete`);
  }
  assert.match(of(rs, "defender_endpoint.av_active_mode")[0].detail, /list capped at 2 \(--defender-max-devices\)/);
  // The machine list was read whole: no tenant-level truncation result for the machine checks.
  assert.ok(!of(rs, "defender_endpoint.device_onboarded").some((r) => r.resource === "defender tenant tenant-9"));
});

test("w405 defender: machine fields missing or odd are skipped or failed with what was seen", async () => {
  const ms: Row[] = [
    { id: "m1", onboardingstatus: "Onboarded", healthStatus: "Inactive", exposureLevel: "" },   // lower-case field, no platform, no lastSeen
    { id: "m2", osPlatform: "Linux" },                                                         // no onboarding status
    { id: "m3", osPlatform: "Windows11", onboardingStatus: "Onboarded", lastSeen: daysAgo(1) }, // no healthStatus
    { id: "m4", osPlatform: "Windows11", onboardingStatus: "Onboarded", healthStatus: "Active" },// Active, no lastSeen
  ];
  const rs = await runWith(DF.C, fakeRest(DEFENDER_BASE, { ...DF.strong(), [DF.M]: DF.page(ms) }));
  const on = (c: string, id: string) => of(rs, `defender_endpoint.${c}`).find((r) => r.resource.endsWith(` ${id}`))!;
  assert.equal(on("device_onboarded", "m1").result, "pass");
  assert.match(on("device_onboarded", "m1").detail, /\(platform not reported\)/);
  assert.equal(on("device_onboarded", "m2").result, "skipped");
  assert.match(on("device_onboarded", "m2").detail, /onboardingStatus is not reported/);
  assert.equal(on("sensor_healthy", "m1").result, "fail");
  assert.equal(on("sensor_healthy", "m1").detail, "healthStatus is Inactive; Active required (platform not reported)");
  assert.equal(on("sensor_healthy", "m3").result, "skipped");
  assert.match(on("sensor_healthy", "m3").detail, /healthStatus is not reported/);
  assert.equal(on("sensor_healthy", "m4").result, "skipped");
  assert.match(on("sensor_healthy", "m4").detail, /Active but lastSeen is not reported/);
  const hx = one(rs, "defender_endpoint.high_exposure_devices");
  assert.equal(hx.result, "skipped");
  assert.match(hx.detail, /no onboarded machine reports an exposureLevel/);
});

test("w405 defender: no onboarded machine skips sensor_healthy and high_exposure_devices once each", async () => {
  const rs = await runWith(DF.C, fakeRest(DEFENDER_BASE, { ...DF.strong(), [DF.M]: DF.page([{ id: "m1", onboardingStatus: "CanBeOnboarded" }]) }));
  assert.equal(one(rs, "defender_endpoint.device_onboarded").result, "fail");
  for (const c of ["sensor_healthy", "high_exposure_devices"]) {
    const r = one(rs, `defender_endpoint.${c}`);
    assert.equal(r.result, "skipped");
    assert.equal(r.detail, "no onboarded machine among 1 listed");
  }
});

test("w405 defender: antivirus rows keep the latest per machine; missing ids, modes and dates are reported, not passed", async () => {
  const rows: Row[] = [
    { id: "only-id", avMode: "0", avIsSignatureUpToDate: "True", avIsEngineUpToDate: "True" },             // no machineId, no osKind
    { avMode: null },                                                                                         // no id at all
    { machineId: "dup", avMode: "2", lastSeenTime: daysAgo(5), avIsSignatureUpToDate: "True", avIsEngineUpToDate: "True" },
    { machineId: "dup", avMode: "0", lastSeenTime: daysAgo(1), avIsSignatureUpToDate: "True", avIsEngineUpToDate: "True" },
    { machineId: "dup", avMode: "2" },                                                                        // no lastSeenTime: never newer
    { machineId: "late", avMode: "2" },                                                                       // undated first row ...
    { machineId: "late", avMode: "0", lastSeenTime: daysAgo(3), avIsSignatureUpToDate: "True", avIsEngineUpToDate: "True" }, // ... replaced by a dated one
    { machineId: "odd", osKind: "linux", avMode: "9", avIsSignatureUpToDate: "Unknown", avIsEngineUpToDate: "True" },
    { machineId: "other", osKind: "windows", avMode: "", avIsSignatureUpToDate: "True", avIsEngineUpToDate: "False" },
  ];
  const rs = await runWith(DF.C, fakeRest(DEFENDER_BASE, { ...DF.strong(), [DF.AV]: DF.page(rows) }));
  const at = (c: string, id: string) => of(rs, `defender_endpoint.${c}`).find((r) => r.resource.endsWith(` ${id}`))!;
  assert.equal(of(rs, "defender_endpoint.av_active_mode").length, 6);
  assert.equal(at("av_active_mode", "late").result, "pass", "a dated row replaces an undated one");
  assert.equal(at("av_active_mode", "only-id").result, "pass");
  assert.match(at("av_active_mode", "only-id").detail, /\(os not reported\)/);
  assert.equal(at("av_active_mode", "?").result, "skipped");
  assert.match(at("av_active_mode", "?").detail, /^avMode not reported/);
  assert.equal(at("av_signatures_current", "?").detail, "avIsSignatureUpToDate not reported, avIsEngineUpToDate not reported, which does not show whether they are current (os not reported)");
  assert.equal(at("av_active_mode", "dup").result, "pass", "the newest row (avMode 0) wins over older and undated rows");
  assert.match(at("av_active_mode", "odd").detail, /avMode "9" \(undocumented value\)/);
  assert.equal(at("av_signatures_current", "odd").result, "skipped");
  assert.match(at("av_active_mode", "other").detail, /avMode "" \(Other\)/);
  assert.equal(at("av_signatures_current", "other").result, "fail");
});

test("w405 defender: an empty antivirus export skips both antivirus checks", async () => {
  const rs = await runWith(DF.C, fakeRest(DEFENDER_BASE, { ...DF.strong(), [DF.AV]: DF.page([]) }));
  for (const c of ["av_active_mode", "av_signatures_current"]) {
    const r = one(rs, `defender_endpoint.${c}`);
    assert.equal(r.result, "skipped");
    assert.match(r.detail, /lists no device/);
  }
});

test("w405 defender: critical vulnerabilities without a machine id count once; past MAX_VULN_ROWS a within-limit count is skipped", async () => {
  let rs = await runWith(DF.C, fakeRest(DEFENDER_BASE, { ...DF.strong(), [DF.V]: DF.page([{ severity: "Critical", fixingKbId: "5034441" }, { severity: "critical" }, { severity: "High", machineId: "m9" }]) }),
    { opts: { "defender-max-exposure": "1" } });
  let v = one(rs, "defender_endpoint.critical_vulnerability_devices");
  assert.equal(v.result, "pass");
  assert.match(v.detail, /^1 device\(s\) with at least one critical vulnerability \(1 of them fixed by a Microsoft update/);
  const full = Array.from({ length: PAGE_MAX }, () => ({ machineId: "m1", severity: "Critical" }));
  const calls: string[] = [];
  rs = await defenderChecks(fakeRest(DEFENDER_BASE, { ...DF.strong(), [DF.V]: DF.page(full) }, calls), "t", { seenDays: 14, maxExposure: 1, maxDevices: 10, allowPassive: false }, NOW);
  v = one(rs, "defender_endpoint.critical_vulnerability_devices");
  assert.equal(v.result, "skipped");
  assert.match(v.detail, new RegExp(`list stopped at ${MAX_VULN_ROWS} rows, so the count is incomplete`));
  assert.equal(calls.filter((c) => c.startsWith(DF.V)).length, MAX_VULN_ROWS / PAGE_MAX);
});

test("w405 defender: tamper protection without a count is skipped; 0 exposed passes; an Exception still fails, even when references are unreadable", async () => {
  const noCount = { ...DF.tamperRec(0), exposedMachinesCount: "2" };
  let rs = await runWith(DF.C, fakeRest(DEFENDER_BASE, { ...DF.strong(), [DF.R]: DF.page([{ id: "x" }, noCount]) }));
  let t = one(rs, "defender_endpoint.tamper_protection");
  assert.equal(t.result, "skipped"); assert.match(t.detail, /reports no exposedMachinesCount/);
  const zero: Row = { ...DF.tamperRec(0) }; delete zero.status;
  rs = await runWith(DF.C, fakeRest(DEFENDER_BASE, { ...DF.strong(), [DF.R]: DF.page([zero]) }));
  t = one(rs, "defender_endpoint.tamper_protection");
  assert.equal(t.result, "pass"); assert.match(t.detail, /status not reported/);
  rs = await runWith(DF.C, fakeRest(DEFENDER_BASE, { ...DF.strong(), [DF.R]: DF.page([DF.tamperRec(3, "Exception")]),
    [`${DF.R}/${DF.TAMPER_ID}/machineReferences`]: res(403, { error: { message: "Forbidden" } }) }));
  t = one(rs, "defender_endpoint.tamper_protection");
  assert.equal(t.result, "fail");
  assert.equal(t.detail, "\"Turn on Tamper Protection\" lists 3 exposed device(s) without tamper protection (status Exception: an exception covers it, the devices are still exposed)");
});

test("w405 defender: without a client the source builds one from env, and says which variables are missing", async () => {
  let rs = await runRaw(defender_endpoint, {}, { ENTRA_TENANT_ID: "t-entra" });
  assert.equal(rs.length, 7);
  for (const r of rs) {
    assert.equal(r.result, "skipped");
    assert.equal(r.resource, "defender tenant t-entra");
    assert.match(r.detail, /are not all set/);
  }
  // No sleep client: the real one is wired in and never needed.
  rs = await defender_endpoint.run({ opts: {}, env: {}, clients: { defender_endpoint: fakeRest(DEFENDER_BASE, DF.strong()) }, now: NOW, warn: () => {} });
  assert.ok(of(rs, "defender_endpoint.device_onboarded").every((r) => r.result === "pass" && r.resource.startsWith("defender device")));
  rs = await runRaw(defender_endpoint, { defender_endpoint: null });
  assert.ok(rs.every((r) => r.resource === "defender tenant (unknown)" && r.detail === "no Defender for Endpoint client"));
  // A certificate file stands in for the secret; a missing client id does not.
  assert.notEqual(typeof defenderFromEnv({ DEFENDER_TENANT_ID: "t", DEFENDER_CLIENT_ID: "c", DEFENDER_CLIENT_CERT_FILE: "/nonexistent.pem" }), "string");
  assert.equal(typeof defenderFromEnv({ DEFENDER_TENANT_ID: "t", DEFENDER_CLIENT_SECRET: "s" }), "string");
});

// ---------------------------------------------------------------------------------------------------------------------
// Configuration Manager
// ---------------------------------------------------------------------------------------------------------------------

test("w405 configmgr: the PowerShell transport turns every odd answer into a status and a short message", async () => {
  const via = async (run: Partial<Run>) => {
    const api = configmgrFromEnv({ CONFIGMGR_PROVIDER: "https://cm01.corp.example.com/" }, async () => ({ code: 0, stdout: "", stderr: "", ...run }), "win32");
    assert.ok(typeof api !== "string");
    return api.get(PATHS.devices);
  };
  assert.deepEqual(await via({ missing: true }), { status: 0, headers: {}, body: { message: "powershell.exe not found" } });
  assert.deepEqual((await via({ code: 1, stdout: "not json" })).body, { message: "PowerShell gave no answer (exit 1)" });
  assert.deepEqual((await via({ stdout: "42" })).body, { message: "PowerShell gave no answer" });
  assert.deepEqual(await via({ stdout: JSON.stringify({ status: "x", body: "The remote   name\r\ncould not be resolved" }) }),
    { status: 0, headers: {}, body: { message: "The remote name could not be resolved" } });
  assert.deepEqual((await via({ stdout: JSON.stringify({ status: 0 }) })).body, { message: "request failed" });
  assert.deepEqual(await via({ stdout: JSON.stringify({ status: 500, body: "<html>oops</html>" }) }), { status: 500, headers: {}, body: "<html>oops</html>" });
  assert.deepEqual((await via({ stdout: JSON.stringify({ status: 204, body: "" }) })).body, "");
  assert.deepEqual((await via({ stdout: JSON.stringify({ status: 200, body: { value: [] } }) })).body, { value: [] });
});

test("w405 configmgr: a site with only unknown or obsolete records skips every check once", async () => {
  const routes = CM.site([{ id: 1 }]);
  routes[PATHS.devices] = CM.ok([{ ...CM.device(1), Unknown: true }, { ...CM.device(2), IsObsolete: true }]);
  const rs = await runWith(CM.C, fakeRest(CM.BASE, routes));
  assert.equal(rs.length, 6);
  for (const r of rs) { assert.equal(r.result, "skipped"); assert.match(r.detail, /lists no device/); }
});

test("w405 configmgr: an unreadable update list skips updates_installed and never asks for compliance rows", async () => {
  const calls: string[] = [];
  const routes = { ...CM.strong(), [PATHS.updates]: res(403, { error: { message: "Forbidden" } }) };
  const rs = await runWith(CM.C, fakeRest(CM.BASE, routes, calls));
  assert.ok(!calls.includes(PATHS.updateStatus));
  for (const r of of(rs, "configmgr.updates_installed")) { assert.equal(r.result, "skipped"); assert.match(r.detail, /software update compliance not readable: .*HTTP 403/); }
  assert.ok(of(rs, "configmgr.last_seen").every((r) => r.result === "pass"));
  // The compliance rows unreadable: the same skip.
  const rs2 = await runWith(CM.C, fakeRest(CM.BASE, { ...CM.strong(), [PATHS.updateStatus]: res(500, { error: { message: "boom" } }) }));
  assert.ok(of(rs2, "configmgr.updates_installed").every((r) => r.result === "skipped" && /HTTP 500/.test(r.detail)));
});

test("w405 configmgr: unmatched compliance rows are ignored; more than five late updates are listed by KB or CI id", async () => {
  const old = Array.from({ length: 6 }, (_, i) => ({ CI_ID: String(200 + i), ...(i ? { ArticleID: `50000${i}` } : {}), IsExpired: false, DatePosted: daysAgo(90), SeverityName: "Important" }));
  const routes = CM.site([{ id: 7 }]);
  routes[PATHS.updates] = CM.ok([...CM.UPDATES, ...old, { CI_ID: "", ArticleID: "1" }]);
  routes[PATHS.updateStatus] = CM.ok([
    ...old.map((u) => ({ MachineID: "7", CI_ID: u.CI_ID, Status: "2" })),
    { CI_ID: 101, Status: 2 },                 // no MachineID
    { MachineID: 7, Status: 2 },               // no CI_ID
    { MachineID: 7, CI_ID: 999, Status: 2 },   // not a deployed update
  ]);
  const rs = await runWith(CM.C, fakeRest(CM.BASE, routes));
  const u = one(rs, "configmgr.updates_installed");
  assert.equal(u.result, "fail");
  assert.match(u.detail, /^6 deployed update\(s\) published more than 30 days ago/);
  assert.match(u.detail, /"200" "Important"/, "a row without ArticleID is named by its CI_ID");
  assert.match(u.detail, /, and 1 more$/);
});

test("w405 configmgr: baselines fail on Error or Non-Compliant (listing five), skip unknown states, and skip when unreadable", async () => {
  const routes = CM.site([{ id: 1 }, { id: 2 }]);
  routes[PATHS.baselines] = CM.ok([
    ...Array.from({ length: 6 }, (_, i) => ({ ResourceID: 1, LocalizedDisplayName: `Baseline ${i}`, ComplianceState: i === 0 ? 4 : "2" })),
    { ResourceID: 2, LocalizedDisplayName: "Pending", ComplianceState: 3 }, { ResourceID: 2, LocalizedDisplayName: "None" },
    { LocalizedDisplayName: "no resource" },
  ]);
  const rs = await runWith(CM.C, fakeRest(CM.BASE, routes));
  const [b1, b2] = of(rs, "configmgr.baselines_compliant");
  assert.equal(b1.result, "fail");
  assert.match(b1.detail, /^6 of 6 configuration item\(s\) not compliant: "Baseline 0" Error, "Baseline 1" Non-Compliant/);
  assert.match(b1.detail, /and 1 more$/);
  assert.equal(b2.result, "skipped");
  assert.equal(b2.detail, "2 configuration item(s), none with a known compliance state yet");
  const denied = await runWith(CM.C, fakeRest(CM.BASE, { ...CM.strong(), [PATHS.baselines]: res(403, { error: { message: "Forbidden" } }) }));
  assert.ok(of(denied, "configmgr.baselines_compliant").every((r) => r.result === "skipped" && /SMS_G_System_CI_ComplianceState not readable/.test(r.detail)));
});

test("w405 configmgr: a device without ResourceID, signature date or boolean IsClient is skipped where it cannot be judged", async () => {
  const routes = CM.site([{ id: 1 }]);
  const noId: Row = { ...CM.device(1) }; delete noId.ResourceID; delete noId.EPAntivirusSignatureLastUpdateDateTime;
  routes[PATHS.devices] = CM.ok([noId, { ...CM.device(3), IsClient: "yes" }]);
  const rs = await runWith(CM.C, fakeRest(CM.BASE, routes));
  const [c1, c3] = of(rs, "configmgr.client_installed");
  assert.equal(c1.result, "pass");
  assert.equal(c3.result, "skipped"); assert.equal(c3.detail, "IsClient not reported");
  assert.equal(of(rs, "configmgr.antimalware_signatures_current")[0].detail, "EPAntivirusSignatureLastUpdateDateTime not reported");
  assert.equal(of(rs, "configmgr.updates_installed")[0].result, "pass", "no ResourceID: no required row is matched");
  assert.equal(of(rs, "configmgr.baselines_compliant")[0].detail, "no configuration baseline reports a state for this device");
});

test("w405 configmgr: without a client the source builds one from env and explains what is missing", async () => {
  let rs = await runRaw(configmgr, {});
  assert.ok(rs.length === 6 && rs.every((r) => r.result === "skipped" && r.resource === "configmgr (unknown)" && /CONFIGMGR_PROVIDER is not set/.test(r.detail)));
  rs = await runRaw(configmgr, {}, { CONFIGMGR_PROVIDER: "https://cm01.corp.example.com/" });
  if (process.platform !== "win32") assert.ok(rs.every((r) => r.resource === "configmgr cm01.corp.example.com" && /Windows authentication/.test(r.detail)));
  rs = await configmgr.run({ opts: {}, env: {}, clients: { configmgr: fakeRest(CM.BASE, CM.strong()) }, now: NOW, warn: () => {} });
  assert.ok(of(rs, "configmgr.client_installed").every((r) => r.result === "pass" && r.resource.startsWith("configmgr device")));
  rs = await runRaw(configmgr, { configmgr: null });
  assert.ok(rs.every((r) => r.detail === "no administration service client"));
});

// ---------------------------------------------------------------------------------------------------------------------
// ManageEngine Endpoint Central
// ---------------------------------------------------------------------------------------------------------------------

const ecEnv = { ENDPOINT_CENTRAL_URL: EC.BASE, ENDPOINT_CENTRAL_CLIENT_ID: "1000.CLIENT", ENDPOINT_CENTRAL_CLIENT_SECRET: "secret-0123456789", ENDPOINT_CENTRAL_REFRESH_TOKEN: "1000.refresh-0123456789" };

test("w405 endpoint_central: a URL or accounts server that does not parse is refused; an answer without the token is passed through", async () => {
  assert.equal(endpointCentralFromEnv({ ...ecEnv, ENDPOINT_CENTRAL_URL: "not a url" }), "ENDPOINT_CENTRAL_URL is not a URL");
  assert.equal(endpointCentralFromEnv({ ...ecEnv, ENDPOINT_CENTRAL_ACCOUNTS_URL: "::" }), "ENDPOINT_CENTRAL_ACCOUNTS_URL is not a URL");
  const f = (async (url: string) => (url.includes("/oauth/v2/token")
    ? new Response(JSON.stringify({ access_token: "1000.access-0123456789", expires_in: 3600 }), { status: 200 })
    : new Response(JSON.stringify({ messageResponse: [{ resource_id: "1" }] }), { status: 200 }))) as unknown as typeof fetch;
  const api = endpointCentralFromEnv(ecEnv, f);
  assert.ok(typeof api !== "string");
  const r = await api.get(`${EC.SCAN}?toolID=2131`);
  assert.deepEqual(r.body, { messageResponse: [{ resource_id: "1" }] });
});

test("w405 endpoint_central: odd list and health pages: a non-list body is an error, a cap met exactly is complete, totalPages ends the report", async () => {
  // A scan body without messageResponse is an error for every check.
  let rs = await runWith(EC.C, fakeRest(EC.BASE, { ...EC.strong(), [EC.SCAN]: EC.ok({ Links: "x" }) }));
  assert.ok(rs.length === 6 && rs.every((r) => r.result === "skipped" && /scan computers list not readable/.test(r.detail)));
  // Exactly max computers and no next link: the list is whole.
  rs = await runWith(EC.C, fakeRest(EC.BASE, EC.strong()), { opts: { "endpoint-central-max-computers": "2", "endpoint-central-call-gap-ms": "0" } });
  assert.ok(rs.every((r) => r.complete !== false), "two of two computers read is complete");
  assert.ok(!of(rs, "endpoint_central.agent_installed")[0].detail.includes("only the first"));
  // The health report says totalPages 1 but still gives a next link: page 2 is never asked. Rows without a name or
  // domain match nothing.
  const calls: string[] = [];
  const routes = EC.strong();
  routes[EC.HEALTH] = EC.ok({ totalPages: 1, messageResponse: [{ MissingOsPatches: "0" }, { ComputerName: "anna-pc", Domain: "ACME", MissingOsPatches: 3 }],
    Links: { next: `${EC.HEALTH}?page=2&pageLimit=100` } });
  rs = await runWith(EC.C, fakeRest(EC.BASE, routes, calls), { opts: { "endpoint-central-call-gap-ms": "0" } });
  assert.equal(calls.filter((c) => c.startsWith(EC.HEALTH)).length, 1);
  const [p1, p2] = of(rs, "endpoint_central.os_patches");
  assert.equal(p1.result, "fail");
  assert.match(p1.detail, /^3 missing OS patch\(es\) \(Critical \?, Important \?, Health \?\)/);
  assert.equal(p2.result, "skipped");
  assert.match(p2.detail, /no row for this computer/);
});

test("w405 endpoint_central: an empty scan list skips every check once", async () => {
  const rs = await runWith(EC.C, fakeRest(EC.BASE, { ...EC.strong(), [EC.SCAN]: EC.ok({ messageResponse: [] }) }));
  assert.equal(rs.length, 6);
  for (const r of rs) assert.equal(r.detail, "Endpoint Central lists no computer; nothing to judge");
});

test("w405 endpoint_central: disk encryption bodies that show nothing are skipped; unnamed drives and methods still judge", async () => {
  const routes = EC.fleet([{ id: "1", tag: "S1", name: "a" }, { id: "2", tag: "S2", name: "b" }, { id: "3", tag: "S3", name: "c" }, { id: "4", tag: "S4", name: "d" }]);
  routes[`${EC.INV}/1/diskEncryptionStatus`] = EC.ok({ other: true });
  routes[`${EC.INV}/2/diskEncryptionStatus`] = EC.ok({ diskEncryptionStatusDetails: [{ logicalDriveName: "C:", encryptionStatus: "Unknown" }] });
  routes[`${EC.INV}/3/diskEncryptionStatus`] = EC.ok({ diskEncryptionStatusDetails: [{ encryptionStatus: "Encrypted" }] });
  routes[`${EC.INV}/4/diskEncryptionStatus`] = EC.ok({ diskEncryptionStatusDetails: [{ encryptionStatus: "Not Encrypted" }] });
  const rs = await runWith(EC.C, fakeRest(EC.BASE, routes), { opts: { "endpoint-central-call-gap-ms": "0" } });
  const d = of(rs, "endpoint_central.disk_encryption");
  assert.deepEqual(d.map((r) => r.result), ["skipped", "skipped", "pass", "fail"]);
  assert.match(d[0].detail, /^diskEncryptionStatusDetails not reported/);
  assert.match(d[1].detail, /^no drive reports an encryptionStatus of Encrypted or Not Encrypted \(1 listed\)/);
  // An unnamed drive is meant to show as "?", but the name filter strips the "?" too (endpoint_central.ts:176).
  assert.match(d[2].detail, /^all 1 drive\(s\) report Encrypted \(\) /);
  assert.match(d[3].detail, /^1 of 1 drive\(s\) Not Encrypted: ; every reported drive must be Encrypted/);
});

test("w405 endpoint_central: firewall bodies with no profile, a partial profile, or no lists are skipped", async () => {
  const routes = EC.fleet([{ id: "1", tag: "S1", name: "a" }, { id: "2", tag: "S2", name: "b" }, { id: "3", tag: "S3", name: "c" }, { id: "4", tag: "S4", name: "d" }]);
  routes[`${EC.INV}/1/firewall`] = EC.ok("not an object");
  routes[`${EC.INV}/2/firewall`] = EC.ok({ windowsFirewallDetails: "none", externalFirewallDetails: "none" });
  routes[`${EC.INV}/3/firewall`] = EC.ok({ windowsFirewallDetails: [{ domainProfileStatus: "Enabled", privateProfileStatus: "Disabled" }] });
  routes[`${EC.INV}/4/firewall`] = EC.ok({ windowsFirewallDetails: [{ domainProfileStatus: "Enabled", privateProfileStatus: "Enabled" }], externalFirewallDetails: [{ protectionStatus: "Disabled" }] });
  const rs = await runWith(EC.C, fakeRest(EC.BASE, routes), { opts: { "endpoint-central-call-gap-ms": "0" } });
  const f = of(rs, "endpoint_central.firewall");
  assert.ok(f.every((r) => r.result === "skipped"), JSON.stringify(f));
  assert.match(f[0].detail, /^firewall details not reported/);
  assert.match(f[1].detail, /^no Windows Firewall profile and no enabled third-party firewall reported \(0 third-party listed\)/);
  assert.match(f[2].detail, /^Windows Firewall profiles not all reported: domain Enabled, private Disabled, public not reported/);
  assert.match(f[3].detail, /public not reported/);
});

test("w405 endpoint_central: computers missing id, platform, version or install status are skipped where nothing can be read", async () => {
  const calls: string[] = [];
  const base = EC.computer({ id: "1", tag: "S1", name: "x" });
  const noId: Row = { ...base, os_platform: "9", agent_last_contact_time: NOW.getTime() - 86_400_000 }; delete noId.resource_id; delete noId.os_version; delete noId.resource_name; delete noId.domain_netbios_name;
  const noInst: Row = { ...EC.computer({ id: "2", tag: "S2", name: "y", o: { platform: "3", version: "6.8" } }), agent_last_contact_time: "  " }; delete noInst.installation_status;
  const mac: Row = EC.computer({ id: "3", tag: "S3", name: "z", o: { platform: "2", version: "14.2" } });
  const routes: Routes = EC.fleet([{ id: "3", tag: "S3", name: "z", o: { platform: "2" } }]);
  routes[EC.SCAN] = EC.ok({ messageResponse: [noId, noInst, mac], Links: { next: null } });
  routes[EC.HEALTH] = EC.ok({ messageResponse: [{ ComputerName: "z", Domain: "ACME" }] });
  const rs = await runWith(EC.C, fakeRest(EC.BASE, routes, calls), { opts: { "endpoint-central-min-os": ["linux=7.0", "*=14.0"], "endpoint-central-call-gap-ms": "0" } });
  const by = (c: string) => of(rs, `endpoint_central.${c}`);
  assert.equal(by("agent_installed")[0].resource, "endpoint_central computer ? serial S1");
  assert.equal(by("agent_installed")[0].result, "pass");
  assert.match(by("agent_installed")[0].detail, /\(unknown\)/);
  assert.equal(by("agent_installed")[1].result, "skipped");
  assert.match(by("agent_installed")[1].detail, /^installation_status not reported \(linux 6\.8\)/);
  assert.equal(by("last_contact")[0].result, "pass", "a numeric agent_last_contact_time is read");
  assert.equal(by("last_contact")[1].result, "skipped");
  // os_minimum: the "*" floor covers an unknown platform, but no version is reported; linux 6.8 is below 7.0; mac meets "*".
  assert.deepEqual(by("os_minimum").map((r) => r.result), ["skipped", "fail", "pass"]);
  assert.match(by("os_minimum")[0].detail, /^os_version not reported/);
  assert.match(by("os_patches")[2].detail, /^MissingOsPatches not reported \(Health not reported\)/);
  assert.equal(by("disk_encryption")[0].detail, "no resource_id (unknown)");
  assert.match(by("firewall")[1].detail, /the agent is not installed \(installation_status not reported\)/);
  assert.equal(calls.filter((c) => c.startsWith(EC.INV)).length, 2, "only the installed computer with an id is asked");
  // No floor for a platform when "*" is not given.
  const rs2 = await runWith(EC.C, fakeRest(EC.BASE, routes), { opts: { "endpoint-central-min-os": "windows=10.0", "endpoint-central-call-gap-ms": "0" } });
  assert.match(of(rs2, "endpoint_central.os_minimum")[1].detail, /^no --endpoint-central-min-os floor for linux/);
});

test("w405 endpoint_central: a 403 on firewall stops its later calls; a 500 is skipped per computer and calls go on", async () => {
  const calls: string[] = [];
  const routes = EC.strong();
  routes[`${EC.INV}/301/firewall`] = res(403, { error_code: "UAC_UNAUTHORIZED", error_description: "Unauthorized access" });
  routes[`${EC.INV}/301/diskEncryptionStatus`] = res(500, { error_description: "internal" });
  const rs = await runWith(EC.C, fakeRest(EC.BASE, routes, calls), { opts: { "endpoint-central-call-gap-ms": "0" } });
  const fw = of(rs, "endpoint_central.firewall");
  assert.ok(fw.every((r) => r.result === "skipped" && /computer firewall details not readable: .*HTTP 403/.test(r.detail)));
  assert.equal(calls.filter((c) => c.endsWith("/firewall")).length, 1);
  const de = of(rs, "endpoint_central.disk_encryption");
  assert.deepEqual(de.map((r) => r.result), ["skipped", "pass"]);
  assert.match(de[0].detail, /disk encryption status not readable: .*HTTP 500/);
  assert.equal(calls.filter((c) => c.endsWith("/diskEncryptionStatus")).length, 2);
});

test("w405 endpoint_central: without a client the source builds one from env; a bad URL names the server (unknown)", async () => {
  let rs = await runRaw(endpoint_central, {}, { ENDPOINT_CENTRAL_URL: "::" });
  assert.ok(rs.length === 6 && rs.every((r) => r.resource === "endpoint_central (unknown)" && /are not all set/.test(r.detail)));
  rs = await runRaw(endpoint_central, {}, { ENDPOINT_CENTRAL_URL: "file:///x" });
  assert.ok(rs.every((r) => r.resource === "endpoint_central (unknown)"), "a URL with no host names no server");
  rs = await runRaw(endpoint_central, { endpoint_central: null });
  assert.ok(rs.every((r) => r.detail === "ENDPOINT_CENTRAL_REFRESH_TOKEN is not set"));
  // No sleep client: the real sleep is used, and a zero gap never calls it.
  rs = await endpoint_central.run({ opts: { "endpoint-central-call-gap-ms": "0" }, env: {}, clients: { endpoint_central: fakeRest(EC.BASE, EC.strong()) }, now: NOW, warn: () => {} });
  assert.ok(of(rs, "endpoint_central.firewall").every((r) => r.result === "pass"));
});

// ---------------------------------------------------------------------------------------------------------------------
// JumpCloud
// ---------------------------------------------------------------------------------------------------------------------

test("w405 jumpcloud: platform and version are read from every documented shape", () => {
  assert.equal(platformOf({ os: "Windows" }), "windows");
  assert.equal(platformOf({ osFamily: "FreeBSD" }), "freebsd");
  assert.equal(platformOf({ os: "Solaris" }), "solaris");
  assert.equal(platformOf({}), "unknown");
  assert.deepEqual(osVersionOf({ osVersionDetail: { majorNumber: 14, minorNumber: "2" } }), { v: [14, 2, 0], from: "osVersionDetail numbers" });
  assert.deepEqual(osVersionOf({ osVersionDetail: { majorNumber: 10, minorNumber: "x", patchNumber: 3 } }), { v: [10, 0, 3], from: "osVersionDetail numbers" });
  assert.deepEqual(osVersionOf({ osVersionDetail: { majorNumber: 15 } }), { v: [15, 0, 0], from: "osVersionDetail numbers" });
  assert.deepEqual(osVersionOf({ version: "10.0.22631" }), { v: [10, 0, 22631], from: "version" });
  assert.equal(osVersionOf({}), undefined);
});

test("w405 jumpcloud: the region defaults to us and is case-insensitive", async () => {
  const seen: string[] = [];
  const f = (async (url: string) => { seen.push(url); return new Response("[]", { status: 200 }); }) as unknown as typeof fetch;
  const us = jumpcloudFromEnv({ JUMPCLOUD_API_KEY: "k" }, undefined, f);
  const inn = jumpcloudFromEnv({ JUMPCLOUD_API_KEY: "k" }, { region: "IN" }, f);
  assert.ok(typeof us !== "string" && typeof inn !== "string");
  await us.get("/systems"); await inn.get("/systems");
  assert.deepEqual(seen, ["https://console.jumpcloud.com/api/systems", "https://console.in.jumpcloud.com/api/systems"]);
});

test("w405 jumpcloud: organization settings: unreadable is skipped; a disabled minimum fails; out-of-range attempts fail; unknown flags show ?", async () => {
  let rs = await runWith(JC.C, fakeRest(JC.BASE, { ...JC.strong(), [`/organizations/${JC.ORG}`]: JC.ok("text") }));
  for (const c of ["admin_mfa_required", "password_policy", "account_lockout"]) assert.match(one(rs, `jumpcloud.${c}`).detail, /organization settings not readable/);
  rs = await runWith(JC.C, fakeRest(JC.BASE, { ...JC.strong(), ...JC.withPw({ enableMinLength: false, maxLoginAttempts: 0 }) }));
  assert.equal(one(rs, "jumpcloud.password_policy").result, "fail");
  assert.match(one(rs, "jumpcloud.password_policy").detail, /enableMinLength is false/);
  assert.equal(one(rs, "jumpcloud.account_lockout").result, "fail");
  rs = await runWith(JC.C, fakeRest(JC.BASE, { ...JC.strong(), [`/organizations/${JC.ORG}`]: JC.ok({ settings: { requireAdminMFA: true, passwordPolicy: { minLength: 16, maxLoginAttempts: 25 } } }) }));
  assert.equal(one(rs, "jumpcloud.password_policy").result, "pass");
  assert.match(one(rs, "jumpcloud.password_policy").detail, /minLength 16 \(enableMinLength \?\)/);
  const lock = one(rs, "jumpcloud.account_lockout");
  assert.equal(lock.result, "fail");
  assert.equal(lock.detail, "passwordPolicy.maxLoginAttempts 25 (enableMaxLoginAttempts ?), lockoutTimeInSeconds ?; 1 to 10 required");
});

test("w405 jumpcloud: a list body that is neither an array nor { results } is an error; unnamed policies show ?", async () => {
  let rs = await runWith(JC.C, fakeRest(JC.BASE, { ...JC.strong(), "/v2/authn/policies": JC.ok({ data: [] }) }));
  assert.match(one(rs, "jumpcloud.policies_require_mfa").detail, /authentication policies not readable/);
  const p: Row = { ...JC.policy("p1", { mfa: false }) }; delete p.type; delete p.name;
  rs = await runWith(JC.C, fakeRest(JC.BASE, { ...JC.strong(), "/v2/authn/policies": JC.ok([p]) }));
  const pol = one(rs, "jumpcloud.policies_require_mfa");
  assert.equal(pol.result, "fail");
  assert.match(pol.detail, /without obligations\.mfa\.required: .*\(\?\)/);
});

test("w405 jumpcloud: users without state or id are judged by id ?; a capped user list says so", async () => {
  const u: Row = { enable_user_portal_multifactor: false, totp_enabled: false };   // no _id, no state: active
  const rs = await runWith(JC.C, fakeRest(JC.BASE, { ...JC.strong(), "/systemusers": JC.v1([u], 30_000), "/v2/authn/policies": JC.ok([]) }));
  const e = one(rs, "jumpcloud.users_mfa_enrolled");
  assert.equal(e.result, "fail");
  assert.match(e.detail, /1 not enrolled.*\?/);
  assert.match(e.detail, /only the first 20000 users read/);
  assert.equal(e.complete, false);
  const r = one(rs, "jumpcloud.users_mfa_required");
  assert.equal(r.result, "fail");
  assert.match(r.detail, /^0 of 1 active user\(s\).*no enabled User Portal authentication policy requires MFA/);
});

test("w405 jumpcloud: no active user skips both user checks; unreadable policies leave a per-user gap skipped", async () => {
  let rs = await runWith(JC.C, fakeRest(JC.BASE, { ...JC.strong(), "/systemusers": JC.v1([JC.user("u1", { state: "STAGED" })]) }));
  for (const c of ["users_mfa_enrolled", "users_mfa_required"]) assert.match(one(rs, `jumpcloud.${c}`).detail, /^no active user; 1 staged or suspended/);
  rs = await runWith(JC.C, fakeRest(JC.BASE, { ...JC.strong(), ...JC.withUser({ required: false }), "/v2/authn/policies": res(403, { message: "Forbidden" }) }));
  const r = one(rs, "jumpcloud.users_mfa_required");
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /authentication policies are not readable to show whether one requires MFA for them: .*HTTP 403/);
});

test("w405 jumpcloud: no device skips the device checks; floors by platform, by *, or none; missing os and version are reported", async () => {
  let rs = await runWith(JC.C, fakeRest(JC.BASE, { ...JC.strong(), "/systems": JC.v1([]) }));
  for (const c of ["device_encrypted", "device_os_minimum", "device_last_contact"]) assert.equal(one(rs, `jumpcloud.${c}`).detail, "JumpCloud lists no device; nothing to judge");
  const bare: Row = { _id: "s5", serialNumber: "SN5", osFamily: "linux", fde: { active: false } };
  const routes = { ...JC.strong(), "/systems": JC.v1([bare, JC.system("s6", "SN6", { os: "Windows", family: "windows", version: "10.0.19045" })]) };
  rs = await runWith(JC.C, fakeRest(JC.BASE, routes), { opts: { "jumpcloud-min-os": "macos=14.0" } });
  const os = of(rs, "jumpcloud.device_os_minimum");
  assert.match(os[0].detail, /^no --jumpcloud-min-os floor for linux \(linux version not reported\)/);
  assert.match(os[1].detail, /^no --jumpcloud-min-os floor for windows/);
  assert.equal(of(rs, "jumpcloud.device_encrypted")[0].result, "fail");
  rs = await runWith(JC.C, fakeRest(JC.BASE, routes), { opts: { "jumpcloud-min-os": "*=10.0.22000" } });
  assert.deepEqual(of(rs, "jumpcloud.device_os_minimum").map((r) => r.result), ["skipped", "fail"]);
  assert.match(of(rs, "jumpcloud.device_os_minimum")[0].detail, /^OS version not reported/);
});

test("w405 jumpcloud: without a client the source builds one from JUMPCLOUD_API_KEY", async () => {
  let rs = await runRaw(jumpcloud, {});
  assert.ok(rs.length === 10 && rs.every((r) => r.result === "skipped" && r.detail === "JUMPCLOUD_API_KEY is not set" && r.resource === "jumpcloud org (unknown)"));
  rs = await runRaw(jumpcloud, {}, { JUMPCLOUD_API_KEY: "k", JUMPCLOUD_ORG_ID: JC.ORG }, { "jumpcloud-region": "mars" });
  assert.ok(rs.every((r) => /--jumpcloud-region must be one of us, eu, in/.test(r.detail) && r.resource === `jumpcloud org ${JC.ORG}`));
  rs = await runRaw(jumpcloud, { jumpcloud: null });
  assert.ok(rs.every((r) => r.detail === "JUMPCLOUD_API_KEY is not set"));
  // No sleep client: the real one is wired in and never needed.
  rs = await jumpcloud.run({ opts: { "jumpcloud-min-os": "macos=14.0" }, env: {}, clients: { jumpcloud: fakeRest(JC.BASE, JC.strong()) }, now: NOW, warn: () => {} });
  assert.equal(one(rs, "jumpcloud.admin_mfa_required").result, "pass");
});

// ---------------------------------------------------------------------------------------------------------------------
// Ivanti Neurons for MDM
// ---------------------------------------------------------------------------------------------------------------------

test("w405 ivanti_mdm: a URL that does not parse is refused", () => {
  assert.equal(ivantiMdmFromEnv({ IVANTI_MDM_URL: "not a url", IVANTI_MDM_USERNAME: "a", IVANTI_MDM_PASSWORD: "b" }), "IVANTI_MDM_URL is not a URL");
});

test("w405 ivanti_mdm: tenant metadata without a default space skips every check and asks for --ivanti-mdm-space-id", async () => {
  for (const body of [{ errors: null, result: { defaultDmPartitionId: "" } }, "text"]) {
    const rs = await runWith(IV.C, fakeRest(IV.BASE, { ...IV.strong(), [IV.META]: res(200, body) }));
    assert.equal(rs.length, 7);
    for (const r of rs) assert.equal(r.detail, "tenant metadata gives no defaultDmPartitionId; set --ivanti-mdm-space-id");
  }
});

test("w405 ivanti_mdm: bare (unwrapped) answers are read; a search body without searchResults is an error", async () => {
  const routes: Routes = {
    [IV.META]: res(200, { defaultDmPartitionId: IV.SPACE }),
    [IV.DEV]: res(200, { totalCount: 1, searchResults: [IV.row(IV.IPHONE)] }),
  };
  let rs = await runWith(IV.C, fakeRest(IV.BASE, routes));
  assert.equal(of(rs, "ivanti_mdm.device_compliant")[0].result, "pass");
  rs = await runWith(IV.C, fakeRest(IV.BASE, { ...routes, [IV.DEV]: IV.ok({ rows: [] }) }));
  assert.ok(rs.length === 7 && rs.every((r) => r.result === "skipped" && /device search not readable/.test(r.detail)));
});

test("w405 ivanti_mdm: search paging ends on a row without id, on a short page without totalCount, and at the page ceiling", async () => {
  // A row without an id ends the search; it is still judged as device ?.
  let calls: string[] = [];
  let rs = await runWith(IV.C, fakeRest(IV.BASE, { ...IV.strong(), [IV.DEV]: IV.ok({ totalCount: 99, searchResults: [{ ...IV.row(IV.IPHONE), id: undefined }] }) }, calls));
  assert.equal(calls.filter((c) => c.startsWith(`${IV.DEV}?`)).length, 1);
  assert.equal(of(rs, "ivanti_mdm.device_compliant")[0].resource, "ivanti device ? serial F2LTEST0002");
  // An empty page ends the search even when totalCount says more.
  calls = [];
  rs = await runWith(IV.C, fakeRest(IV.BASE, { ...IV.strong(), [IV.DEV]: (_u, k) => IV.ok({ totalCount: 5, searchResults: k === 1 ? [IV.row(IV.IPHONE)] : [] }) }, calls));
  assert.equal(calls.filter((c) => c.startsWith(`${IV.DEV}?`)).length, 2);
  assert.ok(of(rs, "ivanti_mdm.device_compliant").every((r) => r.complete === true));
  // A refused search: every check skipped with the status.
  rs = await runWith(IV.C, fakeRest(IV.BASE, { ...IV.strong(), [IV.DEV]: res(403, { errors: { globalErrors: [{ message: "Forbidden" }] } }) }));
  assert.ok(rs.length === 7 && rs.every((r) => r.result === "skipped" && /device search not readable: .*HTTP 403/.test(r.detail)));
  // No totalCount and a short page: done.
  calls = [];
  rs = await runWith(IV.C, fakeRest(IV.BASE, { ...IV.strong(), [IV.DEV]: IV.ok({ searchResults: [IV.row(IV.IPHONE)] }) }, calls));
  assert.equal(calls.filter((c) => c.startsWith(`${IV.DEV}?`)).length, 1);
  assert.ok(of(rs, "ivanti_mdm.device_compliant").every((r) => r.complete === true));
  // A server that keeps answering one row while totalCount says thousands: stopped after ceil(max/PAGE)+2 pages.
  calls = [];
  let n = 0;
  rs = await runWith(IV.C, fakeRest(IV.BASE, { ...IV.strong(), [IV.DEV]: () => IV.ok({ totalCount: 10_000, searchResults: [IV.row({ id: 1000 + n++, serial: `SN${n}`, plat: "IOS" })] }) }, calls),
    { opts: { "ivanti-mdm-max-devices": String(IV_PAGE + 1) } });
  assert.equal(calls.filter((c) => c.startsWith(`${IV.DEV}?`)).length, 4);
  const dc = of(rs, "ivanti_mdm.device_compliant");
  assert.equal(dc.length, 4);
  assert.ok(dc.every((r) => r.complete === false));
  // Exactly max devices with nothing left: the cap is met but the list is complete.
  rs = await runWith(IV.C, fakeRest(IV.BASE, IV.strong()), { opts: { "ivanti-mdm-max-devices": "2" } });
  assert.ok(of(rs, "ivanti_mdm.device_compliant").every((r) => r.complete === true && !/only the first/.test(r.detail)));
});

test("w405 ivanti_mdm: only retired devices skips every check; lastCheckin as ISO or digits is read, anything else is not", async () => {
  let rs = await runWith(IV.C, fakeRest(IV.BASE, IV.space([{ ...IV.IPHONE, o: { state: "RETIRED" } }])));
  assert.equal(rs.length, 7);
  for (const r of rs) assert.match(r.detail, /^the device space lists no active device; 1 retired, wiped or pending device\(s\) not judged; nothing to judge/);
  const routes = IV.space([]);
  routes[IV.DEV] = IV.ok({ totalCount: 3, searchResults: [
    { ...IV.row({ id: 1, serial: "A", plat: "IOS" }), lastCheckin: daysAgo(2) },
    { ...IV.row({ id: 2, serial: "B", plat: "IOS" }), lastCheckin: String(Date.parse(daysAgo(40))) },
    { ...IV.row({ id: 3, serial: "C", plat: "IOS" }), lastCheckin: true },
  ] });
  rs = await runWith(IV.C, fakeRest(IV.BASE, routes));
  assert.deepEqual(of(rs, "ivanti_mdm.last_checkin").map((r) => r.result), ["pass", "fail", "skipped"]);
  assert.match(of(rs, "ivanti_mdm.last_checkin")[1].detail, /^last client check-in 40 day\(s\) ago/);
});

test("w405 ivanti_mdm: os floors by platform, by macos for OSX, by *, or none; an unnamed platform and a missing version are reported", async () => {
  const devs: Row[] = [
    { ...IV.row(IV.MAC), platformVersion: "13.6" },
    { ...IV.row({ id: 2, serial: "B", plat: "ANDROID" }), platformVersion: null },
    { ...IV.row({ id: 3, serial: "C", plat: "IOS" }) },
  ];
  delete devs[2].platformType;
  const routes = IV.space([IV.MAC]);
  routes[IV.DEV] = IV.ok({ totalCount: 3, searchResults: devs });
  let rs = await runWith(IV.C, fakeRest(IV.BASE, routes), { opts: { "ivanti-mdm-min-os": ["macos=14.0"] } });
  let os = of(rs, "ivanti_mdm.os_minimum");
  assert.equal(os[0].result, "fail");
  assert.match(os[0].detail, /is below the --ivanti-mdm-min-os floor 14\.0/);
  assert.match(os[1].detail, /^--ivanti-mdm-min-os names no floor for platformType ANDROID \(ANDROID version not reported\)/);
  assert.match(os[2].detail, /platformType UNKNOWN/);
  rs = await runWith(IV.C, fakeRest(IV.BASE, routes), { opts: { "ivanti-mdm-min-os": ["*=13.0"] } });
  os = of(rs, "ivanti_mdm.os_minimum");
  assert.deepEqual(os.map((r) => r.result), ["pass", "skipped", "pass"]);
  assert.match(os[1].detail, /^platformVersion not reported/);
});

test("w405 ivanti_mdm: passcode falls back to passcodeCompliant, else is skipped; an undocumented BitLocker value is skipped", async () => {
  const routes = IV.space([]);
  routes[IV.DEV] = IV.ok({ totalCount: 3, searchResults: [
    { ...IV.row({ id: 1, serial: "A", plat: "ANDROID" }), passcodeCompliantWithProfiles: null, passcodeCompliant: false },
    { ...IV.row({ id: 2, serial: "B", plat: "IOS" }), passcodeCompliantWithProfiles: null, passcodeCompliant: null },
    { ...IV.row({ id: 3, serial: "C", plat: "WINDOWS_PHONE" }), bitLockerEncryptionStatus: "ENCRYPTING" },
  ] });
  const rs = await runWith(IV.C, fakeRest(IV.BASE, routes));
  const p = of(rs, "ivanti_mdm.passcode_compliant");
  assert.equal(p[0].result, "fail"); assert.match(p[0].detail, /^passcodeCompliant is false/);
  assert.equal(p[1].result, "skipped"); assert.match(p[1].detail, /^neither passcodeCompliantWithProfiles nor passcodeCompliant reported/);
  const d = one(rs, "ivanti_mdm.disk_encryption");
  assert.equal(d.result, "skipped");
  assert.match(d.detail, /^bitLockerEncryptionStatus is ENCRYPTING; FULLY_ENCRYPTED required/);
});

test("w405 ivanti_mdm: a Mac whose details give no firewall settings object is skipped for firewall; a 500 on details skips without stopping", async () => {
  const calls: string[] = [];
  const mac2 = { id: 105, serial: "C02TEST0005", plat: "OSX" };
  const routes = IV.space([IV.MAC, mac2]);
  routes[detailPath("101")] = res(500, { errors: { globalErrors: [{ code: "500", message: "boom" }] } });
  routes[detailPath("105")] = IV.ok({ ...IV.detail(mac2), osxFirewallSettings: "on" });
  const rs = await runWith(IV.C, fakeRest(IV.BASE, routes, calls));
  assert.equal(calls.filter((c) => /^\/device\/\d+$/.test(c)).length, 2, "a 500 does not stop the details calls");
  const fw = of(rs, "ivanti_mdm.firewall");
  assert.match(fw[0].detail, /device details not readable: .*HTTP 500/);
  assert.equal(fw[1].result, "skipped");
  assert.match(fw[1].detail, /^osxFirewallSettings\.firewallEnabled not reported/);
});

test("w405 ivanti_mdm: without a client the source builds one from env; the run works without username or password env", async () => {
  let rs = await runRaw(ivanti_mdm, {}, { IVANTI_MDM_URL: "::" });
  assert.ok(rs.length === 7 && rs.every((r) => r.resource === "ivanti_mdm (unknown)" && /are not all set/.test(r.detail)));
  rs = await runRaw(ivanti_mdm, {}, { IVANTI_MDM_URL: "file:///x", IVANTI_MDM_USERNAME: "a", IVANTI_MDM_PASSWORD: "b" });
  assert.ok(rs.every((r) => r.resource === "ivanti_mdm (unknown)" && r.detail === "IVANTI_MDM_URL must be https"));
  rs = await runRaw(ivanti_mdm, { ivanti_mdm: null });
  assert.ok(rs.every((r) => r.detail === "IVANTI_MDM_PASSWORD is not set"));
  rs = await ivanti_mdm.run({ opts: {}, env: {}, clients: { ivanti_mdm: fakeRest(IV.BASE, IV.strong()) }, now: NOW, warn: () => {} });
  assert.equal(of(rs, "ivanti_mdm.device_compliant").length, 2);
  assert.ok(of(rs, "ivanti_mdm.device_compliant").every((r) => r.result === "pass" && r.resource.startsWith("ivanti device")));
});

// ---------------------------------------------------------------------------------------------------------------------
// Jamf Pro
// ---------------------------------------------------------------------------------------------------------------------

test("w405 jamf: missing variables and a URL that does not parse are refused; a token error other than 404 is not retried elsewhere", async () => {
  assert.equal(jamfFromEnv({ JAMF_URL: "https://acme.jamfcloud.com", JAMF_CLIENT_ID: "a" }), "JAMF_URL, JAMF_CLIENT_ID and JAMF_CLIENT_SECRET are not all set");
  assert.equal(jamfFromEnv({ JAMF_URL: "not a url", JAMF_CLIENT_ID: "a", JAMF_CLIENT_SECRET: "b" }), "JAMF_URL is not a URL");
  const seen: string[] = [];
  const f = (async (url: string) => { seen.push(url); return new Response("{}", { status: 500 }); }) as unknown as typeof fetch;
  const api = jamfFromEnv({ JAMF_URL: "https://acme.jamfcloud.com", JAMF_CLIENT_ID: "a", JAMF_CLIENT_SECRET: "secret-0123456789" }, f);
  assert.ok(typeof api !== "string");
  const r = await api.get(JF.INV);
  assert.notEqual(r.status, 200);
  assert.deepEqual(seen, ["https://acme.jamfcloud.com/api/v1/oauth/token"], "no fallback to /api/oauth/token on a 500");
  assert.ok(!JSON.stringify(r).includes("secret-0123456789"));
});

test("w405 jamf: without totalCount, a full first page asks for the next until an empty page; an error on page 2 skips the inventory checks", async () => {
  const first = Array.from({ length: JAMF_PAGE }, (_, i) => JF.computer(String(i + 1), `SN${i + 1}`));
  const page = (u: string) => new URL(`https://x${u}`).searchParams.get("page");
  const calls: string[] = [];
  let rs = await runWith(JF.C, fakeRest(JF.BASE, { ...JF.strong(), [JF.INV]: (u) => (page(u) === "0" ? JF.ok({ results: first }) : JF.ok({ results: [] })) }, calls));
  assert.deepEqual(calls.filter((c) => c.startsWith(JF.INV)).map(page), ["0", "1"]);
  assert.equal(of(rs, "jamf.managed").length, JAMF_PAGE);
  rs = await runWith(JF.C, fakeRest(JF.BASE, { ...JF.strong(), [JF.INV]: (u) => (page(u) === "0" ? JF.ok({ results: first }) : res(500, { errors: [{ description: "boom" }] })) }));
  for (const c of ["filevault", "os_minimum", "last_inventory", "managed"]) {
    const r = one(rs, `jamf.${c}`);
    assert.equal(r.result, "skipped"); assert.match(r.detail, /computer inventory not readable: .*HTTP 500/);
  }
  assert.ok(of(rs, "jamf.device_wipe_recorded").length >= 1, "erase records are judged from their own endpoint");
});

test("w405 jamf: no computer skips the inventory checks; a capped list says so; missing version and partition state are reported", async () => {
  let rs = await runWith(JF.C, fakeRest(JF.BASE, { ...JF.strong(), [JF.INV]: JF.inv([]) }));
  for (const c of ["filevault", "os_minimum", "last_inventory", "managed"]) assert.equal(one(rs, `jamf.${c}`).detail, "Jamf Pro lists no computer; nothing to judge");
  const c = JF.computer("1", "C02TEST0001");
  delete (c.operatingSystem as Row).version;
  delete (c.diskEncryption as Row).bootPartitionEncryptionDetails;
  (c.diskEncryption as Row).fileVault2Enabled = false;
  rs = await runWith(JF.C, fakeRest(JF.BASE, { ...JF.strong(), [JF.INV]: JF.inv([c, JF.computer("2", "C02TEST0002")], 2) }), { opts: { "jamf-max-computers": "1" } });
  const fv = one(rs, "jamf.filevault");
  assert.equal(fv.result, "fail");
  assert.equal(fv.detail, "fileVault2Enabled is false (boot partition state not reported) (macOS version not reported; Jamf Pro API v4)");
  assert.equal(fv.complete, false);
  assert.match(one(rs, "jamf.os_minimum").detail, /^operatingSystem\.version not reported/);
  rs = await runWith(JF.C, fakeRest(JF.BASE, JF.strong()), { opts: { "jamf-max-computers": "1" } });
  assert.match(one(rs, "jamf.filevault").detail, /only the first 1 computers read \(--jamf-max-computers\)/);
});

test("w405 jamf: erase records of any client type are named, odd states are pending, and other command types are ignored", async () => {
  const rows: Row[] = [
    { dateSent: daysAgo(2), client: { clientType: "MOBILE_DEVICE", managementId: "mob-1" }, commandState: "ACKNOWLEDGED", commandType: "ERASE_DEVICE" },
    { dateSent: daysAgo(3), client: { managementId: "mgmt-1" }, commandState: "WEIRD" },                         // no clientType, no commandType
    { dateSent: daysAgo(4), client: { clientType: "COMPUTER" } },                                                  // no managementId, no state
    { dateSent: daysAgo(1), client: { managementId: "lock-1", clientType: "COMPUTER" }, commandState: "ACKNOWLEDGED", commandType: "DEVICE_LOCK" },
    { client: { managementId: "nodate", clientType: "COMPUTER" }, commandState: "ACKNOWLEDGED" },                // no dateSent: outside the period
  ];
  const rs = await runWith(JF.C, fakeRest(JF.BASE, { ...JF.strong(), [JF.CMD]: JF.cmds(rows) }));
  const w = of(rs, "jamf.device_wipe_recorded");
  const by = Object.fromEntries(w.map((r) => [r.resource, r]));
  assert.equal(by["jamf mobile device management id mob-1"].result, "pass");
  assert.equal(by["jamf computer 1 serial C02TEST0001"].result, "skipped");
  assert.match(by["jamf computer 1 serial C02TEST0001"].detail, /ERASE_DEVICE WEIRD, requested .*pending for 3 day\(s\)/);
  assert.match(by["jamf computer management id ?"].detail, /ERASE_DEVICE not reported/);
  assert.ok(!w.some((r) => r.resource.includes("lock-1") || r.resource.includes("nodate")));
  assert.equal(w.length, 3);
});

test("w405 jamf: erase pages stop when totalCount is reached and give up, truncated, after 50 full pages", async () => {
  const full = (n: number) => Array.from({ length: JAMF_PAGE }, (_, i) => ({ dateSent: daysAgo(2), client: { managementId: `m${n}-${i}`, clientType: "COMPUTER" }, commandState: "ACKNOWLEDGED" }));
  let calls: string[] = [];
  let rs = await runWith(JF.C, fakeRest(JF.BASE, { ...JF.strong(), [JF.CMD]: JF.ok({ totalCount: JAMF_PAGE, results: full(0) }) }, calls));
  assert.equal(calls.filter((c) => c.startsWith(JF.CMD)).length, 1);
  assert.equal(of(rs, "jamf.device_wipe_recorded").length, JAMF_PAGE);
  calls = [];
  rs = await runWith(JF.C, fakeRest(JF.BASE, { ...JF.strong(), [JF.CMD]: (_u, n) => JF.ok({ results: full(n) }) }, calls));
  assert.equal(calls.filter((c) => c.startsWith(JF.CMD)).length, 50);
  const w = of(rs, "jamf.device_wipe_recorded");
  assert.equal(w.length, 50 * JAMF_PAGE);
  assert.ok(w.every((r) => r.result === "pass" && r.complete === false));
});

test("w405 jamf: jamfChecks without wipeDays uses the default period", async () => {
  const calls: string[] = [];
  const rs = await jamfChecks(fakeRest(JF.BASE, { ...JF.strong(), [JF.CMD]: JF.cmds([]) }, calls), "acme", { inventoryDays: 14, maxComputers: 10, minOs: new Map() }, NOW);
  assert.match(one(rs, "jamf.device_wipe_recorded").detail, /^no ERASE_DEVICE command in the last \d+ days \(--jamf-wipe-days\)/);
  assert.equal(one(rs, "jamf.os_minimum").result, "skipped");
});

test("w405 jamf: without a client the source builds one from env and names the server (unknown) when JAMF_URL is unusable", async () => {
  let rs = await runRaw(jamf, {}, { JAMF_URL: "::" });
  assert.ok(rs.length === 5 && rs.every((r) => r.resource === "jamf (unknown)" && /are not all set/.test(r.detail)));
  rs = await runRaw(jamf, {}, { JAMF_URL: "file:///x", JAMF_CLIENT_ID: "a", JAMF_CLIENT_SECRET: "b" });
  assert.ok(rs.every((r) => r.resource === "jamf (unknown)" && r.detail === "JAMF_URL must be https"));
  rs = await runRaw(jamf, { jamf: null }, { JAMF_URL: "https://acme.jamfcloud.com" });
  assert.ok(rs.every((r) => r.resource === "jamf acme.jamfcloud.com" && r.detail === "JAMF_CLIENT_SECRET is not set"));
  rs = await jamf.run({ opts: {}, env: {}, clients: { jamf: fakeRest(JF.BASE, JF.strong()) }, now: NOW, warn: () => {} });
  assert.equal(of(rs, "jamf.filevault").length, 2);
});
