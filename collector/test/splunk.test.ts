import { test } from "node:test";
import assert from "node:assert/strict";
import { INDEXES, splunkFromEnv, splunkUrl } from "../src/sources/splunk.ts";
import { contractSuite, fakeRest, of, res, runWith, type Routes } from "./rest_fakes.ts";
import { BASE, C, index, ok, strong } from "./fixtures/rest/splunk.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const one = (rs: Awaited<ReturnType<typeof run>>, c: string) => { const m = of(rs, `splunk.${c}`); assert.equal(m.length, 1, c); return m[0]; };

test("splunk: Bearer token, GET only, to the management address", async () => {
  const seen: [string, RequestInit][] = [];
  const api = splunkFromEnv({ SPLUNK_TOKEN: "eyJ0123456789" }, BASE, (async (u: string, i: RequestInit) => { seen.push([u, i]); return new Response("{}"); }) as typeof fetch);
  assert.ok(typeof api !== "string"); await api.get(INDEXES);
  assert.equal(seen[0][0], `${BASE}${INDEXES}`); assert.equal(seen[0][1].method, "GET");
  assert.equal(splunkUrl(`${BASE}/`), BASE); assert.equal(splunkUrl("http://acme.splunkcloud.com:8089"), undefined);
});

test("splunk: Splunk Cloud refusing the index list skips both index checks and keeps the role check", async () => {
  const rs = await run({ [INDEXES]: res(404, { messages: [{ type: "ERROR", text: "Not Found" }] }) });
  assert.equal(one(rs, "indexes_receiving").result, "skipped"); assert.equal(one(rs, "index_retention").result, "skipped");
  assert.equal(one(rs, "admin_roles_limited").result, "pass");
});

test("splunk: internal and empty indexes are not judged unless named; a named index that is missing fails", async () => {
  assert.match(one(await run(), "indexes_receiving").detail, /^2 index/);
  const named = await run({}, { "splunk-index": ["main", "firewall"] });
  assert.equal(one(named, "indexes_receiving").result, "fail"); assert.match(one(named, "indexes_receiving").detail, /firewall/);
  assert.equal(one(await run({ [INDEXES]: ok([index("main", 1, 400, { frozenTimePeriodInSecs: undefined })]) }), "index_retention").result, "skipped");
});

test("splunk: a role named on purpose may hold administrator capabilities", async () => {
  const over = { "/services/authorization/roles?output_mode=json&count=0": ok([{ name: "secops", content: { capabilities: ["edit_roles"] } }]) };
  assert.equal(one(await run(over), "admin_roles_limited").result, "fail");
  assert.equal(one(await run(over, { "splunk-admin-role": "SecOps" }), "admin_roles_limited").result, "pass");
});

test("splunk: one index that hides its retention skips the check; roles that hide their capabilities are never a pass", async () => {
  assert.equal(one(await run({ [INDEXES]: ok([index("main", 1, 400), index("web", 1, 400, { frozenTimePeriodInSecs: undefined })]) }), "index_retention").result, "skipped");
  assert.equal(one(await run({ "/services/authorization/roles?output_mode=json&count=0": ok([{ name: "admin", content: {} }]) }), "admin_roles_limited").result, "skipped");
});
