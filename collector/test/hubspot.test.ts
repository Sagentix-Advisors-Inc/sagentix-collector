import { test } from "node:test";
import assert from "node:assert/strict";
import { AUDIT, hubspotFromEnv, LOGINS, USERS } from "../src/sources/hubspot.ts";
import { contractSuite, fakeRest, of, res, runWith, type Routes } from "./rest_fakes.ts";
import { C, login, ok, strong } from "./fixtures/rest/hubspot.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const one = (rs: Awaited<ReturnType<typeof run>>, c: string) => { const m = of(rs, `hubspot.${c}`); assert.equal(m.length, 1, c); return m[0]; };

test("hubspot: a service key as Bearer, GET only", async () => {
  const seen: RequestInit[] = [];
  const api = hubspotFromEnv({ HUBSPOT_SERVICE_KEY: "pat-na1-0123456789" }, (async (_u: string, i: RequestInit) => { seen.push(i); return new Response("{}"); }) as typeof fetch);
  assert.ok(typeof api !== "string"); await api.get(USERS);
  assert.equal(seen[0].method, "GET"); assert.equal((seen[0].headers as Record<string, string>).authorization, "Bearer pat-na1-0123456789");
});

test("hubspot: a failed sign-in is not a sign-in; the window never passes HubSpot's 90 days", async () => {
  const rs = await run({ [LOGINS]: ok({ results: [login("1", 2), login("2", 3), login("3", 4, false)] }) });
  assert.equal(one(rs, "users_not_dormant").result, "fail");
  assert.match(one(await run({}, { "hubspot-dormant-days": "365" }), "users_not_dormant").detail, /last 90 days/);
});

test("hubspot: a key without the security scope skips the history checks, never fails them", async () => {
  const rs = await run({ [LOGINS]: res(403, { message: "This app hasn't been granted all required scopes" }), [AUDIT]: res(403, { message: "scopes" }) });
  assert.equal(one(rs, "users_not_dormant").result, "skipped"); assert.equal(one(rs, "audit_log_available").result, "skipped");
  assert.equal(one(rs, "super_admins_limited").result, "pass");
  assert.ok(!JSON.stringify(rs).includes("never@sent"));
});
