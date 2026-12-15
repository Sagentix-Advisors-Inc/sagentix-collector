import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { canonQuery, duoEncode, duoFromEnv, rfc2822, signV5 } from "../src/sources/duo.ts";
import { contractSuite, fakeRest, of, res, runWith, type Routes } from "./rest_fakes.ts";
import { C, GLOBAL, HOST, ok, P, policy, strong, user } from "./fixtures/rest/duo.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const one = (rs: Awaited<ReturnType<typeof run>>, c: string) => { const m = of(rs, `duo.${c}`); assert.equal(m.length, 1, c); return m[0]; };

test("duo: v5 signing is the HMAC-SHA512 of the seven documented lines, with the empty body's and headers' SHA-512", () => {
  const date = "Tue, 21 Aug 2012 17:29:18 -0000", empty = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
  const canon = [date, "GET", "api-xxxxxxxx.duosecurity.com", "/admin/v1/users", "limit=300&offset=0", empty, empty].join("\n");
  const expect = `Basic ${Buffer.from(`DIK:${createHmac("sha512", "SK").update(canon).digest("hex")}`).toString("base64")}`;
  assert.equal(signV5({ ikey: "DIK", skey: "SK", host: "API-XXXXXXXX.duosecurity.com", date, path: "/admin/v1/users", query: "limit=300&offset=0" }), expect);
  assert.equal(canonQuery({ offset: "0", limit: "300", "b x": "a~b*" }), "b%20x=a~b%2A&limit=300&offset=0");
  assert.equal(duoEncode("!'()*"), "%21%27%28%29%2A");
  assert.equal(rfc2822(new Date("2012-08-21T17:29:18Z")), date);
});

test("duo: the client sends the signed GET with the same date and query it signed, and refuses an absolute URL", async () => {
  const seen: [string, RequestInit][] = [];
  const api = duoFromEnv({ DUO_IKEY: "DIK", DUO_SKEY: "SKEY-0123456789", DUO_API_HOST: HOST }, (async (u: string, i: RequestInit) => { seen.push([u, i]); return Response.json({ stat: "OK", response: [] }); }) as typeof fetch, () => new Date("2026-12-14T12:00:00Z"));
  assert.ok(typeof api !== "string");
  await api.get("/admin/v1/users?offset=0&limit=300");
  const h = seen[0][1].headers as Record<string, string>;
  assert.equal(seen[0][0], `https://${HOST}/admin/v1/users?limit=300&offset=0`); assert.equal(seen[0][1].method, "GET");
  assert.equal(h.authorization, signV5({ ikey: "DIK", skey: "SKEY-0123456789", host: HOST, date: h.date, path: "/admin/v1/users", query: "limit=300&offset=0" }));
  assert.equal((await api.get(`https://evil.example/admin/v1/users`)).status, 0);
  assert.match(String(duoFromEnv({ DUO_IKEY: "a", DUO_SKEY: "b", DUO_API_HOST: "evil.example" })), /not a Duo API host/);
});

test("duo: a custom policy that leaves a section out takes the global value; the bare-array list shape is read too", async () => {
  const rs = await run({ [P.pol]: res(200, [GLOBAL, policy("POCUSTOM", false, { new_user: { new_user_behavior: "deny" } })]) });
  assert.equal(one(rs, "new_users_must_enroll").result, "pass"); assert.equal(one(rs, "mfa_not_bypassed_by_policy").result, "pass");
  assert.equal(one(await run({ [P.pol]: ok([{ ...GLOBAL, sections: { ...GLOBAL.sections, new_user: { new_user_behavior: "no-mfa" } } }, policy("POC", false, {})]) }), "new_users_must_enroll").result, "fail");
});

test("duo: a user in bypass fails; trusted endpoints are judged only when asked; no role field is never a pass", async () => {
  assert.equal(one(await run({ [P.users]: ok([user("bypass")]) }), "no_bypass_users").result, "fail");
  assert.equal(one(await run({}, { "duo-require-trusted-endpoints": undefined }), "trusted_endpoints_required").result, "skipped");
  assert.equal(one(await run({ [P.admins]: ok([{ admin_id: "DE1", status: "Active" }]) }), "owners_limited").result, "skipped");
  assert.equal(one(await run({ [P.users]: ok([{ user_id: "DU1", status: "active" }]) }), "active_users_enrolled").result, "skipped");
});

test("duo: is_enrolled null is not shown, never \"not enrolled\"", async () => {
  assert.equal(one(await run({ [P.users]: ok([{ user_id: "DU1", status: "active", is_enrolled: null }]) }), "active_users_enrolled").result, "skipped");
});
