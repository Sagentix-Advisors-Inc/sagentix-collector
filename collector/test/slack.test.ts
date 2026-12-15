import { test } from "node:test";
import assert from "node:assert/strict";
import { channelsPath, slackFromEnv, usersPath } from "../src/sources/slack.ts";
import { contractSuite, fakeRest, of, res, runWith, type Routes } from "./rest_fakes.ts";
import { C, ok, strong, user } from "./fixtures/rest/slack.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const one = (rs: Awaited<ReturnType<typeof run>>, c: string) => { const m = of(rs, `slack.${c}`); assert.equal(m.length, 1, c); return m[0]; };

test("slack: Bearer user token, GET only", async () => {
  const seen: RequestInit[] = [];
  const api = slackFromEnv({ SLACK_TOKEN: "xoxp-0123456789" }, (async (_u: string, i: RequestInit) => { seen.push(i); return new Response("{}"); }) as typeof fetch);
  assert.ok(typeof api !== "string"); await api.get(usersPath);
  assert.equal(seen[0].method, "GET"); assert.equal((seen[0].headers as Record<string, string>).authorization, "Bearer xoxp-0123456789");
});

test("slack: an ok:false answer is an error, never an empty workspace", async () => {
  const rs = await run({ [usersPath]: res(200, { ok: false, error: "missing_scope", needed: "users:read" }), [channelsPath]: res(200, { ok: false, error: "not_authed" }) });
  for (const r of rs) { assert.equal(r.result, "skipped"); assert.match(r.detail, /missing_scope|not_authed/); }
});

test("slack: has_2fa missing (a token that is not an admin's) skips; --slack-sso hands the second factor to the identity provider", async () => {
  assert.equal(one(await run({ [usersPath]: ok({ members: [user("U1", { has_2fa: undefined })] }) }), "members_2fa").result, "skipped");
  const sso = await run({ [usersPath]: ok({ members: [user("U1", { has_2fa: false })] }) }, { "slack-sso": true });
  assert.equal(one(sso, "members_2fa").result, "skipped"); assert.match(one(sso, "members_2fa").detail, /identity provider/);
});

test("slack: bots, Slackbot and deactivated members are not people; no email reaches a result", async () => {
  const rs = await run();
  assert.match(one(rs, "admins_limited").detail, /^1 owner\(s\) and admin\(s\) among 2 member/);
  assert.equal(one(rs, "members_2fa").result, "pass");
  assert.ok(!JSON.stringify(rs).includes("never@sent"));
});

test("slack directory: a deactivated account is gone, an unknown email is absent, a refusal is an error", async () => {
  const { slackDirectory } = await import("../src/sources/directory.ts");
  const at = (body: unknown) => slackDirectory({ get: async (u) => { assert.match(u, /^\/users\.lookupByEmail\?email=a%40b\.c$/); return res(200, body); } }).lookup("a@b.c");
  assert.deepEqual(await at({ ok: true, user: { id: "U1", deleted: true } }), { state: "disabled", id: "U1", how: "Slack account deactivated" });
  assert.deepEqual(await at({ ok: true, user: { id: "U1", deleted: false } }), { state: "active", id: "U1" });
  assert.deepEqual(await at({ ok: false, error: "users_not_found" }), { state: "absent" });
  assert.equal((await at({ ok: false, error: "missing_scope" })).state, "error");
  assert.equal((await at({ ok: true, user: { id: "U1" } })).state, "error");
});

test("slack: no channel shown to the token is nothing to judge, never a pass", async () => {
  assert.equal(one(await run({ [channelsPath]: ok({ channels: [] }) }), "external_channels_approved").result, "skipped");
});
