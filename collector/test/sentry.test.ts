import { test } from "node:test";
import assert from "node:assert/strict";
import { orgPath, membersPath, projectPath, sentryBase, sentryFromEnv } from "../src/sources/sentry.ts";
import { contractSuite, fakeRest, of, runWith, type Routes } from "./rest_fakes.ts";
import { C, ORG, member, ok, strong } from "./fixtures/rest/sentry.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const one = (rs: Awaited<ReturnType<typeof run>>, c: string) => { const m = of(rs, `sentry.${c}`); assert.equal(m.length, 1, c); return m[0]; };

test("sentry: Bearer token, GET only; a self-hosted address must be https with nothing after the host", async () => {
  const seen: [string, RequestInit][] = [];
  const api = sentryFromEnv({ SENTRY_AUTH_TOKEN: "sntrys_abc0123456" }, "https://sentry.io", (async (u: string, i: RequestInit) => { seen.push([u, i]); return new Response("{}"); }) as typeof fetch);
  assert.ok(typeof api !== "string"); await api.get(orgPath("acme"));
  assert.equal(seen[0][1].method, "GET"); assert.equal((seen[0][1].headers as Record<string, string>).authorization, "Bearer sntrys_abc0123456");
  assert.equal(sentryBase(undefined), "https://sentry.io"); assert.equal(sentryBase("https://sentry.example.com/"), "https://sentry.example.com");
  for (const bad of ["http://sentry.example.com", "https://x.example.com/api", "nope"]) assert.equal(sentryBase(bad), undefined);
});

test("sentry: without single sign-on, require2FA and each member's 2FA are judged; an unknown requiresSso is never a pass", async () => {
  const pw = { [orgPath("acme")]: ok({ ...ORG, hasAuthProvider: false, requiresSso: undefined, require2FA: true }), [membersPath("acme")]: ok([member("owner", { flags: {}, user: { isActive: true, has2fa: false } })]) };
  const rs = await run(pw);
  assert.equal(one(rs, "sso_required").result, "fail"); assert.equal(one(rs, "two_factor_required").result, "pass"); assert.equal(one(rs, "members_strong_sign_in").result, "fail");
  const half = await run({ [orgPath("acme")]: ok({ ...ORG, requiresSso: undefined, require2FA: false }) });
  assert.equal(one(half, "sso_required").result, "skipped"); assert.equal(one(half, "two_factor_required").result, "fail");
});

test("sentry: scrubbing fields left out of the organization's answer are not shown, never off; the projects are read only when it is off", async () => {
  const { dataScrubber: _a, scrubIPAddresses: _b, ...bare } = ORG;
  const rs = await run({ [orgPath("acme")]: ok(bare) });
  assert.equal(one(rs, "data_scrubbing_on").result, "skipped"); assert.equal(one(rs, "ip_scrubbing_on").result, "skipped");
  const calls: string[] = [];
  await runWith(C, fakeRest(C.base, strong(), calls));
  assert.ok(!calls.some((c) => c.startsWith("/api/0/projects/")));
  const hidden = await run({ [orgPath("acme")]: ok({ ...ORG, scrubIPAddresses: false }), [projectPath("acme", "web")]: ok({ slug: "web" }), [projectPath("acme", "api")]: ok({ slug: "api" }) });
  assert.equal(one(hidden, "ip_scrubbing_on").result, "skipped");
});

test("sentry: a pending invitation is not a member; the second page stops when Sentry says results=\"false\"", async () => {
  const rs = await run();
  assert.match(one(rs, "owners_limited").detail, /^2 owner\(s\) and manager\(s\) among 3 member/);
  assert.ok(!JSON.stringify(rs).includes("never@sent"));
});
