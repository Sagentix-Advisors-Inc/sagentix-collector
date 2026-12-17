import { test } from "node:test";
import assert from "node:assert/strict";
import { atlassian, atlassianFromEnv, domainsPath, keysPath, tokensPath, usersV1, usersV2 } from "../src/sources/atlassian.ts";
import { atlassianDirectory } from "../src/sources/directory.ts";
import { bamboohr } from "../src/sources/bamboohr.ts";
import { contractSuite, daysAgo, fakeRest, of, res, runWith } from "./rest_fakes.ts";
import { BHR, BOPTS, bambooRoutes, okta } from "./fixtures/local/hris.ts";
import { C, ORG, account, accountRoutes, dirUser, ok, strong, token, user } from "./fixtures/rest/atlassian.ts";
import { NOW } from "./helpers.ts";
import type { Routes } from "./rest_fakes.ts";

// atlassian.accounts carries a list and never fails, so the shared contract (one fail case per check) runs without it;
// the tests at the end cover it, a 403 and no client included.
const LIST = "atlassian.accounts";
contractSuite({ ...C, source: { ...atlassian, emits: atlassian.emits.filter((c) => c !== LIST), run: async (ctx) => (await atlassian.run(ctx)).filter((r) => r.check !== LIST) } });

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const one = (rs: Awaited<ReturnType<typeof run>>, c: string) => { const m = of(rs, `atlassian.${c}`); assert.equal(m.length, 1, c); return m[0]; };
const MAIN = `${usersV2(ORG)}?limit=100`;

test("atlassian: GET only, the key as Bearer, never to another host; no name or email in a result", async () => {
  const seen: RequestInit[] = [];
  const api = atlassianFromEnv({ ATLASSIAN_ORG_API_KEY: "ATCTT-0123456789" }, (async (_u: string, i: RequestInit) => { seen.push(i); return new Response("{}", { status: 200 }); }) as typeof fetch);
  assert.ok(typeof api !== "string");
  await api.get(domainsPath(ORG));
  assert.equal((await api.get("https://evil.example/x")).status, 0);
  assert.equal(seen.length, 1); assert.equal(seen[0].method, "GET");
  assert.equal((seen[0].headers as Record<string, string>).authorization, "Bearer ATCTT-0123456789");
  assert.equal(atlassianFromEnv({}), "ATLASSIAN_ORG_API_KEY is not set");
  // Only the account list (to the client's own tenant) carries names and emails, and never in its detail.
  const rs = await run();
  const all = JSON.stringify(rs.filter((r) => r.check !== LIST)) + one(rs, "accounts").detail;
  for (const s of ["Never Sent", "never sent", "acme.atlassian.net", "u1@"]) assert.ok(!all.includes(s), s);
});

test("atlassian: a bad or missing organization id skips every check without a call", async () => {
  for (const org of [undefined, "../x"]) {
    const calls: string[] = [];
    const rs = await runWith(C, fakeRest(C.base, strong(), calls), { opts: { "atlassian-org": org } });
    assert.equal(rs.length, atlassian.emits.length); assert.ok(rs.every((r) => r.result === "skipped")); assert.equal(calls.length, 0);
  }
});

test("atlassian.managed_accounts_2sv: an identity provider named, no managed account, or the field not shown, is skipped", async () => {
  assert.match(one(await run({}, { "atlassian-idp": "okta" }), "managed_accounts_2sv").detail, /sign in through okta/);
  assert.equal(one(await run({ [MAIN]: ok({ data: [], links: {} }) }), "managed_accounts_2sv").result, "skipped");
  const r = one(await run({ [MAIN]: ok({ data: [user("u1"), user("u2", { mfaEnabled: undefined })], links: {} }) }), "managed_accounts_2sv");
  assert.equal(r.result, "skipped"); assert.match(r.detail, /not shown for 1 of 2/);
});

test("atlassian.managed_accounts_dormant: a person who never came counts once their join date is old; a new one does not", async () => {
  const never = { last_active: undefined, product_access: [{ key: "confluence" }] };
  const users = ok({ data: [user("old"), user("new", { addedToOrg: daysAgo(5) })], links: {} });
  const r = one(await run({ [MAIN]: users, [usersV1(ORG)]: ok({ data: [account("old", never), account("new", never), account("ghost", never)], links: {} }) }), "managed_accounts_dormant");
  assert.equal(r.result, "fail"); assert.match(r.detail, /1 not active .* \(old\), 1 never active/); assert.equal(r.complete, false);
  const p = one(await run({ [MAIN]: users, [usersV1(ORG)]: ok({ data: [account("ghost", never)], links: {} }) }), "managed_accounts_dormant");
  assert.equal(p.result, "pass"); assert.equal(p.complete, false);   // sos-app does not count a pass that is not complete
  assert.equal(one(await run({ [usersV1(ORG)]: ok({ data: [], links: {} }) }), "managed_accounts_dormant").result, "skipped");
});

test("atlassian: tokens already expired are left out; a token page keeps its size with the cursor", async () => {
  const calls: string[] = [];
  const rs = await runWith(C, fakeRest(C.base, { ...strong(), [tokensPath(ORG)]: (u) => (u.includes("cursor=c9") ? ok({ data: [token("t3", { expiresAt: daysAgo(1), lastActiveAt: daysAgo(400) })], links: {} }) : ok({ data: [token("t1")], links: { next: "c9" } })) }, calls));
  assert.equal(one(rs, "user_tokens_unused").result, "pass");
  assert.ok(calls.includes(`${tokensPath(ORG)}?pageSize=1000&cursor=c9`));
});

test("atlassian: a shape that does not show the value is skipped, never passed", async () => {
  assert.equal(one(await run({ [MAIN]: ok({ data: [user("u1", { platformRoles: undefined })], links: {} }) }), "org_admins_limited").result, "skipped");
  assert.equal(one(await run({ [keysPath(ORG)]: ok({ data: [{ id: "k", scopes: "all" }], links: {} }) }), "org_keys_scoped").result, "skipped");
  assert.equal(one(await run({ [domainsPath(ORG)]: ok({ nope: 1 }) }), "domain_verified").result, "skipped");
});

test("leavers: atlassian named beside okta gives one result per person and system", async () => {
  const emails: string[] = [];
  const atl = { get: async (u: string) => { const e = new URL(u, "https://x").searchParams.get("searchTerm")!; emails.push(e); return ok({ data: e.startsWith("gus") ? [{ accountId: "near", email: `x${e}`, status: "active" }, { accountId: "gus-id", email: e.toUpperCase(), status: "active" }] : [{ accountId: "f", email: e, status: "not_invited" }], links: {} }); } };
  const rs = of(await bamboohr.run({ opts: { ...BOPTS, "bamboohr-idp": "okta, atlassian", "atlassian-org": ORG }, env: { BAMBOOHR_API_KEY: "bhr-key-0123456789" },
    clients: { bamboohr: fakeRest(BHR, bambooRoutes()), okta: okta(), atlassian: atl, sleep: async () => {} }, now: NOW, warn: () => {} }), "bamboohr.leaver_access_removed");
  assert.deepEqual(rs.map((r) => [r.resource.replace(/.*left [\d-]+ /, ""), r.result]), [["(okta)", "pass"], ["(okta)", "fail"], ["(atlassian)", "pass"], ["(atlassian)", "fail"]]);
  assert.match(rs[3].detail, /atlassian account gus-id is still active/);
  assert.equal(rs[2].complete, false);   // Atlassian does not say when access ended
  assert.equal(new Set(rs.map((r) => r.resource)).size, 4);
  assert.equal(emails.length, 2);
});

test("atlassian directory: refused is an error; no exact email is absent", async () => {
  assert.equal((await atlassianDirectory({ get: async () => res(403, {}) }, ORG).lookup("a@b.c")).state, "error");
  const look = async (...pages: object[][]) => (await atlassianDirectory({ get: async (u) => { const n = Number(/cursor=(\d+)/.exec(u)?.[1] ?? 0); return ok({ data: pages[n], links: n + 1 < pages.length ? { next: String(n + 1) } : {} }); } }, ORG).lookup("a@b.c")).state;
  const off = { email: "a@b.c", status: "deactivated" }, on = { email: "A@b.c", status: "active" };
  assert.equal(await look([{ email: "aa@b.c", status: "active" }]), "absent");
  // A second account under the same email, or on a later page, is still open; a hidden email or status is not "gone".
  assert.equal(await look([off, on]), "active"); assert.equal(await look([off], [on]), "active"); assert.equal(await look([off], [off]), "disabled");
  assert.equal(await look([{ status: "active" }]), "error"); assert.equal(await look([{ email: "a@b.c" }]), "error");
  assert.equal(await look(...Array.from({ length: 11 }, () => [off])), "error");
});

test("atlassian: a role list or product list that is not shown is never read as none", async () => {
  const ext = (o: object) => run({ [MAIN]: ok({ data: [user("x1", { claimStatus: "unmanaged", ...o })], links: {} }) });
  assert.equal(one(await ext({ platformRoles: undefined }), "external_users_not_admin").result, "skipped");
  assert.equal(one(await run({ [MAIN]: ok({ data: [], links: {} }) }), "external_users_not_admin").result, "skipped");
  const r = one(await run({ [usersV1(ORG)]: ok({ data: [account("old", { product_access: undefined, last_active: "2020-01-01" })], links: {} }) }), "managed_accounts_dormant");
  assert.equal(r.result, "fail");
});

test("atlassian: with no managed account, as on a new organization (seen live 2026-12-14), nothing passes or fails for want of one", async () => {
  const unmanaged = { [MAIN]: ok({ data: [user("u1", { claimStatus: "unmanaged", platformRoles: ["atlassian/org-admin"] })], links: {} }), [`${usersV2(ORG)}?cursor=c2`]: ok({ data: [], links: {} }), [tokensPath(ORG)]: ok({ data: [], links: {} }) };
  const rs = await run(unmanaged);
  for (const c of ["external_users_not_admin", "user_tokens_expire", "user_tokens_unused", "managed_accounts_2sv"]) assert.equal(one(rs, c).result, "skipped", c);
  assert.equal(one(rs, "org_admins_limited").result, "pass");
});

test("atlassian: a 404 on the domain list (a new organization, seen live 2026-12-14) skips domain_verified with what to do", async () => {
  const r = one(await run({ [domainsPath(ORG)]: { status: 404, headers: {}, body: { message: "Organization not found" } } }), "domain_verified");
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /add and verify your domain/);
});

test("atlassian.accounts: every account in every directory, app accounts with the role app, customers left out", async () => {
  const r = one(await run(accountRoutes()), "accounts");
  assert.equal(r.result, "pass"); assert.equal(r.complete, true);
  const pop = r.population!;
  assert.equal(pop.kind, "accounts"); assert.equal(pop.complete, true); assert.equal(pop.items.length, 5);
  const lines = pop.items.map((l) => JSON.parse(l));
  assert.deepEqual(lines[0], { id: "ann", email: "ann@example.com", name: "Person ann", roles: ["atlassian/org-admin"], admin: true, status: "active", lastSignIn: daysAgo(1).slice(0, 10) });
  assert.deepEqual(lines.map((l) => [l.id, l.status]), [["ann", "active"], ["bob", "suspended"], ["cat", "disabled"], ["dan", "disabled"], ["bot1", "active"]]);
  assert.deepEqual(lines[4], { id: "bot1", name: "Deploy bot", roles: ["app"], admin: false, status: "active", lastSignIn: daysAgo(20).slice(0, 10) });
  assert.equal(lines[1].lastSignIn, undefined);
  for (const l of pop.items) assert.ok(l.length <= 1000);
  assert.match(r.detail, /^5 accounts listed .*1 administrator, 3 suspended or disabled, 0 active with no recorded sign-in.*1 Jira Service Management customer account\(s\) left out/);
});

test("atlassian.accounts: no email or name in the detail", async () => {
  const r = one(await run(accountRoutes()), "accounts");
  assert.ok(!/@|Person|Deploy bot/.test(r.detail), r.detail);
  assert.ok(!r.resource.includes("@"));
});

test("atlassian.accounts: a refused directory list skips; a refused managed list sends the list, not complete", async () => {
  const s = one(await run({ ...accountRoutes(), [`${usersV2(ORG)}?limit=100`]: res(403, { message: "Forbidden" }) }), "accounts");
  assert.equal(s.result, "skipped"); assert.match(s.detail, /HTTP 403/); assert.equal(s.apiError?.status, 403); assert.equal(s.population, undefined);
  const p = one(await run({ ...accountRoutes(), [usersV1(ORG)]: res(403, { message: "Forbidden" }) }), "accounts");
  assert.equal(p.result, "pass"); assert.equal(p.complete, false); assert.equal(p.population!.items.length, 4);
  assert.match(p.detail, /last activity and app accounts not read \(HTTP 403/);
  const h = one(await run({ ...accountRoutes(), [`${usersV2(ORG)}?cursor=p2`]: ok({ data: [dirUser("eve", { platformRoles: undefined })], links: {} }) }), "accounts");
  assert.equal(h.complete, false); assert.match(h.detail, /platform roles not shown for 1/);
});

test("atlassian.accounts: --no-account-lists gives skipped, with no list; no client gives skipped", async () => {
  const r = one(await run(accountRoutes(), { "no-account-lists": true }), "accounts");
  assert.equal(r.result, "skipped"); assert.equal(r.population, undefined); assert.match(r.detail, /--no-account-lists/);
  assert.equal(one(await runWith(C, null), "accounts").result, "skipped");
});
