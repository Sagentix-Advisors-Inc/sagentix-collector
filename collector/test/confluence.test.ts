import { test } from "node:test";
import assert from "node:assert/strict";
import { confluence, confluenceBase, confluenceFromEnv } from "../src/sources/confluence.ts";
import { contractSuite, fakeRest, of, res, runWith, type Routes } from "./rest_fakes.ts";
import { A1, A2, BASE, C, G, LABELLED, PAGES, S, grant, ok, space, state, strong, v1, v2, SPACES } from "./fixtures/rest/confluence.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}, calls: string[] = []) => runWith(C, fakeRest(C.base, { ...strong(), ...over }, calls), { opts });
const at = (rs: Awaited<ReturnType<typeof run>>, c: string, key: string) => of(rs, `confluence.${c}`).find((r) => r.resource === `confluence space ${key}`)!;
const legacy = { "/wiki/api/v2/space-role-mode": ok({ mode: "PRE_ROLES" }), ...Object.fromEntries(["1", "2", "3"].map((i) => [`${S}/${i}/permissions`, v2([{ id: "1", principal: { type: "group", id: "g-fin" }, operation: { key: "administer", targetType: "space" } }])])) };

test("confluence: the base is the site or the API gateway, https only", async () => {
  const gw = "https://api.atlassian.com/ex/confluence/0f3c2a9e-7b1d-4c55-9a0e-1d2c3b4a5f60";
  assert.equal(confluenceBase(`${BASE}/`), BASE); assert.equal(confluenceBase(`${BASE}/wiki`), BASE); assert.equal(confluenceBase(`${gw}/`), gw);
  for (const bad of ["http://acme.atlassian.net", "https://api.atlassian.com/ex/jira/0f3c2a9e-7b1d-4c55-9a0e-1d2c3b4a5f60", "https://a:b@acme.atlassian.net", `${BASE}/x`, "nope", undefined]) assert.equal(confluenceBase(bad), undefined);
  let url = "";
  const api = confluenceFromEnv({ CONFLUENCE_BASE_URL: gw, CONFLUENCE_EMAIL: "a@b.c", CONFLUENCE_API_TOKEN: "ATATT-0123456789" }, (async (u: string) => { url = u; return new Response("{}", { status: 200 }); }) as typeof fetch);
  assert.ok(typeof api !== "string"); await api.get("/wiki/api/v2/spaces");
  assert.equal(url, `${gw}/wiki/api/v2/spaces`);
  assert.match(String(confluenceFromEnv({ CONFLUENCE_BASE_URL: "x", CONFLUENCE_EMAIL: "a", CONFLUENCE_API_TOKEN: "b" })), /must be https/);
});

test("confluence: personal spaces are left out, the next page is rebuilt from its cursor, and no name leaves", async () => {
  const calls: string[] = [];
  const rs = await run({}, {}, calls);
  assert.ok(calls.includes(`${SPACES}&cursor=c2`));
  assert.ok(!JSON.stringify(rs).includes("~person") && !JSON.stringify(rs).toLowerCase().includes("never sent"));
  assert.deepEqual(of(rs, "confluence.admins_limited")[0].detail.match(/^2 person/)?.length, 1);   // a1 once, the app not at all
});

test("confluence.space_no_anonymous_access: on a site without space roles, finding no grant is skipped; finding one fails", async () => {
  const rs = await run(legacy);
  assert.equal(at(rs, "space_no_anonymous_access", "ENG").result, "skipped");
  assert.equal(at(rs, "space_admin_not_everyone", "ENG").result, "pass");
  const conf = at(rs, "confidential_space_limited", "FIN");
  assert.equal(conf.result, "pass"); assert.equal(conf.complete, false);
  const anon = await run({ ...legacy, [`${S}/1/permissions`]: v2([{ principal: { type: "role", id: "ANONYMOUS" }, operation: { key: "read", targetType: "space" } }, { principal: { type: "group", id: "g-all" }, operation: { key: "administer", targetType: "space" } }]) });
  assert.equal(at(anon, "space_no_anonymous_access", "ENG").result, "fail"); assert.equal(at(anon, "space_admin_not_everyone", "ENG").result, "fail");
  // A site that does not answer the role mode is read the older way too.
  assert.equal(at(await run({ ...legacy, "/wiki/api/v2/space-role-mode": res(404, {}) }), "space_no_anonymous_access", "ENG").result, "skipped");
});

test("confluence: everyone is known by the customer's own group names too, and a confidential space by key", async () => {
  const over = { [A2]: v2([grant("GROUP", "g-fin")]), [LABELLED]: v2([]) };
  assert.equal(of(await run(over), "confluence.confidential_space_limited")[0].result, "skipped");
  const r = at(await run(over, { "confluence-confidential-space": "fin", "confluence-everyone-group": "Finance" }), "confidential_space_limited", "FIN");
  assert.equal(r.result, "fail"); assert.match(r.detail, /open to finance/);
});

test("confluence.restricted_space_pages: a parent's restriction covers its children; a folder parent leaves it unknown; none named skips", async () => {
  const calls: string[] = [];
  const good = at(await run({}, {}, calls), "restricted_space_pages", "HR");
  assert.equal(good.result, "pass"); assert.equal(calls.filter((c) => c.includes("restriction-state")).length, 1);
  const folder = at(await run({ [PAGES]: v2([{ id: "31", parentId: "f1", parentType: "folder" }, { id: "32", parentId: "31" }]), [state("31")]: ok({ state: "OPEN" }), [state("32")]: ok({ state: "OPEN" }) }), "restricted_space_pages", "HR");
  assert.equal(folder.result, "skipped"); assert.match(folder.detail, /not known for 2/);
  assert.equal(of(await run({}, { "confluence-restricted-space": undefined }), "confluence.restricted_space_pages")[0].result, "skipped");
  assert.equal(at(await run({ [PAGES]: v2([]) }), "restricted_space_pages", "HR").result, "skipped");
});

test("confluence: unreadable roles, spaces or groups skip with the reason; --confluence-space narrows the list", async () => {
  for (const r of (await run({ "/wiki/api/v2/space-roles": res(403, {}) })).filter((x) => /space_/.test(x.check) && !/restricted/.test(x.check))) assert.equal(r.result, "skipped");
  assert.equal(at(await run({ [A1]: res(403, {}) }), "space_admin_not_everyone", "ENG").result, "skipped");
  assert.equal(of(await run({ [`${G}/g-org/membersByGroupId`]: res(403, {}) }), "confluence.admins_limited")[0].result, "skipped");
  assert.equal(of(await run({ [`${G}/g-org/membersByGroupId`]: v1([]), [`${G}/g-adm/membersByGroupId`]: v1([]) }), "confluence.admins_limited")[0].result, "skipped");
  const none = await run({ [SPACES]: v2([space("9", "~p", "personal")]) });
  assert.ok(none.filter((r) => r.check !== "confluence.admins_limited").every((r) => r.result === "skipped"));
  const eng = await run({}, { "confluence-space": "eng" });
  assert.ok(at(eng, "space_no_anonymous_access", "ENG")); assert.equal(at(eng, "space_no_anonymous_access", "NOPE"), undefined);
});

test("confluence: a group, role or class it cannot name may hold everyone, so nothing passes on it", async () => {
  const noNames = await run({ [`${G}?start=0&limit=200`]: res(403, {}), [A1]: v2([grant("GROUP", "g-all", "admin")]), [A2]: v2([grant("GROUP", "g-all")]) });
  assert.equal(at(noNames, "space_admin_not_everyone", "ENG").result, "skipped"); assert.equal(at(noNames, "confidential_space_limited", "FIN").result, "skipped");
  const role = await run({ ...legacy, [`${S}/1/permissions`]: v2([{ principal: { type: "role", id: "all-licensed-users" }, operation: { key: "administer", targetType: "space" } }]), [`${S}/2/permissions`]: v2([{ principal: { type: "role", id: "who-knows" }, operation: { key: "administer", targetType: "space" } }]) });
  assert.equal(at(role, "space_admin_not_everyone", "ENG").result, "fail"); assert.equal(at(role, "space_admin_not_everyone", "FIN").result, "skipped");
  // A role missing from the list may be an admin one.
  assert.equal(at(await run({ [A1]: v2([grant("GROUP", "g-all", "new-role")]) }), "space_admin_not_everyone", "ENG").result, "fail");
});

test("confluence: a space named and not seen is said; an unreadable label search is said; a marked space is judged before the cap", async () => {
  const rs = await run({}, { "confluence-confidential-space": "ENG2,HR", "confluence-restricted-space": "HR,LEGAL" });
  assert.equal(at(rs, "confidential_space_limited", "HR").result, "pass");
  for (const [c, k] of [["confidential_space_limited", "ENG2"], ["restricted_space_pages", "LEGAL"]]) { assert.equal(at(rs, c, k).result, "skipped"); assert.match(at(rs, c, k).detail, /cannot see it/); }
  const noLabel = of(await run({ [LABELLED]: res(403, {}) }, { "confluence-confidential-space": "HR" }), "confluence.confidential_space_limited");
  assert.deepEqual(noLabel.map((r) => r.result).sort(), ["pass", "skipped"]);
  const many = Array.from({ length: 301 }, (_, i) => space(String(1000 + i), `S${i}`));
  const warned: string[] = [];
  const all = await confluence.run({ opts: {}, env: {}, now: new Date(), warn: (s) => { warned.push(s); }, clients: { sleep: async () => {}, confluence: { get: async (u: string) => (u.startsWith(SPACES) ? v2([...many, space("2", "FIN")]) : /10\d\d\/role-assignments/.test(u) ? v2([]) : fakeRest(BASE, strong()).get(u)) } } });
  assert.equal(at(all, "confidential_space_limited", "FIN").result, "pass"); assert.equal(warned.length, 1);
});
