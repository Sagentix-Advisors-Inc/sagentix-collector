// A token with scopes answers only on Atlassian's gateway: the collector finds it from the site's address.
import { test } from "node:test";
import assert from "node:assert/strict";
import { confluenceFromEnv } from "../src/sources/confluence.ts";
import { fetchJira } from "../src/sources/jira.ts";
import { gatewayOf } from "../src/sources/atlassian_site.ts";

const ID = "0f3c2a9e-7b1d-4c55-9a0e-1d2c3b4a5f60", SITE = "https://acme.atlassian.net";
const fake = (seen: [string, boolean][], o: { site?: number; gateway?: number; info?: unknown; me?: unknown } = {}) => (async (url: string, init?: RequestInit) => {
  seen.push([url, !!(init?.headers as Record<string, string>)?.authorization]);
  if (url.endsWith("/_edge/tenant_info")) return new Response(JSON.stringify(o.info ?? { cloudId: ID }), { status: 200 });
  if (/\/(myself|user\/current)$/.test(url)) return new Response(JSON.stringify(o.me ?? {}), { status: 200 });
  return new Response("{}", { status: url.startsWith("https://api.atlassian.com/") ? o.gateway ?? 200 : o.site ?? 401 });
}) as unknown as typeof fetch;

test("a refused token is tried on the gateway, which is then kept; the cloud id is asked for without credentials", async () => {
  const seen: [string, boolean][] = [];
  const t = fetchJira(SITE, "a@b.c", "tok", fake(seen));
  assert.equal((await t.get("/rest/api/3/x")).status, 200); await t.get("/rest/api/3/y");
  assert.deepEqual(seen, [[`${SITE}/rest/api/3/x`, true], [`${SITE}/_edge/tenant_info`, false], [`https://api.atlassian.com/ex/jira/${ID}/rest/api/3/x`, true], [`https://api.atlassian.com/ex/jira/${ID}/rest/api/3/y`, true]]);
  const c: [string, boolean][] = [];
  const api = confluenceFromEnv({ CONFLUENCE_BASE_URL: SITE, CONFLUENCE_EMAIL: "a@b.c", CONFLUENCE_API_TOKEN: "tok" }, fake(c));
  assert.ok(typeof api !== "string"); await api.get("/wiki/api/v2/spaces");
  assert.equal(c.at(-1)![0], `https://api.atlassian.com/ex/confluence/${ID}/wiki/api/v2/spaces`);
});

test("a token the site accepts stays there; one refused in both places shows the site's answer", async () => {
  const ok: [string, boolean][] = [];
  const t = fetchJira(SITE, "a@b.c", "tok", fake(ok, { site: 200, me: { accountId: "5b1" } })); await t.get("/x"); await t.get("/y");
  assert.ok(ok.every(([u]) => u.startsWith(SITE))); assert.equal(ok.length, 3);   // the first call, whose token it is, the second call
  assert.equal((await fetchJira(SITE, "a@b.c", "tok", fake([], { site: 403, gateway: 401 })).get("/x")).status, 403);
});

test("only an atlassian.net site is asked for its id, and only an id is taken", async () => {
  const seen: [string, boolean][] = [];
  assert.equal(await gatewayOf("https://jira.acme.example", "jira", fake(seen)), undefined); assert.equal(seen.length, 0);
  assert.equal(await gatewayOf(SITE, "jira", fake([], { info: { cloudId: "../../evil" } })), undefined);
  assert.equal(await gatewayOf(SITE, "jira", (async () => { throw new Error("down"); }) as unknown as typeof fetch), undefined);
});

test("a site that answers a token as it answers anyone is not believed: the gateway is asked, and without it the call fails", async () => {
  const seen: [string, boolean][] = [];
  const t = fetchJira(SITE, "a@b.c", "tok", fake(seen, { site: 200 }));
  assert.equal((await t.get("/rest/api/3/search/jql")).status, 200);
  assert.equal(seen.at(-1)![0], `https://api.atlassian.com/ex/jira/${ID}/rest/api/3/search/jql`);
  assert.equal((await fetchJira(SITE, "a@b.c", "tok", fake([], { site: 200, gateway: 401 })).get("/x")).status, 401);
});
