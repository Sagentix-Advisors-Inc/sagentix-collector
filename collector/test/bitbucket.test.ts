import { test } from "node:test";
import assert from "node:assert/strict";
import { bitbucket, bitbucketFromEnv, mergedPath, ownersPath, reposPath } from "../src/sources/bitbucket.ts";
import { contractSuite, daysAgo, fakeRest, of, runWith, type Routes } from "./rest_fakes.ts";
import { A, C, MERGED, ok, pr, repo, strong } from "./fixtures/rest/bitbucket.ts";
import { NOW } from "./helpers.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const web = (rs: Awaited<ReturnType<typeof run>>, c: string) => of(rs, `bitbucket.${c}`).find((r) => r.resource.includes("acme/web"))!;

test("bitbucket: Basic auth with the email and the token, GET only; both must be set", async () => {
  const seen: RequestInit[] = [];
  const api = bitbucketFromEnv({ BITBUCKET_EMAIL: "c@acme.example", BITBUCKET_API_TOKEN: "ATATT-0123456789" }, (async (_u: string, i: RequestInit) => { seen.push(i); return new Response("{}", { status: 200 }); }) as typeof fetch);
  assert.ok(typeof api !== "string");
  await api.get(ownersPath("acme"));
  assert.equal(seen[0].method, "GET");
  assert.equal((seen[0].headers as Record<string, string>).authorization, `Basic ${Buffer.from("c@acme.example:ATATT-0123456789").toString("base64")}`);
  assert.match(String(bitbucketFromEnv({ BITBUCKET_API_TOKEN: "x" })), /not both set/);
});

test("bitbucket: the state sits inside q and the branch is quoted, as the live API needs", () => {
  const q = new URL(mergedPath("acme", "api", 'a"b', NOW), "https://x").searchParams.get("q");
  assert.equal(q, `state="MERGED" AND destination.branch.name="a\\"b" AND closed_on>${NOW.toISOString().slice(0, 10)}T00:00:00+00:00`);
});

test("bitbucket.merged_prs_approved: only someone else's approval counts; the year's list says which had one", async () => {
  const rs = await run();
  const api = of(rs, "bitbucket.merged_prs_approved").find((r) => r.resource.includes("acme/api"))!;
  assert.equal(api.result, "pass"); assert.match(api.detail, /^2 pull request/);   // #4 is older than the 90 days judged
  assert.deepEqual(api.population!.items.map((l) => l.replace(/merged [\d-]+/, "merged")), ["api#12 | merged | approved by another person", "api#11 | merged | approved by another person", "api#4 | merged | no approval by another person"]);
  assert.ok(!JSON.stringify(rs).includes("{reviewer}") && !JSON.stringify(rs).includes("Never Sent"));
});

test("bitbucket.merged_prs_approved: participants not shown, or an author whose account is gone, is skipped; open ones never count", async () => {
  for (const over of [{ participants: undefined }, { author: null }]) assert.equal(web(await run({ [MERGED("web")]: ok({ values: [pr(2, 4, over)] }) }), "merged_prs_approved").result, "skipped");
  const r = web(await run({ [MERGED("web")]: ok({ values: [pr(2, 4, { state: "OPEN" })] }) }), "merged_prs_approved");
  assert.equal(r.result, "skipped"); assert.equal(r.population!.items.length, 0);
  assert.equal(web(await run({ [MERGED("web")]: ok({ values: [pr(2, 4, { participants: [{ user: { uuid: A }, approved: true }] }), pr(3, 5, { author: null })] }) }), "merged_prs_approved").result, "fail");
});

test("bitbucket: a repository public on purpose passes; an empty one is skipped; a named one is the only one judged", async () => {
  const pub = { "/repositories/acme?page=2": ok({ values: [repo("web", { is_private: false })] }) };
  assert.equal(web(await run(pub, { "bitbucket-public-repo": "WEB" }), "repo_private").result, "pass");
  assert.equal(web(await run({ "/repositories/acme?page=2": ok({ values: [repo("web", { mainbranch: null })] }) }), "default_reviewers_set").result, "skipped");
  assert.equal(web(await run({}, { "bitbucket-require-signed-commits": undefined }), "signed_commits_enforced").result, "skipped");
  const only = await run({}, { "bitbucket-repo": "web" });
  assert.ok(of(only, "bitbucket.repo_private").every((r) => r.resource.endsWith("acme/web")));
  assert.equal((await run({}, { "bitbucket-repo": "nope" })).filter((r) => r.result === "skipped").length, bitbucket.emits.length - 1);
  assert.equal((await run({ [reposPath("acme")]: ok({ values: [{ slug: "web", full_name: "acme/web" }] }) })).filter((r) => r.check !== "bitbucket.workspace_owners_limited" && r.result !== "skipped").length, 0);
});

test("bitbucket.merged_prs_approved: an approval given after the merge is none; an approver whose account is gone is not known", async () => {
  const late = { participants: [{ user: { uuid: "{late}" }, approved: true, participated_on: daysAgo(1) }] }, gone = { participants: [{ user: {}, approved: true }] };
  assert.equal(web(await run({ [MERGED("web")]: ok({ values: [pr(2, 40, late)] }) }), "merged_prs_approved").result, "fail");
  assert.equal(web(await run({ [MERGED("web")]: ok({ values: [pr(2, 40, gone)] }) }), "merged_prs_approved").result, "skipped");
});

test("bitbucket: a repository named and not seen is said, never left out", async () => {
  const rs = await run({}, { "bitbucket-repo": "web,payments" });
  const p = rs.filter((r) => r.resource === "bitbucket repository acme/payments");
  assert.equal(p.length, 4); assert.ok(p.every((r) => r.result === "skipped" && /cannot see it/.test(r.detail)));
});
