// The GitLab source against a fake REST API v4.
import { test } from "node:test";
import assert from "node:assert/strict";
import { branchMatches, gitlab, gitlabFromEnv, gitlabUrl } from "../src/sources/gitlab.ts";
import { contractSuite, fakeRest, of, res, runWith } from "./rest_fakes.ts";
import { APPROVALS, C, GITLAB_API, GROUP, GROUP_BODY, P, PROJECTS1, PROJECTS2, approvalRule, ok, rule, strong } from "./fixtures/rest/gitlab.ts";

contractSuite(C);

test("gitlab: projects are read across Link pages, subgroups included; archived ones are left out", async () => {
  const calls: string[] = [];
  const rs = await runWith(C, fakeRest(GITLAB_API, strong(), calls));
  assert.ok(calls.includes(PROJECTS2));
  assert.deepEqual([...new Set(of(rs, "gitlab.mr_author_approval_blocked").map((r) => r.resource))].sort(), ["gitlab project acme/api", "gitlab project acme/infra/web"]);
  assert.ok(of(rs, "gitlab.default_branch_protected").some((r) => r.resource === "gitlab project acme/infra/web branch trunk"));
  assert.ok(!calls.some((c) => c.startsWith("/projects/13")), "an archived project is not read");
});

test("gitlab: GET only, read_api in the PRIVATE-TOKEN header, never to another origin", async () => {
  const seen: { url: string; method?: string; headers: Record<string, string> }[] = [];
  const f = (async (url: string, init: RequestInit) => {
    seen.push({ url, method: init.method, headers: init.headers as Record<string, string> });
    return new Response(JSON.stringify(GROUP_BODY), { status: 200 });
  }) as typeof fetch;
  const api = gitlabFromEnv({ GITLAB_TOKEN: "glpat-0123456789" }, "https://git.example.com/", f);
  assert.ok(typeof api !== "string");
  await api.get(GROUP);
  assert.equal(seen[0].url, `https://git.example.com/api/v4${GROUP}`);
  assert.equal(seen[0].method, "GET");
  assert.equal(seen[0].headers["private-token"], "glpat-0123456789");
  const away = await api.get("https://evil.example.com/api/v4/groups/acme");
  assert.equal(away.status, 0);
  assert.equal(seen.length, 1);
  assert.equal(gitlabFromEnv({}, undefined), "GITLAB_TOKEN is not set");
  assert.match(String(gitlabFromEnv({ GITLAB_TOKEN: "x" }, "http://git.example.com")), /https URL/);
});

test("gitlab: the instance URL must be https without credentials, query or fragment", () => {
  assert.equal(gitlabUrl(undefined), "https://gitlab.com");
  assert.equal(gitlabUrl(" https://git.example.com/gitlab/ "), "https://git.example.com/gitlab");
  for (const bad of ["http://git.example.com", "https://u:p@git.example.com", "https://git.example.com/?x=1", "https://git.example.com/#a", "not a url"]) {
    assert.equal(gitlabUrl(bad), undefined, bad);
  }
  assert.equal(gitlab.validate!({ "gitlab-url": "http://git.example.com" }), "--gitlab-url must be an https URL such as https://gitlab.example.com");
  assert.equal(gitlab.validate!({}), undefined);
});

test("gitlab: a wildcard rule protects the branches it matches; * is the only special character", () => {
  assert.ok(branchMatches("main", "main"));
  assert.ok(!branchMatches("main", "main2"));
  assert.ok(branchMatches("*", "trunk"));
  assert.ok(branchMatches("release-*", "release-1.2"));
  assert.ok(branchMatches("*-stable", "16-4-stable"));
  assert.ok(!branchMatches("rel.ase-*", "release-1"), "a dot is literal");
});

test("gitlab.default_branch_protected: a wildcard rule passes, no matching rule fails both branch checks, a named user may push", async () => {
  let rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [`${P}/protected_branches?per_page=100`]: ok([rule("ma*")]) }));
  assert.equal(of(rs, "gitlab.default_branch_protected")[0].result, "pass");
  rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [`${P}/protected_branches?per_page=100`]: ok([rule("release-*")]) }));
  const [prot, force] = [of(rs, "gitlab.default_branch_protected")[0], of(rs, "gitlab.default_branch_no_force_push")[0]];
  assert.equal(prot.result, "fail");
  assert.match(prot.detail, /matches none of 1 protected branch rule/);
  assert.equal(force.result, "fail");
  rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [`${P}/protected_branches?per_page=100`]: ok([rule("main", { push_access_levels: [{ access_level: 30, user_id: 7 }, { access_level: 0 }] })]) }));
  assert.equal(of(rs, "gitlab.default_branch_protected")[0].result, "pass");
  assert.ok(!JSON.stringify(rs).includes("user_id"), "no user id reaches a result");
});

test("gitlab: approval rules for another branch do not count; a rule naming the default branch does", async () => {
  const other = approvalRule({ approvals_required: 2, protected_branches: [{ id: 5, name: "release-*" }] });
  let rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [`${P}/approval_rules?per_page=100`]: ok([other]) }));
  let r = of(rs, "gitlab.mr_approvals_required").find((x) => x.resource.includes("acme/api"))!;
  assert.equal(r.result, "fail");
  assert.match(r.detail, /0 approval rule\(s\) apply to main/);
  rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [`${P}/approval_rules?per_page=100`]: ok([other, approvalRule({ rule_type: "regular", approvals_required: 2, protected_branches: [{ name: "main" }] })]) }));
  r = of(rs, "gitlab.mr_approvals_required").find((x) => x.resource.includes("acme/api"))!;
  assert.equal(r.result, "pass", r.detail);
  rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [`${P}/approval_rules?per_page=100`]: ok([approvalRule({ approvals_required: 1, applies_to_all_protected_branches: true, protected_branches: [{ name: "x" }] })]) }),
    { opts: { "gitlab-min-approvals": "2" } });
  r = of(rs, "gitlab.mr_approvals_required").find((x) => x.resource.includes("acme/api"))!;
  assert.equal(r.result, "fail");
  assert.match(r.detail, /at least 2 required/);
});

test("gitlab: on the Free tier the approval endpoints refuse, and the three approval checks are skipped naming the tier", async () => {
  const rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(),
    [`${P}/approval_rules?per_page=100`]: res(403, { message: "403 Forbidden" }), [`${P}/approvals`]: res(404, { message: "404 Not found" }) }));
  for (const c of ["mr_approvals_required", "mr_author_approval_blocked", "mr_approvals_reset_on_push"]) {
    const r = of(rs, `gitlab.${c}`).find((x) => x.resource.includes("acme/api"))!;
    assert.equal(r.result, "skipped", c);
    assert.match(r.detail, /Premium and Ultimate/);
    assert.ok(r.apiError, c);
  }
  // Settings missing from an answer are skipped, not judged.
  const odd = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [`${P}/approvals`]: ok({ approvers: [] }) }));
  assert.match(of(odd, "gitlab.mr_author_approval_blocked")[0].detail, /not shown/);
  assert.match(of(odd, "gitlab.mr_approvals_reset_on_push")[0].detail, /not shown/);
});

test("gitlab.group_requires_2fa: a long grace period fails; a hidden setting skips; an unreadable group skips", async () => {
  let rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [GROUP]: ok({ ...GROUP_BODY, two_factor_grace_period: 336 }) }));
  assert.equal(of(rs, "gitlab.group_requires_2fa")[0].result, "fail");
  assert.match(of(rs, "gitlab.group_requires_2fa")[0].detail, /336 h/);
  rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [GROUP]: ok({ id: 4, full_path: "acme" }) }));
  assert.match(of(rs, "gitlab.group_requires_2fa")[0].detail, /not shown/);
  rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [GROUP]: ok({ ...GROUP_BODY, two_factor_grace_period: undefined }) }));
  assert.equal(of(rs, "gitlab.group_requires_2fa")[0].result, "pass");
  assert.match(of(rs, "gitlab.group_requires_2fa")[0].detail, /not shown;/);
});

test("gitlab.group_requires_2fa: a subgroup under a parent that enforces 2FA passes (require_two_factor_authentication_from_ancestor, P09 review)", async () => {
  let rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [GROUP]: ok({ ...GROUP_BODY, require_two_factor_authentication: false, require_two_factor_authentication_from_ancestor: true }) }));
  assert.equal(of(rs, "gitlab.group_requires_2fa")[0].result, "pass");
  assert.match(of(rs, "gitlab.group_requires_2fa")[0].detail, /parent group enforces/);
  rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [GROUP]: ok({ ...GROUP_BODY, require_two_factor_authentication: false, require_two_factor_authentication_from_ancestor: false }) }));
  assert.equal(of(rs, "gitlab.group_requires_2fa")[0].result, "fail");
});

test("gitlab: named projects are read by full path; a missing one is skipped; an empty repository is skipped", async () => {
  const calls: string[] = [];
  const routes = { ...strong(),
    "/projects/acme%2Fapi": ok({ id: 11, path_with_namespace: "acme/api", default_branch: "main" }),
    "/projects/other%2Fempty": ok({ id: 21, path_with_namespace: "other/empty", default_branch: null }) };
  const rs = await runWith(C, fakeRest(GITLAB_API, routes, calls), { opts: { "gitlab-project": ["api", "other/empty", "acme/gone"] } });
  assert.ok(!calls.includes(PROJECTS1), "the group's list is not read when projects are named");
  assert.equal(of(rs, "gitlab.default_branch_protected").find((r) => r.resource.startsWith("gitlab project acme/api"))!.result, "pass");
  assert.ok(of(rs, "gitlab.mr_approvals_required").some((r) => r.resource === "gitlab project other/empty" && /no default branch/.test(r.detail)));
  assert.ok(of(rs, "gitlab.mr_approvals_required").some((r) => r.resource === "gitlab project acme/gone" && r.result === "skipped" && /HTTP 404/.test(r.detail)));
});

test("gitlab: more projects than the cap warns and checks the first ones; a group with none is skipped", async () => {
  const warnings: string[] = [];
  const rs = await gitlab.run({ opts: { "gitlab-group": "acme", "gitlab-max-projects": "1" }, env: {}, clients: { gitlab: fakeRest(GITLAB_API, strong()), sleep: async () => {} }, now: new Date(), warn: (s) => warnings.push(s) });
  assert.match(warnings[0], /2 projects; checking the first 1/);
  assert.deepEqual([...new Set(of(rs, "gitlab.mr_approvals_required").map((r) => r.resource))], ["gitlab project acme/api branch main"]);
  const none = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [PROJECTS1]: ok([]) }));
  assert.match(of(none, "gitlab.default_branch_protected")[0].detail, /no active project/);
});

test("gitlab: protected branches unreadable skips both branch checks; no --gitlab-group skips all", async () => {
  const rs = await runWith(C, fakeRest(GITLAB_API, { ...strong(), [`${P}/protected_branches?per_page=100`]: res(403, { message: "403 Forbidden" }) }));
  for (const c of ["default_branch_protected", "default_branch_no_force_push"]) assert.equal(of(rs, `gitlab.${c}`).find((r) => r.resource.includes("acme/api"))!.result, "skipped");
  const none = await runWith(C, fakeRest(GITLAB_API, strong()), { opts: { "gitlab-group": "" } });
  assert.ok(none.every((r) => r.result === "skipped" && /--gitlab-group is not given/.test(r.detail)));
  assert.match(gitlab.describe({ "gitlab-group": "acme", "gitlab-project": "api" }), /group acme on https:\/\/gitlab\.com \/ projects api/);
  assert.match(gitlab.describe({ "gitlab-url": "http://x" }), /no --gitlab-group.*invalid --gitlab-url.*every active project/);
  assert.equal(APPROVALS.merge_requests_author_approval, false);
});
