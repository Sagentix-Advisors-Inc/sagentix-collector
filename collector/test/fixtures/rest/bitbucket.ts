// Fixtures for the bitbucket source, shared by test/bitbucket.test.ts and the end-to-end run. The pull-request and
// repository shapes were read live without credentials on public repositories on 2026-12-14; the workspace permissions and
// default reviewers come from Atlassian's OpenAPI file of the same day. Names and numbers are invented.
import { bitbucket, BITBUCKET_BASE, mergedPath, ownersPath, reposPath, reviewersPath } from "../../../src/sources/bitbucket.ts";
import { NOW } from "../../helpers.ts";
import { daysAgo, res, type Contract, type Routes } from "../../rest_fakes.ts";

export const ok = (b: unknown) => res(200, b);
export const repo = (slug: string, over: Record<string, unknown> = {}) => ({ type: "repository", slug, full_name: `acme/${slug}`, is_private: true, mainbranch: { type: "branch", name: "main" }, enforced_signed_commits: true, ...over });
export const A = "{author}", R = "{reviewer}";
export const pr = (id: number, days: number, over: Record<string, unknown> = {}) => ({ id, state: "MERGED", closed_on: daysAgo(days), author: { uuid: A }, destination: { branch: { name: "main" } },
  participants: [{ user: { uuid: R }, approved: true, participated_on: daysAgo(days + 0.1) }, { user: { uuid: A }, approved: false }], ...over });
export const MERGED = (slug: string) => mergedPath("acme", slug, "main", new Date(NOW.getTime() - 365 * 86_400_000));
const page2 = `${BITBUCKET_BASE}/repositories/acme/api/pullrequests?page=2`;

export const strong = (): Routes => ({
  [ownersPath("acme")]: ok({ values: [{ permission: "owner", user: { uuid: A, display_name: "Never Sent" } }] }),
  [reposPath("acme")]: ok({ values: [repo("api")], next: `${BITBUCKET_BASE}/repositories/acme?page=2` }),
  "/repositories/acme?page=2": ok({ values: [repo("web")] }),
  [reviewersPath("acme", "api")]: ok({ values: [{ type: "default_reviewer", reviewer_type: "repository", user: { uuid: R } }] }),
  [reviewersPath("acme", "web")]: ok({ values: [{ type: "default_reviewer", reviewer_type: "project", user: { uuid: R } }] }),
  [MERGED("api")]: ok({ values: [pr(12, 3), pr(11, 20)], next: page2 }),
  "/repositories/acme/api/pullrequests?page=2": ok({ values: [pr(4, 200, { participants: [] })] }),
  [MERGED("web")]: ok({ values: [pr(2, 40)] }),
});

export const C: Contract = {
  source: bitbucket, clientKey: "bitbucket", base: BITBUCKET_BASE, prefix: "bitbucket", strong,
  opts: { "bitbucket-workspace": "acme", "bitbucket-require-signed-commits": true }, env: { BITBUCKET_EMAIL: "collector@acme.example", BITBUCKET_API_TOKEN: "ATATT-x" },
  rateLimited: { path: ownersPath("acme"), check: "workspace_owners_limited" },
  fails: {
    workspace_owners_limited: { [ownersPath("acme")]: ok({ values: Array.from({ length: 4 }, (_, i) => ({ permission: "owner", user: { uuid: `{${i}}` } })) }) },
    repo_private: { "/repositories/acme?page=2": ok({ values: [repo("web", { is_private: false })] }) },
    merged_prs_approved: { [MERGED("web")]: ok({ values: [pr(2, 40, { participants: [{ user: { uuid: A }, approved: true }] })] }) },
    default_reviewers_set: { [reviewersPath("acme", "web")]: ok({ values: [] }) },
    signed_commits_enforced: { "/repositories/acme?page=2": ok({ values: [repo("web", { enforced_signed_commits: false })] }) },
  },
};
