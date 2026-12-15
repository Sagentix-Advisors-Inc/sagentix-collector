// A Bitbucket Cloud workspace and its repositories over the REST API 2.0 (GET only), with a user API token that carries
// three read scopes, in BITBUCKET_EMAIL and BITBUCKET_API_TOKEN (2026-12-14, soc2-iso-full P07).
//
// From Atlassian's OpenAPI file (https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json) and pages, read 2026-12-14:
//   Token. Basic with the account's email and the token; scopes read:repository:bitbucket, read:pullrequest:bitbucket and
//     read:workspace:bitbucket; an expiry of at most one year. App passwords ended in 2026.
//     https://support.atlassian.com/bitbucket-cloud/docs/using-api-tokens/, .../api-token-permissions/
//     The pull request scope also lets a token comment, and the repository scope reads source code: Atlassian offers nothing
//     narrower. This source only sends GET and never asks for a file.
//   GET /repositories/{ws}?pagelen=100              full_name, slug, is_private, mainbranch.name, updated_on,
//     enforced_signed_commits ("true when the workspace is on a Premium plan and enforcement is enabled at the repository,
//     project, or workspace level; otherwise false").                                           read:repository:bitbucket
//   GET /workspaces/{ws}/permissions?q=permission="owner"                                        read:workspace:bitbucket
//   GET /repositories/{ws}/{repo}/effective-default-reviewers  its own and its project's.         read:pullrequest:bitbucket
//   GET /repositories/{ws}/{repo}/pullrequests?q=...&fields=...                                    read:pullrequest:bitbucket
//     state goes inside q: the state parameter is ignored once q is given; participants comes in a list only when fields
//     names it (both seen 2026-12-14 on a public repository). pagelen is at most 50 here.
//   Pages: follow "next", never build one. https://developer.atlassian.com/cloud/bitbucket/rest/intro/
//
// Branch restrictions are NOT read: GET .../branch-restrictions needs admin:repository:bitbucket, which can also change
// them, and no narrower scope is documented. What they enforce is shown by its effect instead, each merged pull request's
// approval; the rules themselves stay a screenshot. Required two-step verification and the IP allowlist have no endpoint.
//
// Personal data: a person is compared by Bitbucket uuid and never named; a pull request is named by repository and number.

import type { Result, Source, SourceContext } from "../types.ts";
import { dayOf, line, population, populationDays } from "../population.ts";
import {
  DAY_MS, Emitter, arr, enc, fetchRest, firstIds, getAll, intOpt, isObj, listRead, optList, optStr, realSleep, redact, str, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const BITBUCKET_BASE = "https://api.bitbucket.org/2.0";
export const BITBUCKET_ENV = { email: "BITBUCKET_EMAIL", token: "BITBUCKET_API_TOKEN" } as const;
export const DEFAULTS = { maxOwners: 3, lookbackDays: 90, populationDays: 365, maxRepos: 200 } as const;
export const REPO_CHECKS = ["repo_private", "merged_prs_approved", "default_reviewers_set", "signed_commits_enforced"] as const;
export const BITBUCKET_CHECKS = ["workspace_owners_limited", ...REPO_CHECKS] as const;
type C = (typeof BITBUCKET_CHECKS)[number];
export const WORKSPACE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,61}$/;

export function bitbucketFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch): RestApi | string {
  const email = env[BITBUCKET_ENV.email], token = env[BITBUCKET_ENV.token];
  if (!email || !token) return `${BITBUCKET_ENV.email} and ${BITBUCKET_ENV.token} are not both set`;
  const basic = `Basic ${Buffer.from(`${email}:${token}`).toString("base64")}`;
  return fetchRest({ base: BITBUCKET_BASE, fetchFn, headers: async () => ({ authorization: basic }) });
}

const values = (b: unknown) => (isObj(b) && Array.isArray(b.values) ? b.values : undefined);
const next = (r: HttpResponse) => (isObj(r.body) ? str(r.body.next) : undefined);
const uuid = (v: unknown) => (isObj(v) ? str(v.uuid) : undefined);

export const reposPath = (ws: string) => `/repositories/${enc(ws)}?pagelen=100`;
export const ownersPath = (ws: string) => `/workspaces/${enc(ws)}/permissions?q=${enc('permission="owner"')}&pagelen=100`;
export const reviewersPath = (ws: string, repo: string) => `/repositories/${enc(ws)}/${enc(repo)}/effective-default-reviewers?pagelen=100`;
const FIELDS = ["next", "size", "pagelen", ...["id", "state", "closed_on", "author.uuid", "destination.branch.name", "participants.user.uuid", "participants.approved", "participants.participated_on"].map((f) => `values.${f}`)].join(",");
/** Merged pull requests into one branch since a day, newest first. */
export const mergedPath = (ws: string, repo: string, branch: string, since: Date) =>
  `/repositories/${enc(ws)}/${enc(repo)}/pullrequests?q=${enc(`state="MERGED" AND destination.branch.name="${branch.replace(/["\\]/g, "\\$&")}" AND closed_on>${since.toISOString().slice(0, 10)}T00:00:00+00:00`)}&sort=-closed_on&pagelen=50&fields=${enc(FIELDS)}`;

/** Someone other than the author approved, before the merge: for an approver, participated_on "is the time of their
 *  approval". An author or an approver whose account is gone has no uuid: nobody can be told apart, so unknown. */
function approved(pr: Obj): boolean | undefined {
  const author = uuid(pr.author);
  if (!Array.isArray(pr.participants)) return undefined;
  const closed = Date.parse(String(pr.closed_on ?? ""));
  const by = pr.participants.filter(isObj).filter((p) => p.approved === true && !(Date.parse(String(p.participated_on ?? "")) > closed));
  if (!by.length) return false;
  if (!author) return undefined;
  if (by.some((p) => { const u = uuid(p.user); return !!u && u !== author; })) return true;
  return by.some((p) => !uuid(p.user)) ? undefined : false;
}

export const bitbucket: Source = {
  name: "bitbucket",
  options: {
    "bitbucket-workspace": { type: "string", help: "Bitbucket Cloud workspace id (the first part of a repository's address)" },
    "bitbucket-repo": { type: "string", multiple: true, help: `repository slug to judge (repeatable; default every repository of the workspace, at most ${DEFAULTS.maxRepos})` },
    "bitbucket-public-repo": { type: "string", multiple: true, help: "repository slug that is public on purpose (repeatable)" },
    "bitbucket-require-signed-commits": { type: "boolean", help: "judge whether signed commits are enforced (Bitbucket enforces them on the Premium plan only)" },
    "bitbucket-max-owners": { type: "string", help: `workspace owners allowed at most (default ${DEFAULTS.maxOwners})` },
    "bitbucket-lookback-days": { type: "string", help: `days of merged pull requests judged (default ${DEFAULTS.lookbackDays})` },
    "bitbucket-population-days": { type: "string", help: `days of merged pull requests listed for an auditor's sample (default ${DEFAULTS.populationDays})` },
  },
  emits: BITBUCKET_CHECKS.map((c) => `bitbucket.${c}`),
  describe(opts) {
    const r = optList(opts["bitbucket-repo"]);
    return `Bitbucket workspace ${optStr(opts["bitbucket-workspace"]) ?? "(none)"}, ${r.length ? `repositories ${r.join(", ")}` : "every repository"} (REST 2.0, GET only)`;
  },
  async run(ctx: SourceContext): Promise<Result[]> {
    const D = DEFAULTS, o = ctx.opts, now = ctx.now;
    const ws = optStr(o["bitbucket-workspace"]);
    const out = new Emitter<C>("bitbucket", `bitbucket workspace ${ws ?? "(none)"}`);
    if (!ws || !WORKSPACE.test(ws)) { out.skipAll(BITBUCKET_CHECKS, "--bitbucket-workspace is not given as the workspace id"); return out.results; }
    const given = ctx.clients.bitbucket as RestApi | null | undefined;
    const built = given !== undefined ? given : bitbucketFromEnv(ctx.env);
    if (!built || typeof built === "string") { out.skipAll(BITBUCKET_CHECKS, typeof built === "string" ? built : `${BITBUCKET_ENV.token} is not set`); return out.results; }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const token = ctx.env[BITBUCKET_ENV.token], email = ctx.env[BITBUCKET_ENV.email];
    const done = () => redact(out.results, [token, token && email ? Buffer.from(`${email}:${token}`).toString("base64") : undefined]);

    const own = await getAll(api, ownersPath(ws), values, next);
    const maxOwners = intOpt(o["bitbucket-max-owners"], D.maxOwners);
    if ("error" in own) out.skip("workspace_owners_limited", own.error, "workspace owners");
    else if (!own.items.length) out.add("workspace_owners_limited", "skipped", "no workspace owner is shown to this account");
    else out.add("workspace_owners_limited", own.items.length <= maxOwners ? "pass" : "fail", `${own.items.length} workspace owner(s); at most ${maxOwners} allowed (--bitbucket-max-owners)`, out.resource, listRead(own));

    const l = await getAll(api, reposPath(ws), values, next);
    if ("error" in l) { for (const c of REPO_CHECKS) out.skip(c, l.error, "repositories"); return done(); }
    const wanted = new Set(optList(o["bitbucket-repo"]).map((r) => r.toLowerCase())), open = new Set(optList(o["bitbucket-public-repo"]).map((r) => r.toLowerCase()));
    const slug = (r: Obj) => str(r.slug) ?? str(r.full_name)?.split("/").pop() ?? "?";
    const repos = l.items.filter(isObj).filter((r) => !wanted.size || wanted.has(slug(r).toLowerCase()));
    for (const w of wanted) if (repos.length && !repos.some((r) => slug(r).toLowerCase() === w)) out.skipAll(REPO_CHECKS, "the repository is named in the settings, but this account cannot see it: check its name and the account's access", `bitbucket repository ${ws}/${w}`);
    if (!repos.length) { out.skipAll(REPO_CHECKS, wanted.size ? "none of the repositories named exists or is shown to this account" : "no repository is shown to this account"); return done(); }
    if (repos.length > D.maxRepos || l.truncated) ctx.warn(`bitbucket: ${repos.length} repositories; the first ${D.maxRepos} are judged (name them with --bitbucket-repo)`);

    const days = intOpt(o["bitbucket-lookback-days"], D.lookbackDays), popDays = populationDays(intOpt(o["bitbucket-population-days"], D.populationDays), days);
    const since = now.getTime() - days * DAY_MS, popSince = new Date(now.getTime() - popDays * DAY_MS);
    for (const r of repos.slice(0, D.maxRepos)) {
      const name = slug(r), res = `bitbucket repository ${str(r.full_name) ?? `${ws}/${name}`}`;
      if (typeof r.is_private !== "boolean") out.add("repo_private", "skipped", "is_private is not shown", res);
      else if (!r.is_private && open.has(name.toLowerCase())) out.add("repo_private", "pass", "public, and named as public on purpose (--bitbucket-public-repo)", res);
      else out.add("repo_private", r.is_private ? "pass" : "fail", `is_private is ${r.is_private}; true required, unless the repository is named with --bitbucket-public-repo`, res);
      if (o["bitbucket-require-signed-commits"] !== true) out.add("signed_commits_enforced", "skipped", "not judged: Bitbucket enforces signed commits on the Premium plan only; give --bitbucket-require-signed-commits if yours has it", res);
      else if (typeof r.enforced_signed_commits !== "boolean") out.add("signed_commits_enforced", "skipped", "enforced_signed_commits is not shown", res);
      else out.add("signed_commits_enforced", r.enforced_signed_commits ? "pass" : "fail", `enforced_signed_commits is ${r.enforced_signed_commits}; true required (Bitbucket enforces it on the Premium plan only)`, res);

      const branch = isObj(r.mainbranch) ? str(r.mainbranch.name) : undefined;
      if (!branch) { out.skipAll(["default_reviewers_set", "merged_prs_approved"], "the repository has no main branch (it is empty)", res); continue; }
      const rv = await getAll(api, reviewersPath(ws, name), values, next);
      if ("error" in rv) out.skip("default_reviewers_set", rv.error, "default reviewers", res);
      else out.add("default_reviewers_set", rv.items.length ? "pass" : "fail", `${rv.items.length} default reviewer(s), its project's included; at least one required`, res, listRead(rv));

      const branchRes = `${res} branch ${branch}`;
      const pr = await getAll(api, mergedPath(ws, name, branch, popSince), values, next);
      if ("error" in pr) { out.skip("merged_prs_approved", pr.error, "merged pull requests", branchRes); continue; }
      // The state is asked for and checked again: an answer that ignored the query must not be read as merged.
      const all = pr.items.filter(isObj).filter((p) => p.state === "MERGED");
      const mine = all.filter((p) => Date.parse(String(p.closed_on ?? "")) >= since);
      const bad = mine.filter((p) => approved(p) === false), unread = mine.filter((p) => approved(p) === undefined);
      const n = (xs: Obj[]) => xs.map((p) => `#${String(p.id)}`);
      const read = { ...listRead(pr), method: "log-sample" as const };
      if (!mine.length) out.add("merged_prs_approved", "skipped", `no pull request merged into ${branch} in the last ${days} days; nothing to judge (a change pushed straight to the branch is not seen here)`, branchRes, read);
      else if (!bad.length && unread.length) out.add("merged_prs_approved", "skipped", `approvals not shown for ${unread.length} of ${mine.length} merged pull request(s)${firstIds(n(unread))}`, branchRes, read);
      else out.add("merged_prs_approved", bad.length ? "fail" : "pass", `${mine.length} pull request(s) merged into ${branch} in the last ${days} days, ${bad.length} without an approval from someone other than the author${firstIds(n(bad))}; one required of each`, branchRes, read);
      Object.assign(out.results[out.results.length - 1], { population: population("pull-requests", popSince, now,
        all.map((p) => line(`${name}#${String(p.id)}`, `merged ${dayOf(p.closed_on)}`, approved(p) === true ? "approved by another person" : approved(p) === false ? "no approval by another person" : "approval not shown")), !pr.truncated) });
    }
    return done();
  },
};
