// GitHub organization and its repositories over the REST API (GET only), with a fine-grained personal
// access token or a GitHub App installation token in GITHUB_TOKEN. Repositories of another owner
// (--github-also-repo) use GITHUB_TOKEN_<OWNER> when it is set (2026-11-05).
//
// Endpoint → fine-grained permission, read (docs.github.com/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens,
// read 2026-10-20, no updated date shown; each endpoint below is listed there under the permission named):
//   GET /orgs/{org}                                         none (two_factor_requirement_enabled shows to owners only)
//     default_repository_permission ("read", "write", "admin" or "none"), members_can_create_repositories,
//     members_can_create_public_repositories and members_can_change_repo_visibility, from "Get an organization"
//     (docs.github.com/rest/orgs/orgs#get-an-organization, read 2026-10-20: "To see the full details about an
//     organization, the authenticated user must be an organization owner"). The settings behind them: base
//     permissions (docs.github.com/organizations/managing-user-access-to-your-organizations-repositories/managing-repository-roles/setting-base-permissions-for-an-organization),
//     repository creation and visibility changes (docs.github.com/organizations/managing-organization-settings/
//     restricting-repository-creation-in-your-organization and …/restricting-repository-visibility-changes-in-your-organization), all read 2026-10-20.
//   GET /orgs/{org}/members?role=admin|filter=2fa_disabled  Organization: Members
//   GET /orgs/{org}/outside_collaborators                   Organization: Members
//   GET /orgs/{org}/actions/permissions[/workflow|/selected-actions] Organization: Administration
//   GET /orgs/{org}/audit-log                               Organization: Administration (Enterprise Cloud only: missing from the
//     Free/Team permissions page, listed on the Enterprise Cloud one and at docs.github.com/enterprise-cloud@latest/rest/
//     orgs/orgs#get-the-audit-log-for-an-organization, read 2026-10-20; owners only; plan.name words the skip)
//   GET /orgs/{org}/repos, /repos/{o}/{r}                    Repository: Metadata
//   GET /repos/{o}/{r}/rules/branches/{b}                   Repository: Metadata
//   GET /repos/{o}/{r}/branches/{b}/protection              Repository: Administration
//   GET /repos/{o}/{r}/vulnerability-alerts                 Repository: Administration
//   GET /repos/{o}/{r}/contents/{path}                      Repository: Contents
//   GET /repos/{o}/{r}/dependabot/alerts                    Repository: Dependabot alerts
//   GET /repos/{o}/{r}/code-scanning/analyses               Repository: Code scanning alerts
//   security_and_analysis on /repos/{o}/{r}                 shown to admins of the repository
//   GET /repos/{o}/{r}/environments                         Repository: Actions (P13: listed under "Actions", read 2026-11-30)
//   GET /repos/{o}/{r}/secret-scanning/alerts               Repository: Secret scanning alerts (P13, read 2026-11-30)
//
//   GET /orgs/{org}/members?per_page=100                     Organization: Members (accounts, P17-b, below)
//
// accounts (soc2-iso-full P17-b, 2026-12-17): the organization's account list for an access review in the client's own
// sos-app tenant (src/accounts.ts). Read with the permission already held, Organization: Members (read): the endpoints
// are listed under "Organization permissions for "Members"" (docs.github.com/en/rest/authentication/permissions-required-
// for-fine-grained-personal-access-tokens, read 2026-12-17). "List organization members" (docs.github.com/en/rest/orgs/
// members#list-organization-members, read 2026-12-17): role all|admin|member (default all), filter all|2fa_disabled|
// 2fa_insecure (default all; the 2FA filters are for owners only), per_page at most 100; a member token sees concealed
// and public members alike; each item is a Simple User (login, id, name and email nullable). "List outside collaborators
// for an organization" (docs.github.com/en/rest/orgs/outside-collaborators, read 2026-12-17): same Simple User items,
// per_page at most 100. Pages follow the Link header's rel="next" (docs.github.com/en/rest/using-the-rest-api/
// using-pagination-in-the-rest-api, read 2026-12-17).
//   One line per member from GET /orgs/{org}/members (role all), id = login. The role=admin read the org_owners_limited
//   check already makes marks owners: roles ["owner"], admin true; everyone else roles ["member"], admin false. The
//   outside collaborators read the outside_collaborators check already makes adds one line each, roles
//   ["outside collaborator"], admin false. Status: these endpoints list current members only, so every line is
//   "active"; a pending invitation is not a member and is not listed; 2FA disabled is not a status. Not sent: email
//   (the Simple User email is the person's optional public profile address, not a verified organization address) and
//   last sign-in (no field on these endpoints). The verified address an identity provider holds lives in GraphQL
//   Organization.samlIdentityProvider.externalIdentities (docs.github.com/en/enterprise-cloud@latest/graphql/reference/orgs,
//   read 2026-12-17: visible to organization owners, owners' classic tokens with read:org or admin:org, or a GitHub App
//   with members read; Enterprise Cloud with SAML only); it needs a GraphQL POST, which this GET-only collector never
//   makes, so the list is joined to an HR list by login, not by email.
//
// Pages follow the Link header; a 429, or a 403 with x-ratelimit-remaining 0 or retry-after, waits
// and retries. Personal data: counts and numeric GitHub user ids only, except the accounts list, whose population carries
// logins and display names into the client's own tenant (its detail keeps counts only); --no-account-lists turns it off.

import type { Outcome, Result, Source, SourceContext } from "../types.ts";
import { accountsResult, listSkipped, listsWanted, type AccountRow } from "../accounts.ts";
import { listRead, optList,
  DAY_MS, Emitter, arr, enc, fetchRest, firstIds, getAll, intOpt, isObj, linkNext, ok, realSleep, redact, str, why, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const GITHUB_BASE = "https://api.github.com";
const GITHUB_ORIGIN = new URL(GITHUB_BASE).origin;
export const GITHUB_TOKEN_ENV = "GITHUB_TOKEN";
export const DEFAULTS = { maxOwners: 3, maxOutsideCollaborators: 0, alertDays: 30, maxRepos: 200 };
export const CODEOWNERS_PATHS = [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"];
/** Where GitHub looks for a repository's security policy: the root, docs/ or .github/ ("Adding a security policy to your
 *  repository", docs.github.com/code-security/getting-started/adding-a-security-policy-to-your-repository, read 2026-11-28). */
export const SECURITY_PATHS = ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"];
/** The action GitHub documents for enforcing dependency review on pull requests. */
export const DEPENDENCY_REVIEW_ACTION = "actions/dependency-review-action";
/** A deployment environment read as production by its name (environment_protection, P13, 2026-11-30). GitHub has no
 *  "production" flag on an environment, so the name decides; every other environment counts as a separate one. */
export const PRODUCTION_ENV = /prod|release|live|publish|npm/i;
/** A production-like environment that runs a system (prod, live), as against one that only publishes a package (npm,
 *  release, publish). Only a running system needs a separate environment to try a change in first; a package release
 *  is tried in CI (P13, 2026-11-30: the public sagentix-collector repository, whose one environment is "npm", failed). */
export const RUNNING_ENV = /prod|live/i;

export const ORG_CHECKS = [
  "org_requires_2fa", "actions_token_read_only", "actions_allowed_restricted", "org_owners_limited", "outside_collaborators", "audit_log_available",
  "org_base_permission_read", "org_public_repos_restricted",
] as const;
export const REPO_CHECKS = [
  "default_branch_reviews", "default_branch_dismiss_stale", "default_branch_status_checks", "default_branch_no_force_push",
  "default_branch_signed_commits", "codeowners", "secret_scanning", "push_protection", "dependabot_alerts_enabled",
  "dependabot_aged_critical_high", "code_scanning_enabled", "code_scanning_merge_gate", "dependency_review_gate", "security_policy_present",
  "dependabot_security_updates", "secret_scanning_no_open_alerts", "environment_protection",
] as const;
type C = (typeof ORG_CHECKS)[number] | (typeof REPO_CHECKS)[number];
/** The organization's account list for the access review (P17-b), one result per organization. */
export const ACCOUNTS_CHECK = "github.accounts";

const arrayBody = (b: unknown) => (Array.isArray(b) ? b : undefined);
const list = (api: RestApi, path: string, maxPages = 50) => getAll(api, path, arrayBody, (r) => linkNext(r.headers), maxPages);

/** The variable holding a token for one owner's repositories: GITHUB_TOKEN_<OWNER>, upper case, other characters "_".
 *  A fine-grained token belongs to one owner (an organization or a user), so repositories of a second owner, named with
 *  --github-also-repo, need a token of their own (Sagentix, 2026-11-05: the organization plus three personal repositories). */
export const ownerTokenEnv = (owner: string) => `${GITHUB_TOKEN_ENV}_${owner.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;

/** Every GitHub token in the environment, to scrub from results. */
export const githubSecrets = (env: NodeJS.ProcessEnv) =>
  Object.entries(env).filter(([k]) => k === GITHUB_TOKEN_ENV || k.startsWith(`${GITHUB_TOKEN_ENV}_`)).map(([, v]) => v);

export function githubFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch): RestApi | string {
  const token = env[GITHUB_TOKEN_ENV];
  if (!token) return `${GITHUB_TOKEN_ENV} is not set`;
  const client = (t: string) => fetchRest({ base: GITHUB_BASE, fetchFn, headers: async () => ({ authorization: `Bearer ${t}`, accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" }) });
  const main = client(token), byOwner = new Map<string, RestApi>();
  // A request about /repos/{owner}/… or /orgs/{owner}/… goes out with that owner's token when one is set, else GITHUB_TOKEN.
  return {
    get(url: string) {
      // A next-page link arrives as a full URL (Link header), a first call as a path. Parsed, never prefix-matched
      // (CodeQL js/incomplete-url-substring-sanitization): only api.github.com's own path picks a per-owner token.
      let path = url;
      try {
        const u = new URL(url, GITHUB_BASE);
        path = u.origin === GITHUB_ORIGIN ? u.pathname : "";
      } catch { path = ""; }
      const owner = /^\/(?:repos|orgs|users)\/([^/?#]+)/.exec(path)?.[1];
      const own = owner ? env[ownerTokenEnv(decodeURIComponent(owner))] : undefined;
      if (!owner || !own) return main.get(url);
      if (!byOwner.has(owner)) byOwner.set(owner, client(own));
      return byOwner.get(owner)!.get(url);
    },
  };
}

export interface GithubOptions { org: string; repos: string[]; also?: string[]; maxRepos: number; maxOwners: number; maxOutsideCollaborators: number; alertDays: number }

type ListCtx = Pick<SourceContext, "opts" | "now">;

async function orgChecks(api: RestApi, o: GithubOptions, out: Emitter<C>, lists: ListCtx): Promise<void> {
  const org = enc(o.org);
  const g = await api.get(`/orgs/${org}`);
  const tfa = ok(g) && isObj(g.body) ? g.body.two_factor_requirement_enabled : undefined;
  if (typeof tfa !== "boolean") out.add("org_requires_2fa", "skipped", ok(g)
    ? "two_factor_requirement_enabled is not shown; GitHub shows it to organization owners only"
    : `organization not readable: ${why(g)}`);
  else {
    const off = tfa ? undefined : await list(api, `/orgs/${org}/members?filter=2fa_disabled&per_page=100`);
    const n = off && !("error" in off) ? `; ${off.items.length} member(s) without 2FA` : "";
    out.add("org_requires_2fa", tfa ? "pass" : "fail", `two_factor_requirement_enabled is ${tfa}; true required${n}`);
  }
  orgAccessChecks(g, out);

  const wf = await api.get(`/orgs/${org}/actions/permissions/workflow`);
  if (!ok(wf) || !isObj(wf.body) || typeof wf.body.default_workflow_permissions !== "string") out.skip("actions_token_read_only", wf, "Actions default workflow permissions");
  else {
    const d = wf.body.default_workflow_permissions, a = wf.body.can_approve_pull_request_reviews;
    out.add("actions_token_read_only", d === "read" && a !== true ? "pass" : "fail",
      `default_workflow_permissions is ${JSON.stringify(d)}, can_approve_pull_request_reviews is ${JSON.stringify(a)}; "read" and false required`);
  }

  const ap = await api.get(`/orgs/${org}/actions/permissions`);
  if (!ok(ap) || !isObj(ap.body)) out.skip("actions_allowed_restricted", ap, "Actions permissions");
  else {
    const en = ap.body.enabled_repositories, al = ap.body.allowed_actions;
    const head = `enabled_repositories ${JSON.stringify(en)}, allowed_actions ${JSON.stringify(al ?? null)}, sha_pinning_required ${JSON.stringify(ap.body.sha_pinning_required ?? null)}`;
    const want = `allowed_actions "local_only" or "selected" without an allow-everything pattern (or Actions off) required`;
    if (en !== "none" && al === "selected") {
      // "selected" restricts nothing when its list allows everything. GitHub's "Disabling or limiting GitHub Actions
      // for your organization" (docs.github.com/organizations/managing-organization-settings/disabling-or-limiting-
      // github-actions-for-your-organization, read 2026-10-26): "To allow all actions and reusable workflows while also
      // blocking specific actions, you can specify `*, !space-org/action@*`". Read from GET /orgs/{org}/actions/
      // permissions/selected-actions (docs.github.com/rest/actions/permissions, read 2026-10-26), same permission.
      const sa = await api.get(`/orgs/${org}/actions/permissions/selected-actions`);
      if (!ok(sa) || !isObj(sa.body)) out.skip("actions_allowed_restricted", sa, "the selected actions list");
      else {
        const pats = arr(sa.body.patterns_allowed).map(String);
        // A pattern of nothing but *, / and @ (*, */*, */*@*, **) matches every owner and repository.
        const all = pats.filter((p) => !p.trim().startsWith("!") && p.trim() !== "" && p.replace(/[*/@\s]/g, "") === "");
        out.add("actions_allowed_restricted", all.length ? "fail" : "pass",
          `${head}; ${pats.length} allowed pattern(s)${all.length ? `, ${all.length} of them (${all.map((p) => JSON.stringify(p.trim())).join(", ")}) allowing every action` : ""}, github_owned_allowed ${JSON.stringify(sa.body.github_owned_allowed ?? null)}, verified_allowed ${JSON.stringify(sa.body.verified_allowed ?? null)}; ${want}`);
      }
    } else {
      const pass = en === "none" || (typeof al === "string" && al !== "all");
      out.add("actions_allowed_restricted", pass ? "pass" : "fail", `${head}; ${want}`);
    }
  }

  const owners = await list(api, `/orgs/${org}/members?role=admin&per_page=100`);
  if ("error" in owners) out.skip("org_owners_limited", owners.error, "organization owners");
  else {
    const ids = owners.items.filter(isObj).map((m) => String(m.id ?? "?"));
    const over = ids.length > o.maxOwners;
    out.add("org_owners_limited", over ? "fail" : "pass",
      `${ids.length} organization owner(s)${over ? `; user ids${firstIds(ids)}` : ""}; at most ${o.maxOwners} allowed (--github-max-owners)`);
  }

  const oc = await list(api, `/orgs/${org}/outside_collaborators?per_page=100`);
  if ("error" in oc) out.skip("outside_collaborators", oc.error, "outside collaborators");
  else {
    const ids = oc.items.filter(isObj).map((m) => String(m.id ?? "?"));
    const over = ids.length > o.maxOutsideCollaborators;
    out.add("outside_collaborators", over ? "fail" : "pass",
      `${ids.length} outside collaborator(s)${over ? `; user ids${firstIds(ids)}` : ""}; at most ${o.maxOutsideCollaborators} allowed (--github-max-outside-collaborators)`);
  }

  await accounts(api, org, owners, oc, out, lists);

  const al = await api.get(`/orgs/${org}/audit-log?per_page=1`);
  if (!ok(al) || !Array.isArray(al.body)) out.add("audit_log_available", "skipped", auditLogSkipped(g, al));
  else {
    const e = al.body[0];
    out.add("audit_log_available", e ? "pass" : "fail",
      e ? `organization audit log readable; latest event at ${eventTime(e)}` : "organization audit log readable but empty");
  }
}

type Paged = Awaited<ReturnType<typeof list>>;

/** github.accounts: every member (role all), owners marked from the role=admin read, outside collaborators as their own
 *  lines. Both of those reads are the ones org_owners_limited and outside_collaborators already made; only the full
 *  member list is a new GET, with the same permission, and it is not made when lists are off. */
async function accounts(api: RestApi, org: string, owners: Paged, oc: Paged, out: Emitter<C>, lists: ListCtx): Promise<void> {
  const res = out.resource;
  if (!listsWanted(lists)) { out.results.push(accountsResult(ACCOUNTS_CHECK, res, [], { method: "config-read" }, lists)); return; }
  if ("error" in owners) {
    out.results.push(listSkipped(ACCOUNTS_CHECK, res, `account list not sent: organization owners not readable: ${why(owners.error)}`, { status: owners.error.status, message: why(owners.error) }));
    return;
  }
  const members = await list(api, `/orgs/${org}/members?per_page=100`);
  if ("error" in members) {
    out.results.push(listSkipped(ACCOUNTS_CHECK, res, `account list not sent: organization members not readable: ${why(members.error)}`, { status: members.error.status, message: why(members.error) }));
    return;
  }
  const login = (m: Obj) => str(m.login);
  const ownerSet = new Set(owners.items.filter(isObj).map(login).filter((l): l is string => !!l));
  const rows = new Map<string, AccountRow>();
  const add = (m: Obj, role: "owner" | "member" | "outside collaborator") => {
    const id = login(m);
    if (id && !rows.has(id)) rows.set(id, { id, name: str(m.name), roles: [role], admin: role === "owner", status: "active" });
  };
  for (const m of members.items.filter(isObj)) add(m, ownerSet.has(login(m) ?? "") ? "owner" : "member");
  // An owner listed under role=admin but missing from the full list (a change between the two reads) still gets a line.
  for (const m of owners.items.filter(isObj)) add(m, "owner");
  const notes: string[] = [];
  let complete = !members.truncated && !owners.truncated;
  if ("error" in oc) { complete = false; notes.push(`outside collaborators not readable (${why(oc.error)}), so they are not listed`); }
  else {
    if (oc.truncated) complete = false;
    for (const m of oc.items.filter(isObj)) add(m, "outside collaborator");
  }
  notes.push("id is the GitHub login; email and last sign-in are not given by these endpoints");
  const read = { ...listRead({ ...members, truncated: !complete }), itemsRead: rows.size };
  out.results.push(accountsResult(ACCOUNTS_CHECK, res, [...rows.values()], read, lists, notes.join("; ")));
}

/** Why the audit log gave nothing. GitHub: "To use the audit log API, your organization must use GitHub Enterprise
 *  Cloud" (reviewing-the-audit-log-for-your-organization, Enterprise Cloud docs, read 2026-10-20), and the endpoint
 *  needs an organization owner. Its only documented answer is 200, so what a Free or Team organization gets back
 *  (404 expected, 403 possible) is not documented [Unverified]. GET /orgs/{org} shows plan.name to owners; GitHub
 *  does not list its values (the docs' example is "Medium"), so only a name containing "enterprise" counts as
 *  Enterprise Cloud. A skip, never a fail: the plan, not the organization's configuration, withholds the log. */
export function auditLogSkipped(g: HttpResponse, al: HttpResponse): string {
  const ghec = "the audit-log API is available only on GitHub Enterprise Cloud";
  const p = ok(g) && isObj(g.body) && isObj(g.body.plan) ? g.body.plan : undefined;
  const plan = p ? str(p.name) : undefined;
  if (plan && !/enterprise/i.test(plan)) return `${ghec}; this organization's plan is ${plan}`;
  if (plan) return `organization audit log not readable: ${why(al)}; the plan is ${plan}, so the token needs an organization owner with Organization: Administration (read)`;
  if (al.status === 404) return `${ghec}; GitHub answered 404 and did not show this token the organization's plan (GET /orgs/{org} shows plan.name to organization owners only)`;
  return `organization audit log not readable: ${why(al)}; ${ghec}, and only to an organization owner with Organization: Administration (read)`;
}

/** Base repository permission and who may make a repository public, from the same GET /orgs/{org}. */
function orgAccessChecks(g: HttpResponse, out: Emitter<C>): void {
  const b = ok(g) && isObj(g.body) ? g.body : undefined;
  const hidden = (field: string) => (b ? `${field} is not shown; GitHub shows the full organization to its owners only` : `organization not readable: ${why(g)}`);

  const base = b ? str(b.default_repository_permission) : undefined;
  if (!base || !["read", "write", "admin", "none"].includes(base)) out.add("org_base_permission_read", "skipped", hidden("default_repository_permission"));
  else out.add("org_base_permission_read", base === "read" || base === "none" ? "pass" : "fail",
    `default_repository_permission is ${JSON.stringify(base)}; "read" or "none" required, so a member gets more only by a grant on the repository`);

  const create = b?.members_can_create_repositories, pub = b?.members_can_create_public_repositories, vis = b?.members_can_change_repo_visibility;
  if (typeof vis !== "boolean" || (typeof pub !== "boolean" && create !== false)) out.add("org_public_repos_restricted", "skipped", hidden("members_can_create_public_repositories or members_can_change_repo_visibility"));
  else {
    const canCreate = create !== false && pub === true;
    out.add("org_public_repos_restricted", !canCreate && !vis ? "pass" : "fail",
      `members_can_create_repositories ${JSON.stringify(create ?? null)}, members_can_create_public_repositories ${JSON.stringify(pub ?? null)}, members_can_change_repo_visibility ${vis}; members may neither create a public repository nor change a repository's visibility (owners always can)`);
  }
}

const eventTime = (e: unknown) => {
  const t = isObj(e) ? Number(e["@timestamp"] ?? e.created_at) : NaN;
  return Number.isFinite(t) ? new Date(t).toISOString() : "?";
};

/** Branch protection seen through classic protection and rulesets together. */
interface Protection { classic?: Obj | null; rules?: Obj[] }

function judge(p: Protection, test: (classic: Obj | null | undefined, rules: Obj[] | undefined) => { classic?: boolean; rules?: boolean }): Outcome {
  const t = test(p.classic, p.rules);
  if (t.classic === true || t.rules === true) return "pass";
  // Fail only when both views were readable and neither shows the setting.
  return p.classic !== undefined && p.rules !== undefined ? "fail" : "skipped";
}

const ruleOf = (rules: Obj[] | undefined, type: string) => (rules ?? []).filter((r) => r.type === type);
const params = (r: Obj) => (isObj(r.parameters) ? r.parameters : {});
const enabledFlag = (v: unknown) => isObj(v) && v.enabled === true;

async function repoChecks(api: RestApi, full: string, o: GithubOptions, now: Date, out: Emitter<C>): Promise<void> {
  const res = `repo ${full}`;
  const [owner, name] = full.split("/");
  const rp = `/repos/${enc(owner)}/${enc(name)}`;
  const repo = await api.get(rp);
  if (!ok(repo) || !isObj(repo.body)) { for (const c of REPO_CHECKS) out.skip(c, repo, "repository", res); return; }
  const branch = str(repo.body.default_branch) ?? "main";
  const b = enc(branch);

  // Default branch: classic protection (Administration) and active ruleset rules (Metadata).
  const cl = await api.get(`${rp}/branches/${b}/protection`);
  const rl = await api.get(`${rp}/rules/branches/${b}?per_page=100`);
  const p: Protection = {
    classic: ok(cl) && isObj(cl.body) ? cl.body : cl.status === 404 ? null : undefined,
    rules: ok(rl) && Array.isArray(rl.body) ? rl.body.filter(isObj) : undefined,
  };
  const views = `classic protection ${p.classic ? "on" : p.classic === null ? "off" : `not readable (${why(cl)})`}, rulesets ${p.rules ? `${p.rules.length} active rule(s)` : `not readable (${why(rl)})`}`;
  const rpr = (c: Obj | null | undefined) => (c && isObj(c.required_pull_request_reviews) ? c.required_pull_request_reviews : undefined);
  const branchRes = `${res} branch ${branch}`;

  const reviews = (c: Obj | null | undefined, r: Obj[] | undefined) => ({
    classic: Number(rpr(c)?.required_approving_review_count ?? 0) >= 1,
    rules: ruleOf(r, "pull_request").some((x) => Number(params(x).required_approving_review_count ?? 0) >= 1),
  });
  out.add("default_branch_reviews", judge(p, reviews), `pull request with at least 1 approving review required on ${branch}: ${JSON.stringify(reviews(p.classic, p.rules))}; ${views}`, branchRes);

  const stale = (c: Obj | null | undefined, r: Obj[] | undefined) => ({
    classic: rpr(c)?.dismiss_stale_reviews === true,
    rules: ruleOf(r, "pull_request").some((x) => params(x).dismiss_stale_reviews_on_push === true),
  });
  out.add("default_branch_dismiss_stale", judge(p, stale), `stale approvals dismissed on push: ${JSON.stringify(stale(p.classic, p.rules))}; ${views}`, branchRes);

  const checks = (c: Obj | null | undefined, r: Obj[] | undefined) => ({
    classic: !!c && isObj(c.required_status_checks) && (arr(c.required_status_checks.contexts).length + arr(c.required_status_checks.checks).length) > 0,
    rules: ruleOf(r, "required_status_checks").some((x) => arr(params(x).required_status_checks).length > 0),
  });
  out.add("default_branch_status_checks", judge(p, checks), `at least one required status check: ${JSON.stringify(checks(p.classic, p.rules))}; ${views}`, branchRes);

  const force = (c: Obj | null | undefined, r: Obj[] | undefined) => ({
    classic: !!c && isObj(c.allow_force_pushes) && c.allow_force_pushes.enabled === false,
    rules: ruleOf(r, "non_fast_forward").length > 0,
  });
  out.add("default_branch_no_force_push", judge(p, force), `force pushes blocked: ${JSON.stringify(force(p.classic, p.rules))}; ${views}`, branchRes);

  const signed = (c: Obj | null | undefined, r: Obj[] | undefined) => ({
    classic: !!c && enabledFlag(c.required_signatures),
    rules: ruleOf(r, "required_signatures").length > 0,
  });
  out.add("default_branch_signed_commits", judge(p, signed), `signed commits required: ${JSON.stringify(signed(p.classic, p.rules))}; ${views}`, branchRes);

  // code_scanning_merge_gate (P08, 2026-11-28): a ruleset's code_scanning rule blocks a merge until
  // the named tools report and their alerts stay under the threshold. "Repository rules" (docs.github.com/rest/repos/rules,
  // API version 2026-03-10, read 2026-11-28): GET /repos/{o}/{r}/rules/branches/{b} needs Metadata (read) and returns active
  // rules "regardless of the level at which they are configured (e.g. repository or organization)"; a code_scanning rule's
  // parameters.code_scanning_tools[] holds { tool, alerts_threshold none|errors|errors_and_warnings|all,
  // security_alerts_threshold none|critical|high_or_higher|medium_or_higher|all }. "Available rules for rulesets"
  // (docs.github.com/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-
  // rulesets, read 2026-11-28). Classic branch protection has no such rule, so only the rulesets view decides.
  const gates = ruleOf(p.rules, "code_scanning").flatMap((x) => arr(params(x).code_scanning_tools).filter(isObj))
    .filter((t) => t.security_alerts_threshold !== "none" || t.alerts_threshold !== "none");
  // A private repository without GitHub Code Security or Advanced Security cannot run code scanning or dependency
  // review at all (GitHub answers 403 "Code scanning is not enabled"; "About dependency review",
  // docs.github.com/code-security/concepts/supply-chain-security/dependency-review, read 2026-11-28). Then neither gate
  // can exist, so both are skipped as not bought, the way Entra's premium-only checks are, never failed (P13, 2026-11-30:
  // three private personal repositories on the Free plan failed both).
  const unbought = repo.body.private === true ? await codeScanningUnavailable(api, rp) : undefined;
  if (unbought) {
    for (const c of ["code_scanning_merge_gate", "dependency_review_gate"] as const)
      out.add(c, "skipped", `not available on this private repository: ${unbought}; code scanning and dependency review need GitHub Code Security or Advanced Security there`, branchRes);
  } else if (!p.rules) out.skip("code_scanning_merge_gate", rl, "the branch's ruleset rules", branchRes);
  else out.add("code_scanning_merge_gate", gates.length ? "pass" : "fail",
    `${gates.length} code-scanning merge gate(s) on ${branch}${gates.length ? ` (${gates.slice(0, 5).map((t) => `${String(t.tool)}: security ${String(t.security_alerts_threshold)}, alerts ${String(t.alerts_threshold)}`).join("; ")})` : ""}; a ruleset code_scanning rule with a threshold other than "none" required (rulesets need GitHub Pro, Team or Enterprise for a private repository)`, branchRes);

  if (!unbought) await dependencyReview(api, p, branch, out, branchRes, views);

  // CODEOWNERS in one of the three places GitHub looks.
  let found: string | undefined, refused: HttpResponse | undefined;
  for (const path of CODEOWNERS_PATHS) {
    const r = await api.get(`${rp}/contents/${path.split("/").map(enc).join("/")}`);
    if (ok(r)) { found = path; break; }
    if (r.status !== 404) refused = r;
  }
  if (found) out.add("codeowners", "pass", `CODEOWNERS present at ${found}`, res);
  else if (refused) out.skip("codeowners", refused, "repository contents", res);
  else out.add("codeowners", "fail", `no CODEOWNERS at ${CODEOWNERS_PATHS.join(", ")}`, res);

  // security_policy_present (P08, 2026-11-28). The community-profile endpoint has no security-policy field
  // (docs.github.com/rest/metrics/community, read 2026-11-28), and the GraphQL isSecurityPolicyEnabled would need a POST;
  // the collector only reads with GET, so it looks for the file where GitHub does (SECURITY_PATHS), then for the account's
  // default in its public .github repository ("Creating a default community health file", docs.github.com/communities/
  // setting-up-your-project-for-healthy-contributions/creating-a-default-community-health-file, read 2026-11-28).
  await securityPolicy(api, owner, rp, res, out);

  // Secret scanning and push protection (security_and_analysis shows to repository admins).
  const sa = isObj(repo.body.security_and_analysis) ? repo.body.security_and_analysis : undefined;
  // dependabot_security_updates (P13, 2026-11-30) reads the same block's dependabot_security_updates.status ("Get a
  // repository", docs.github.com/rest/repos/repos#get-a-repository, read 2026-11-30: shown to repository admins and the
  // organization's owners and security managers); when on, Dependabot opens the pull requests that fix vulnerable dependencies.
  for (const [check, key] of [["secret_scanning", "secret_scanning"], ["push_protection", "secret_scanning_push_protection"], ["dependabot_security_updates", "dependabot_security_updates"]] as const) {
    const st = sa && isObj(sa[key]) ? str(sa[key].status) : undefined;
    if (!st) out.add(check, "skipped", `security_and_analysis.${key} is not shown; GitHub shows it to repository admins`, res);
    else out.add(check, st === "enabled" ? "pass" : "fail", `security_and_analysis.${key}.status is ${JSON.stringify(st)}; "enabled" required`, res);
  }

  await secretAlerts(api, rp, res, out);
  await environments(api, rp, res, out);

  // Dependabot.
  const va = await api.get(`${rp}/vulnerability-alerts`);
  if (va.status === 204) out.add("dependabot_alerts_enabled", "pass", "Dependabot alerts are enabled (vulnerability-alerts answered 204)", res);
  else if (va.status === 404) out.add("dependabot_alerts_enabled", "fail", "Dependabot alerts are disabled (vulnerability-alerts answered 404)", res);
  else out.skip("dependabot_alerts_enabled", va, "Dependabot alerts setting", res);

  const da = await list(api, `${rp}/dependabot/alerts?state=open&severity=critical,high&per_page=100`, 20);
  if ("error" in da) out.skip("dependabot_aged_critical_high", da.error, "Dependabot alerts", res);
  else {
    const cutoff = now.getTime() - o.alertDays * DAY_MS;
    const all = da.items.filter(isObj);
    const aged = all.filter((a) => Date.parse(String(a.created_at)) < cutoff).map((a) => `#${String(a.number ?? "?")}`);
    out.add("dependabot_aged_critical_high", aged.length ? "fail" : "pass",
      `${all.length} open critical or high Dependabot alert(s), ${aged.length} open longer than ${o.alertDays} days${firstIds(aged)}; none allowed (--github-alert-days)`, res);
  }

  // Code scanning: at least one analysis.
  const cs = await api.get(`${rp}/code-scanning/analyses?per_page=1`);
  if (ok(cs) && Array.isArray(cs.body)) out.add("code_scanning_enabled", cs.body.length ? "pass" : "fail",
    cs.body.length ? `code scanning analyses present; latest by ${String(isObj(cs.body[0]) && isObj(cs.body[0].tool) ? cs.body[0].tool.name : "?")} at ${String(isObj(cs.body[0]) ? cs.body[0].created_at : "?")}` : "code scanning returned no analysis", res);
  else if (cs.status === 404) out.add("code_scanning_enabled", "fail", `no code scanning analysis: ${why(cs)}`, res);
  else out.skip("code_scanning_enabled", cs, "code scanning analyses", res);
}

/** secret_scanning_no_open_alerts (P13, 2026-11-30). "List secret scanning alerts for a repository"
 *  (docs.github.com/rest/secret-scanning/secret-scanning, API version 2026-03-10, read 2026-11-30): state open|resolved,
 *  per_page at most 100; each alert carries the literal secret in `secret` unless hide_secret=true; the caller must
 *  administer the repository; 404 when "Repository is public or secret scanning is disabled for the repository". The
 *  collector asks with hide_secret=true and reads only number and secret_type, so it never holds a secret value. */
async function secretAlerts(api: RestApi, rp: string, res: string, out: Emitter<C>): Promise<void> {
  const c = "secret_scanning_no_open_alerts";
  const r = await list(api, `${rp}/secret-scanning/alerts?state=open&hide_secret=true&per_page=100`, 20);
  if ("error" in r) {
    if (r.error.status === 404) out.add(c, "skipped", `secret scanning alerts not available: ${why(r.error)} (GitHub answers 404 when secret scanning is off for the repository)`, res);
    else out.skip(c, r.error, "secret scanning alerts", res);
    return;
  }
  const open = r.items.filter(isObj);
  const types = [...new Set(open.map((a) => str(a.secret_type) ?? "?"))].slice(0, 5);
  out.add(c, open.length ? "fail" : "pass",
    `${open.length} open secret scanning alert(s)${open.length ? `${firstIds(open.map((a) => `#${String(a.number ?? "?")}`))} (types: ${types.join(", ")})` : ""}; none allowed: revoke the secret, then close the alert${r.truncated ? "; list truncated at 20 pages" : ""}`, res);
}

/** environment_protection (P13, 2026-11-30). "List environments" (docs.github.com/rest/deployments/environments, API
 *  version 2026-03-10, read 2026-11-30): total_count and environments[], each with protection_rules[] (a wait_timer, a
 *  reviewers list, or a custom rule) and deployment_branch_policy (null, or protected_branches / custom_branch_policies).
 *  A private or internal repository needs GitHub Pro, Team or Enterprise for environments. Every production-like
 *  environment (PRODUCTION_ENV, by name) must carry a protection rule or a branch policy, and at least one other
 *  environment must exist, where a change is tried before it reaches production. */
async function environments(api: RestApi, rp: string, res: string, out: Emitter<C>): Promise<void> {
  const c = "environment_protection";
  const r = await api.get(`${rp}/environments?per_page=100`);
  if (r.status === 404) return out.add(c, "skipped", `deployment environments not available: ${why(r)} (a private repository needs GitHub Pro, Team or Enterprise for environments)`, res);
  if (!ok(r) || !isObj(r.body)) return out.skip(c, r, "deployment environments", res);
  const envs = arr(r.body.environments).filter(isObj);
  if (!envs.length) return out.add(c, "skipped", "the repository has no deployment environment, so nothing deploys through one", res);
  const prod = envs.filter((e) => PRODUCTION_ENV.test(String(e.name ?? "")));
  const other = envs.length - prod.length;
  if (!prod.length) return out.add(c, "skipped", `${envs.length} environment(s), none named like production (${PRODUCTION_ENV.source}); not judged`, res);
  const guarded = (e: Obj) => arr(e.protection_rules).length > 0 || isObj(e.deployment_branch_policy);
  const unguarded = prod.filter((e) => !guarded(e)).map((e) => JSON.stringify(String(e.name)));
  const rules = (e: Obj) => arr(e.protection_rules).filter(isObj).map((p) => str(p.type) ?? "?").join("+") || (isObj(e.deployment_branch_policy) ? "branch policy" : "none");
  const running = prod.some((e) => RUNNING_ENV.test(String(e.name ?? "")));
  out.add(c, unguarded.length || (running && !other) ? "fail" : "pass",
    `${prod.length} production-like environment(s) (${prod.slice(0, 5).map((e) => `${JSON.stringify(String(e.name))}: ${rules(e)}`).join("; ")}), ${unguarded.length} without a protection rule or branch policy${unguarded.length ? ` (${unguarded.slice(0, 5).join(", ")})` : ""}; ${other} other environment(s); `
    + `every production-like environment protected required${running ? ", and, for a running production system, at least one separate environment" : " (publishing only, so no separate environment is required)"}`, res);
}

/** Why code scanning cannot run on a private repository (GitHub's 403 text), or undefined when it can or the answer is
 *  anything else. Read with the same GET the code_scanning_enabled check makes. */
async function codeScanningUnavailable(api: RestApi, rp: string): Promise<string | undefined> {
  const r = await api.get(`${rp}/code-scanning/analyses?per_page=1`);
  return r.status === 403 && /not enabled|advanced security|code security/i.test(why(r)) ? `HTTP 403: ${why(r)}` : undefined;
}

/** First of `files` under `base` (a /repos/{o}/{r} path): the path found, "absent" when every one answers 404, or the
 *  refusing answer. */
async function firstFile(api: RestApi, base: string, files: string[]): Promise<string | "absent" | HttpResponse> {
  let refused: HttpResponse | undefined;
  for (const path of files) {
    const r = await api.get(`${base}/contents/${path.split("/").map(enc).join("/")}`);
    if (ok(r)) return path;
    if (r.status !== 404) refused = r;
  }
  return refused ?? "absent";
}

async function securityPolicy(api: RestApi, owner: string, rp: string, res: string, out: Emitter<C>): Promise<void> {
  const own = await firstFile(api, rp, SECURITY_PATHS);
  if (typeof own === "string" && own !== "absent") return out.add("security_policy_present", "pass", `security policy at ${own}`, res);
  const dflt = await firstFile(api, `/repos/${enc(owner)}/.github`, SECURITY_PATHS);
  if (typeof dflt === "string" && dflt !== "absent") return out.add("security_policy_present", "pass", `no policy of its own; the default ${owner}/.github ${dflt} applies`, res);
  const refused = typeof own !== "string" ? own : typeof dflt !== "string" ? dflt : undefined;
  if (refused) return out.skip("security_policy_present", refused, "repository contents", res);
  out.add("security_policy_present", "fail", `no SECURITY.md at ${SECURITY_PATHS.join(", ")}, here or in ${owner}/.github`, res);
}

// dependency_review_gate (P08, 2026-11-28). No rule type is named for dependency review. GitHub's way to
// enforce it ("Enforcing dependency review across an organization", docs.github.com/code-security/how-tos/secure-at-scale/
// configure-organization-security/configure-specific-tools/enforce-dependency-review, read 2026-11-28) is a ruleset's
// "Require workflows to pass before merging": rule type workflows, parameters.workflows[] { path, repository_id, ref?, sha? }
// (docs.github.com/rest/repos/rules, read 2026-11-28). The workflow file is read (GET /repositories/{id}, Metadata; GET
// /repos/{o}/{r}/contents/{path}, Contents) and must use actions/dependency-review-action. A required status check whose
// name says "dependency review" also counts, by name only, and the detail says so. Dependency review runs on public
// repositories, and on private ones with GitHub Code Security or Advanced Security ("About dependency review",
// docs.github.com/code-security/concepts/supply-chain-security/dependency-review, read 2026-11-28).
async function dependencyReview(api: RestApi, p: Protection, branch: string, out: Emitter<C>, res: string, views: string): Promise<void> {
  const flows = ruleOf(p.rules, "workflows").flatMap((x) => arr(params(x).workflows).filter(isObj));
  const seen: string[] = [];
  let refused: HttpResponse | undefined;
  for (const w of flows.slice(0, 10)) {
    const repo = await api.get(`/repositories/${enc(String(w.repository_id ?? ""))}`);
    const full = ok(repo) && isObj(repo.body) ? str(repo.body.full_name) : undefined;
    if (!full) { refused = repo; continue; }
    const ref = str(w.sha) ?? str(w.ref);
    const path = String(w.path ?? "");
    const f = await api.get(`/repos/${full.split("/").map(enc).join("/")}/contents/${path.split("/").map(enc).join("/")}${ref ? `?ref=${enc(ref)}` : ""}`);
    const body = ok(f) && isObj(f.body) && typeof f.body.content === "string" ? Buffer.from(f.body.content, "base64").toString("utf8") : undefined;
    if (body === undefined) { refused = f; continue; }
    if (body.includes(DEPENDENCY_REVIEW_ACTION)) seen.push(`${full}/${path}`);
  }
  if (seen.length) return out.add("dependency_review_gate", "pass", `required workflow(s) on ${branch} run ${DEPENDENCY_REVIEW_ACTION}: ${seen.slice(0, 5).join(", ")}`, res);
  const named = /dependency[-_ ]?review/i;
  const contexts = [
    ...ruleOf(p.rules, "required_status_checks").flatMap((x) => arr(params(x).required_status_checks).filter(isObj).map((c) => String(c.context ?? ""))),
    ...(p.classic && isObj(p.classic.required_status_checks)
      ? [...arr(p.classic.required_status_checks.contexts).map(String), ...arr(p.classic.required_status_checks.checks).filter(isObj).map((c) => String(c.context ?? ""))] : []),
  ].filter((c) => named.test(c));
  if (contexts.length) return out.add("dependency_review_gate", "pass", `required status check(s) named for dependency review on ${branch}: ${[...new Set(contexts)].slice(0, 5).join(", ")} (judged by name only)`, res);
  if (refused) return out.skip("dependency_review_gate", refused, "a required workflow's file", res);
  const verdict: Outcome = p.classic !== undefined && p.rules !== undefined ? "fail" : "skipped";
  out.add("dependency_review_gate", verdict, `${flows.length} required workflow(s), none using ${DEPENDENCY_REVIEW_ACTION}, and no required status check named for dependency review on ${branch}; one required; ${views}`, res);
}

export async function githubChecks(api: RestApi, o: GithubOptions, now: Date, warn: (s: string) => void = () => {}, opts: SourceContext["opts"] = {}): Promise<Result[]> {
  const out = new Emitter<C>("github", `github org ${o.org}`);
  await orgChecks(api, o, out, { opts, now });
  let repos = o.repos.map((r) => (r.includes("/") ? r : `${o.org}/${r}`));
  if (!repos.length) {
    const r = await list(api, `/orgs/${enc(o.org)}/repos?type=all&per_page=100`, Math.ceil(o.maxRepos / 100) + 1);
    if ("error" in r) {
      for (const c of REPO_CHECKS) out.skip(c, r.error, "the organization's repositories", `repo ${o.org}/(list)`);
      if (!o.also?.length) return out.results;
    }
    const live = "error" in r ? [] : r.items.filter(isObj).filter((x) => x.archived !== true && x.disabled !== true).map((x) => String(x.full_name));
    if (live.length > o.maxRepos) warn(`github: ${live.length} repositories; checking the first ${o.maxRepos} (--github-max-repos, or name them with --github-repo)`);
    repos = live.slice(0, o.maxRepos);
    if (!repos.length && !("error" in r)) for (const c of REPO_CHECKS) out.add(c, "skipped", "the organization has no active repository the token can see", `repo ${o.org}/(none)`);
  }
  // Repositories of another owner, checked in addition to the organization's (--github-also-repo owner/name).
  for (const extra of o.also ?? []) if (extra.includes("/") && !repos.includes(extra)) repos.push(extra);
  for (const full of repos) await repoChecks(api, full, o, now, out);
  return out.results;
}

const listOpt = optList;

export const github: Source = {
  name: "github",
  options: {
    "github-org": { type: "string", help: "GitHub organization to check (required for this source)" },
    "github-repo": { type: "string", multiple: true, help: "repository name or owner/name; default: every active repository of the organization" },
    "github-also-repo": { type: "string", multiple: true, help: "owner/name of a repository outside the organization, checked as well; its token comes from GITHUB_TOKEN_<OWNER> when set" },
    "github-max-repos": { type: "string", help: `repositories checked when none is named (default ${DEFAULTS.maxRepos})` },
    "github-max-owners": { type: "string", help: `organization owners allowed (default ${DEFAULTS.maxOwners})` },
    "github-max-outside-collaborators": { type: "string", help: `outside collaborators allowed (default ${DEFAULTS.maxOutsideCollaborators})` },
    "github-alert-days": { type: "string", help: `days an open critical or high Dependabot alert may stay open (default ${DEFAULTS.alertDays})` },
  },
  emits: [...[...ORG_CHECKS, ...REPO_CHECKS].map((c) => `github.${c}`), ACCOUNTS_CHECK],
  describe(opts) {
    const org = typeof opts["github-org"] === "string" ? opts["github-org"] : "(no --github-org)";
    const r = listOpt(opts["github-repo"]);
    const also = listOpt(opts["github-also-repo"]);
    return `organization ${org} / ${r.length ? `repos ${r.join(",")}` : "every active repository"}${also.length ? ` + ${also.join(",")}` : ""}`;
  },
  async run(ctx: SourceContext) {
    const org = typeof ctx.opts["github-org"] === "string" ? ctx.opts["github-org"] : "";
    const given = ctx.clients.github as RestApi | null | undefined;
    const built = given !== undefined ? given : githubFromEnv(ctx.env);
    if (!org || !built || typeof built === "string") {
      const out = new Emitter<C>("github", `github org ${org || "(none)"}`);
      const reason = !org ? "--github-org is not given" : typeof built === "string" ? built : "no GitHub client";
      out.skipAll(ORG_CHECKS, reason);
      out.skipAll(REPO_CHECKS, reason, `repo ${org || "(none)"}/(none)`);
      out.results.push(listSkipped(ACCOUNTS_CHECK, out.resource, reason));
      return out.results;
    }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const o: GithubOptions = {
      org, repos: listOpt(ctx.opts["github-repo"]), also: listOpt(ctx.opts["github-also-repo"]),
      maxRepos: intOpt(ctx.opts["github-max-repos"], DEFAULTS.maxRepos),
      maxOwners: intOpt(ctx.opts["github-max-owners"], DEFAULTS.maxOwners),
      maxOutsideCollaborators: intOpt(ctx.opts["github-max-outside-collaborators"], DEFAULTS.maxOutsideCollaborators),
      alertDays: intOpt(ctx.opts["github-alert-days"], DEFAULTS.alertDays),
    };
    return redact(await githubChecks(api, o, ctx.now, ctx.warn, ctx.opts), githubSecrets(ctx.env));
  },
};
