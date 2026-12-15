// GitLab group and its projects over the REST API v4 (GET only), with a token that carries the single scope read_api in
// GITLAB_TOKEN: a personal access token of a group member, or a group access token. GitLab.com by default; a
// self-managed instance with --gitlab-url (2026-11-26, W4-06).
//
// From GitLab's documentation (all read 2026-11-26; the pages show version history up to GitLab 19.7, no updated date):
//   Token and header. read_api "Grants read access to the API for the token's scope", for personal, group and project
//     tokens; "most endpoints accept the read_api scope only for GET and HEAD requests". The token goes in the
//     PRIVATE-TOKEN header ("recommended"). A token too narrow gets 403 insufficient_scope.
//     https://docs.gitlab.com/user/profile/personal_access_tokens/, https://docs.gitlab.com/security/tokens/access_token_scopes/,
//     https://docs.gitlab.com/api/rest/authentication/, https://docs.gitlab.com/user/group/settings/group_access_tokens/
//     (a group token needs Premium or Ultimate on GitLab.com; an Owner makes it and picks its role).
//   GET /groups/:id                                    require_two_factor_authentication ("the group's own setting") and
//     two_factor_grace_period (hours). https://docs.gitlab.com/api/groups/
//   GET /groups/:id/projects?include_subgroups=true&archived=false&per_page=100
//     -> [ { id, path_with_namespace, default_branch, archived } ]. https://docs.gitlab.com/api/groups/
//   GET /projects/:id                                  a project named with --gitlab-project (full path, URL-encoded).
//   GET /projects/:id/protected_branches?per_page=100  -> [ { name (may hold a * wildcard), push_access_levels,
//     merge_access_levels: [ { access_level, user_id, group_id, deploy_key_id } ], allow_force_push,
//     code_owner_approval_required } ]. Access levels: 0 no access, 30 Developer, 40 Maintainer, 60 Administrator.
//     https://docs.gitlab.com/api/protected_branches/
//   GET /projects/:id/approvals                        reset_approvals_on_push, selective_code_owner_removals,
//     merge_requests_author_approval, merge_requests_disable_committers_approval, disable_overriding_approvers_per_merge_request.
//   GET /projects/:id/approval_rules?per_page=100      -> [ { name, rule_type (any_approver, regular, report_approver),
//     approvals_required, applies_to_all_protected_branches, protected_branches: [ { name } ] } ].
//     Both approval endpoints are "Tier: Premium, Ultimate"; what a Free instance answers is not documented, so a refusal
//     there is a skip that names the tier, never a fail. https://docs.gitlab.com/api/merge_request_approvals/
//   Pages: the Link header (rel="next"), per_page at most 100. https://docs.gitlab.com/api/rest/
//   Rate: 429 with Retry-After in seconds ("Wait for the duration given in the Retry-After header before you retry");
//     GitLab.com allows 2,000 authenticated API requests a minute per user. https://docs.gitlab.com/user/gitlab_com/rate_limits/
// No minimum role for these GETs is stated on the pages above [Unverified]: a 403 is reported with the read_api scope
// and a member's role as the fix, and the doctor makes the same calls first.
//
// Personal data: none. Protected-branch entries name users and groups by numeric id; no id reaches a result.

import type { Result, Source, SourceContext } from "../types.ts";
import {
  Emitter, enc, fetchRest, getAll, intOpt, isObj, linkNext, ok, optList, optStr, realSleep, redact, str, why, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const GITLAB_ENV = { token: "GITLAB_TOKEN" } as const;
export const GITLAB_DEFAULT_URL = "https://gitlab.com";
export const DEFAULTS = { maxProjects: 200, minApprovals: 1, max2faGraceHours: 48 };
/** GitLab's access levels (protected_branches API, "Valid access levels"). */
export const LEVEL = { none: 0, developer: 30, maintainer: 40, admin: 60 } as const;

export const GROUP_CHECKS = ["group_requires_2fa"] as const;
export const PROJECT_CHECKS = [
  "default_branch_protected", "default_branch_no_force_push", "mr_approvals_required", "mr_author_approval_blocked", "mr_approvals_reset_on_push",
] as const;
type C = (typeof GROUP_CHECKS)[number] | (typeof PROJECT_CHECKS)[number];

const arrayBody = (b: unknown) => (Array.isArray(b) ? b : undefined);
const list = (api: RestApi, path: string, maxPages = 20) => getAll(api, path, arrayBody, (r) => linkNext(r.headers), maxPages);

/** The instance URL: https only (the token travels in a header), no query or fragment, no trailing slash. */
export function gitlabUrl(v: unknown): string | undefined {
  const raw = optStr(v) ?? GITLAB_DEFAULT_URL;
  let u: URL;
  try { u = new URL(raw); } catch { return undefined; }
  if (u.protocol !== "https:" || u.username || u.password || u.search || u.hash) return undefined;
  return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
}

export function gitlabFromEnv(env: NodeJS.ProcessEnv, url: unknown, fetchFn: typeof fetch = fetch): RestApi | string {
  const base = gitlabUrl(url);
  if (!base) return "--gitlab-url must be an https URL such as https://gitlab.example.com";
  const token = env[GITLAB_ENV.token];
  if (!token) return `${GITLAB_ENV.token} is not set`;
  return fetchRest({ base: `${base}/api/v4`, fetchFn, headers: async () => ({ "private-token": token }) });
}

/** GitLab's wildcard: * matches any run of characters, everything else is literal. */
export function branchMatches(rule: string, branch: string): boolean {
  if (!rule.includes("*")) return rule === branch;
  const re = new RegExp(`^${rule.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`);
  return re.test(branch);
}

export interface GitlabOptions { group: string; projects: string[]; maxProjects: number; minApprovals: number; max2faGraceHours: number }

async function groupChecks(api: RestApi, o: GitlabOptions, out: Emitter<C>): Promise<HttpResponse> {
  const g = await api.get(`/groups/${enc(o.group)}?with_projects=false`);
  const b = ok(g) && isObj(g.body) ? g.body : undefined;
  const req = b?.require_two_factor_authentication;
  // A subgroup's require_two_factor_authentication is "the group's own setting"; an ancestor's enforcement shows as
  // require_two_factor_authentication_from_ancestor (GitLab 19.6), and "2FA enforcement applies to both direct and
  // inherited members" (docs.gitlab.com/api/groups/ and docs.gitlab.com/security/two_factor_authentication/, read
  // 2026-12-15). Before P09's review a subgroup under an enforcing parent failed.
  const fromAncestor = b?.require_two_factor_authentication_from_ancestor === true;
  if (!b) out.skip("group_requires_2fa", g, "group");
  else if (req !== true && fromAncestor) out.add("group_requires_2fa", "pass",
    `require_two_factor_authentication_from_ancestor is true: a parent group enforces two-factor authentication for this group's members; the grace period is the parent's and is not read here`);
  else if (typeof req !== "boolean") out.add("group_requires_2fa", "skipped", "require_two_factor_authentication is not shown for this group to this token");
  else {
    const grace = Number(b.two_factor_grace_period);
    const longGrace = req && Number.isFinite(grace) && grace > o.max2faGraceHours;
    out.add("group_requires_2fa", req && !longGrace ? "pass" : "fail",
      `require_two_factor_authentication is ${req}, two_factor_grace_period ${Number.isFinite(grace) ? `${grace} h` : "not shown"}; true required, with a grace period of at most ${o.max2faGraceHours} h (--gitlab-max-2fa-grace-hours)`);
  }
  return g;
}

/** A push or merge entry that lets every Developer in (a role level of 30, not a named user, group or deploy key). */
const developerLevel = (e: unknown) => isObj(e) && Number(e.access_level) === LEVEL.developer && e.user_id == null && e.group_id == null && e.deploy_key_id == null;

/** Do the approval rules apply to the branch? GitLab: a rule with no protected branch applies to every branch. */
function ruleApplies(r: Obj, branch: string): boolean {
  if (r.applies_to_all_protected_branches === true) return true;
  const pbs = Array.isArray(r.protected_branches) ? r.protected_branches.filter(isObj) : [];
  return !pbs.length || pbs.some((p) => typeof p.name === "string" && branchMatches(p.name, branch));
}

async function projectChecks(api: RestApi, p: Obj, o: GitlabOptions, out: Emitter<C>): Promise<void> {
  const path = str(p.path_with_namespace) ?? String(p.id ?? "?");
  const res = `gitlab project ${path}`;
  const branch = str(p.default_branch);
  if (!branch) { out.skipAll(PROJECT_CHECKS, "the project has no default branch (an empty repository)", res); return; }
  const pid = enc(String(p.id ?? path));
  const branchRes = `${res} branch ${branch}`;

  // Protected branches: every rule whose name or wildcard matches the default branch. When several match, the most
  // permissive one decides, so each matching rule must hold.
  const pb = await list(api, `/projects/${pid}/protected_branches?per_page=100`);
  if ("error" in pb) {
    out.skip("default_branch_protected", pb.error, "protected branches", branchRes);
    out.skip("default_branch_no_force_push", pb.error, "protected branches", branchRes);
  } else {
    const rules = pb.items.filter(isObj).filter((r) => typeof r.name === "string" && branchMatches(r.name, branch));
    const names = rules.map((r) => JSON.stringify(r.name)).join(", ");
    if (!rules.length) {
      out.add("default_branch_protected", "fail", `${branch} matches none of ${pb.items.length} protected branch rule(s): anyone with the Developer role can push to it`, branchRes);
      out.add("default_branch_no_force_push", "fail", `${branch} is not protected, so force pushes are not blocked`, branchRes);
    } else {
      const devPush = rules.filter((r) => Array.isArray(r.push_access_levels) && r.push_access_levels.some(developerLevel));
      out.add("default_branch_protected", devPush.length ? "fail" : "pass",
        `${rules.length} rule(s) protect ${branch} (${names}); ${devPush.length ? `${devPush.length} allow every Developer to push directly` : "direct pushes limited to Maintainers, named users, groups or deploy keys"}; changes must arrive by merge request`, branchRes);
      const force = rules.filter((r) => r.allow_force_push === true);
      out.add("default_branch_no_force_push", force.length ? "fail" : "pass",
        `allow_force_push is ${force.length ? `true on ${force.map((r) => JSON.stringify(r.name)).join(", ")}` : "false on every matching rule"}; false required`, branchRes);
    }
  }

  // Merge request approval rules (Premium, Ultimate).
  const premium = "GitLab serves merge request approval settings on Premium and Ultimate only";
  const ar = await list(api, `/projects/${pid}/approval_rules?per_page=100`);
  if ("error" in ar) out.add("mr_approvals_required", "skipped", `approval rules not readable: ${why(ar.error)}; ${premium}`, branchRes,
    { method: "config-read", apiError: { status: ar.error.status, message: why(ar.error) } });
  else {
    const applies = ar.items.filter(isObj).filter((r) => r.rule_type !== "report_approver" && ruleApplies(r, branch));
    const most = applies.reduce((m, r) => Math.max(m, Number(r.approvals_required) || 0), 0);
    out.add("mr_approvals_required", most >= o.minApprovals ? "pass" : "fail",
      `${applies.length} approval rule(s) apply to ${branch}, requiring at most ${most} approval(s); at least ${o.minApprovals} required (--gitlab-min-approvals)`, branchRes);
  }

  const ap = await api.get(`/projects/${pid}/approvals`);
  if (!ok(ap) || !isObj(ap.body)) {
    for (const c of ["mr_author_approval_blocked", "mr_approvals_reset_on_push"] as const) out.add(c, "skipped", `approval settings not readable: ${why(ap)}; ${premium}`, res,
      { method: "config-read", apiError: { status: ap.status, message: why(ap) } });
    return;
  }
  const a = ap.body;
  if (typeof a.merge_requests_author_approval !== "boolean") out.add("mr_author_approval_blocked", "skipped", "merge_requests_author_approval is not shown", res);
  else out.add("mr_author_approval_blocked", a.merge_requests_author_approval ? "fail" : "pass",
    `merge_requests_author_approval is ${a.merge_requests_author_approval}, merge_requests_disable_committers_approval ${JSON.stringify(a.merge_requests_disable_committers_approval ?? null)}; false required, so an author cannot approve their own merge request`, res);
  if (typeof a.reset_approvals_on_push !== "boolean") out.add("mr_approvals_reset_on_push", "skipped", "reset_approvals_on_push is not shown", res);
  else out.add("mr_approvals_reset_on_push", a.reset_approvals_on_push ? "pass" : "fail",
    `reset_approvals_on_push is ${a.reset_approvals_on_push}, selective_code_owner_removals ${JSON.stringify(a.selective_code_owner_removals ?? null)}; true required, so a new commit needs a new approval`, res);
}

export async function gitlabChecks(api: RestApi, o: GitlabOptions, warn: (s: string) => void = () => {}): Promise<Result[]> {
  const out = new Emitter<C>("gitlab", `gitlab group ${o.group}`);
  await groupChecks(api, o, out);
  const projects: Obj[] = [];
  if (o.projects.length) {
    for (const name of o.projects) {
      const full = name.includes("/") ? name : `${o.group}/${name}`;
      const r = await api.get(`/projects/${enc(full)}`);
      if (ok(r) && isObj(r.body)) projects.push(r.body);
      else for (const c of PROJECT_CHECKS) out.skip(c, r, "project", `gitlab project ${full}`);
    }
  } else {
    const l = await list(api, `/groups/${enc(o.group)}/projects?include_subgroups=true&archived=false&per_page=100`, Math.ceil(o.maxProjects / 100) + 1);
    if ("error" in l) { for (const c of PROJECT_CHECKS) out.skip(c, l.error, "the group's projects", `gitlab project ${o.group}/(list)`); return out.results; }
    const live = l.items.filter(isObj).filter((p) => p.archived !== true);
    if (live.length > o.maxProjects) warn(`gitlab: ${live.length} projects; checking the first ${o.maxProjects} (--gitlab-max-projects, or name them with --gitlab-project)`);
    projects.push(...live.slice(0, o.maxProjects));
    if (!projects.length) out.skipAll(PROJECT_CHECKS, "the group has no active project the token can see", `gitlab project ${o.group}/(none)`);
  }
  for (const p of projects) await projectChecks(api, p, o, out);
  return out.results;
}

export const gitlab: Source = {
  name: "gitlab",
  options: {
    "gitlab-group": { type: "string", help: "GitLab group to check, by id or full path (required for this source)" },
    "gitlab-url": { type: "string", help: `the GitLab instance, https (default ${GITLAB_DEFAULT_URL})` },
    "gitlab-project": { type: "string", multiple: true, help: "project path (group/name, or a name inside the group); default: every active project of the group and its subgroups" },
    "gitlab-max-projects": { type: "string", help: `projects checked when none is named (default ${DEFAULTS.maxProjects})` },
    "gitlab-min-approvals": { type: "string", help: `approvals a merge request into the default branch needs (default ${DEFAULTS.minApprovals})` },
    "gitlab-max-2fa-grace-hours": { type: "string", help: `hours a member may go without 2FA after it is required (default ${DEFAULTS.max2faGraceHours})` },
  },
  emits: [...GROUP_CHECKS, ...PROJECT_CHECKS].map((c) => `gitlab.${c}`),
  describe(opts) {
    const group = optStr(opts["gitlab-group"]) ?? "(no --gitlab-group)";
    const p = optList(opts["gitlab-project"]);
    return `group ${group} on ${gitlabUrl(opts["gitlab-url"]) ?? "(invalid --gitlab-url)"} / ${p.length ? `projects ${p.join(",")}` : "every active project"} (REST v4, read_api)`;
  },
  validate(opts) {
    return gitlabUrl(opts["gitlab-url"]) ? undefined : "--gitlab-url must be an https URL such as https://gitlab.example.com";
  },
  async run(ctx: SourceContext) {
    const group = optStr(ctx.opts["gitlab-group"]) ?? "";
    const given = ctx.clients.gitlab as RestApi | null | undefined;
    const built = given !== undefined ? given : gitlabFromEnv(ctx.env, ctx.opts["gitlab-url"]);
    if (!group || !built || typeof built === "string") {
      const out = new Emitter<C>("gitlab", `gitlab group ${group || "(none)"}`);
      const reason = !group ? "--gitlab-group is not given" : typeof built === "string" ? built : "no GitLab client";
      out.skipAll(GROUP_CHECKS, reason);
      out.skipAll(PROJECT_CHECKS, reason, `gitlab project ${group || "(none)"}/(none)`);
      return out.results;
    }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const o: GitlabOptions = {
      group, projects: optList(ctx.opts["gitlab-project"]),
      maxProjects: intOpt(ctx.opts["gitlab-max-projects"], DEFAULTS.maxProjects),
      minApprovals: intOpt(ctx.opts["gitlab-min-approvals"], DEFAULTS.minApprovals),
      max2faGraceHours: intOpt(ctx.opts["gitlab-max-2fa-grace-hours"], DEFAULTS.max2faGraceHours),
    };
    return redact(await gitlabChecks(api, o, ctx.warn), [ctx.env[GITLAB_ENV.token]]);
  },
};
