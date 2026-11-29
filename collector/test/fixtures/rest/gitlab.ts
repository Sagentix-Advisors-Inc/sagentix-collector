// Fixtures for the gitlab source, shared by test/gitlab.test.ts and the end-to-end run (test/e2e.test.ts). Written by
// hand from the response examples in GitLab's groups, protected branches and merge request approvals API pages (read
// 2026-11-26).
import { gitlab } from "../../../src/sources/gitlab.ts";
import { res, type Contract, type Routes } from "../../rest_fakes.ts";

export const GITLAB_API = "https://gitlab.com/api/v4";
export const ok = (b: unknown, h: Record<string, string> = {}) => res(200, b, h);
export const GROUP = "/groups/acme?with_projects=false";
export const PROJECTS1 = "/groups/acme/projects?include_subgroups=true&archived=false&per_page=100";
export const PROJECTS2 = "/groups/acme/projects?include_subgroups=true&archived=false&per_page=100&page=2";
export const P = "/projects/11";

export const GROUP_BODY = { id: 4, full_path: "acme", require_two_factor_authentication: true, two_factor_grace_period: 48 };
export const maintainersOnly = { access_level: 40, access_level_description: "Maintainers", user_id: null, group_id: null };
export const rule = (name: string, over: Record<string, unknown> = {}) => ({
  id: 1, name, push_access_levels: [maintainersOnly], merge_access_levels: [{ access_level: 30, access_level_description: "Developers + Maintainers" }],
  allow_force_push: false, code_owner_approval_required: false, ...over,
});
export const APPROVALS = { approvers: [], approver_groups: [], reset_approvals_on_push: true, selective_code_owner_removals: false,
  disable_overriding_approvers_per_merge_request: true, merge_requests_author_approval: false, merge_requests_disable_committers_approval: true,
  require_reauthentication_to_approve: false };
export const approvalRule = (over: Record<string, unknown> = {}) => ({ id: 1, name: "All Members", rule_type: "any_approver", approvals_required: 1,
  applies_to_all_protected_branches: false, protected_branches: [], ...over });

export function projectRoutes(id: number, branch: string): Routes {
  const p = `/projects/${id}`;
  return {
    [`${p}/protected_branches?per_page=100`]: ok([rule(branch), rule("release-*")]),
    [`${p}/approval_rules?per_page=100`]: ok([approvalRule(), approvalRule({ id: 2, name: "Security", rule_type: "report_approver", approvals_required: 0 })]),
    [`${p}/approvals`]: ok(APPROVALS),
  };
}

export function strong(): Routes {
  return {
    [GROUP]: ok(GROUP_BODY),
    [PROJECTS1]: ok([{ id: 11, path_with_namespace: "acme/api", default_branch: "main", archived: false }],
      { link: `<${GITLAB_API}${PROJECTS2}>; rel="next", <${GITLAB_API}${PROJECTS2}>; rel="last"` }),
    [PROJECTS2]: ok([{ id: 12, path_with_namespace: "acme/infra/web", default_branch: "trunk", archived: false },
      { id: 13, path_with_namespace: "acme/old", default_branch: "main", archived: true }]),
    ...projectRoutes(11, "main"),
    ...projectRoutes(12, "trunk"),
  };
}

export const C: Contract = {
  source: gitlab, clientKey: "gitlab", base: GITLAB_API, prefix: "gitlab", strong,
  opts: { "gitlab-group": "acme" }, env: { GITLAB_TOKEN: "glpat-x" },
  rateLimited: { path: `${P}/approvals`, check: "mr_author_approval_blocked" },
  fails: {
    group_requires_2fa: { [GROUP]: ok({ ...GROUP_BODY, require_two_factor_authentication: false }) },
    default_branch_protected: { [`${P}/protected_branches?per_page=100`]: ok([rule("main", { push_access_levels: [{ access_level: 30, access_level_description: "Developers + Maintainers" }] })]) },
    default_branch_no_force_push: { [`${P}/protected_branches?per_page=100`]: ok([rule("main"), rule("ma*", { allow_force_push: true })]) },
    mr_approvals_required: { [`${P}/approval_rules?per_page=100`]: ok([approvalRule({ approvals_required: 0 })]) },
    mr_author_approval_blocked: { [`${P}/approvals`]: ok({ ...APPROVALS, merge_requests_author_approval: true }) },
    mr_approvals_reset_on_push: { [`${P}/approvals`]: ok({ ...APPROVALS, reset_approvals_on_push: false, selective_code_owner_removals: true }) },
  },
};
