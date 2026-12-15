// Fixtures for the duo source, shared by test/duo.test.ts and the end-to-end run. No trial account exists yet: the shapes
// come from Duo's Admin API page (duo.com/docs/adminapi, "Last updated: December 10th, 2026"), read 2026-12-14.
import { duo } from "../../../src/sources/duo.ts";
import { res, type Contract, type Routes } from "../../rest_fakes.ts";

export const HOST = "api-1a2b3c4d.duosecurity.com";
export const ok = (response: unknown, next?: number) => res(200, { stat: "OK", response, ...(next !== undefined ? { metadata: { next_offset: next } } : {}) });
export const policy = (key: string, global: boolean, sections: Record<string, unknown>) => ({ policy_key: key, policy_name: global ? "Global Policy" : key, is_global_policy: global, sections });
export const GLOBAL = policy("POGLOBAL", true, { new_user: { new_user_behavior: "enroll" }, authentication_policy: { user_auth_behavior: "enforce" }, trusted_endpoints: { trusted_endpoint_checking: "require-trusted" } });
export const user = (status: string, is_enrolled: boolean | undefined = true) => ({ user_id: `DU${status}${String(is_enrolled)}`, username: "never-sent", status, is_enrolled });
export const P = { pol: "/admin/v2/policies?limit=100&offset=0", users: "/admin/v1/users?limit=300&offset=0", groups: "/admin/v1/groups?limit=100&offset=0", admins: "/admin/v1/admins?limit=500&offset=0" };

export const strong = (): Routes => ({
  [P.pol]: ok([GLOBAL, policy("POCUSTOM", false, {})]),
  [P.users]: ok([user("active"), user("disabled", false)], 2),
  "/admin/v1/users?limit=300&offset=2": ok([user("locked out", false)]),
  [P.groups]: ok([{ group_id: "DG1", name: "Staff", status: "Active" }]),
  [P.admins]: ok([{ admin_id: "DE1", role_id: "owner", role: "Owner", status: "Active" }, { admin_id: "DE2", role_id: "help_desk", status: "Active" }, { admin_id: "DE3", role_id: "owner", status: "Disabled" }]),
});

export const C: Contract = {
  source: duo, clientKey: "duo", base: `https://${HOST}`, prefix: "duo", strong,
  opts: { "duo-require-trusted-endpoints": true }, env: { DUO_IKEY: "DIWJ8X6AEYOR5OMC6TQ1", DUO_SKEY: "Zh5eGmUq9zpfQnyUIu5OL9iWoMMv5ZNmk3zLJ4Ep", DUO_API_HOST: HOST },
  rateLimited: { path: P.groups, check: "no_bypass_users" },
  fails: {
    new_users_must_enroll: { [P.pol]: ok([GLOBAL, policy("POOPEN", false, { new_user: { new_user_behavior: "no-mfa" } })]) },
    mfa_not_bypassed_by_policy: { [P.pol]: ok([GLOBAL, policy("POSKIP", false, { authentication_policy: { user_auth_behavior: "bypass" } })]) },
    trusted_endpoints_required: { [P.pol]: ok([{ ...GLOBAL, sections: { ...GLOBAL.sections, trusted_endpoints: { trusted_endpoint_checking: "allow-all" } } }]) },
    no_bypass_users: { [P.groups]: ok([{ group_id: "DG2", name: "Contractors", status: "Bypass" }]) },
    active_users_enrolled: { [P.users]: ok([user("active"), user("active", false)]) },
    owners_limited: { [P.admins]: ok([1, 2, 3].map((i) => ({ admin_id: `DE${i}`, role_id: "owner", status: "Active" }))) },
  },
};
