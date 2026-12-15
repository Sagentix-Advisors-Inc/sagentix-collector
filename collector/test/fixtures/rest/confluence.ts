// Fixtures for the confluence source, shared by test/confluence.test.ts and the end-to-end run. No test site exists: written
// from the response schemas in Atlassian's Confluence OpenAPI files, v2 and v1 (read 2026-12-14).
import { confluence } from "../../../src/sources/confluence.ts";
import { res, type Contract, type Routes } from "../../rest_fakes.ts";

export const BASE = "https://acme.atlassian.net";
export const ok = (b: unknown) => res(200, b);
export const v2 = (results: unknown[], next?: string) => ok({ results, _links: next ? { next, base: `${BASE}/wiki` } : { base: `${BASE}/wiki` } });
export const v1 = (results: unknown[]) => ok({ results, start: 0, limit: 200, size: results.length, _links: {} });
export const space = (id: string, key: string, type = "global") => ({ id, key, name: "never sent", type, status: "current" });
export const grant = (principalType: string, principalId: string, roleId = "viewer") => ({ principal: { principalType, principalId }, roleId });
export const ROLES = [{ id: "admin", type: "SYSTEM", name: "Admin", spacePermissions: ["p1"] }, { id: "viewer", type: "SYSTEM", name: "Viewer", spacePermissions: [] }];
export const S = "/wiki/api/v2/spaces", G = "/wiki/rest/api/group";
export const SPACES = `${S}?status=current&limit=250`, LABELLED = `${S}?status=current&labels=confidential&limit=250`;
export const A1 = `${S}/1/role-assignments`, A2 = `${S}/2/role-assignments`, PAGES = `${S}/3/pages`;
export const state = (id: string) => `/wiki/api/v2/pages/${id}/restriction-state`;

export const strong = (): Routes => ({
  [`${G}?accessType=admin&start=0&limit=200`]: v1([{ type: "group", name: "confluence-admins-acme", id: "g-adm" }]),
  [`${G}?accessType=site-admin&start=0&limit=200`]: v1([{ type: "group", name: "org-admins", id: "g-org" }]),
  [`${G}/g-adm/membersByGroupId`]: v1([{ type: "known", accountId: "a1", accountType: "atlassian", displayName: "Never Sent" }, { accountId: "bot", accountType: "app" }]),
  [`${G}/g-org/membersByGroupId`]: v1([{ accountId: "a1", accountType: "atlassian" }, { accountId: "a2", accountType: "atlassian" }]),
  [`${G}?start=0&limit=200`]: v1([{ id: "g-all", name: "confluence-users-acme" }, { id: "g-fin", name: "finance" }]),
  [SPACES]: v2([space("1", "ENG"), space("9", "~person", "personal")], "/wiki/api/v2/spaces?limit=250&cursor=c2"),
  [`${SPACES}&cursor=c2`]: v2([space("2", "FIN"), space("3", "HR")]),
  [LABELLED]: v2([space("2", "FIN")]),
  "/wiki/api/v2/space-role-mode": ok({ mode: "ROLES" }),
  "/wiki/api/v2/space-roles": v2(ROLES),
  [A1]: v2([grant("GROUP", "g-all"), grant("USER", "a1", "admin"), grant("ACCESS_CLASS", "all-product-admins", "admin")]),
  [A2]: v2([grant("GROUP", "g-fin", "admin")]),
  [`${S}/3/role-assignments`]: v2([grant("GROUP", "g-fin", "admin")]),
  [PAGES]: v2([{ id: "31", parentId: null }, { id: "32", parentId: "31", parentType: "page" }, { id: "33", parentId: "32", parentType: "page" }]),
  [state("31")]: ok({ state: "VIEW_RESTRICTED" }),
});

export const C: Contract = {
  source: confluence, clientKey: "confluence", base: BASE, prefix: "confluence", strong,
  opts: { "confluence-restricted-space": "HR" }, env: { CONFLUENCE_BASE_URL: BASE, CONFLUENCE_EMAIL: "collector@acme.example", CONFLUENCE_API_TOKEN: "ATATT-x" },
  rateLimited: { path: A1, check: "space_no_anonymous_access" },
  fails: {
    space_no_anonymous_access: { [A1]: v2([grant("ACCESS_CLASS", "anonymous-users")]) },
    space_admin_not_everyone: { [A1]: v2([grant("GROUP", "g-all", "admin")]) },
    confidential_space_limited: { [A2]: v2([grant("ACCESS_CLASS", "all-licensed-users")]) },
    restricted_space_pages: { [state("31")]: ok({ state: "EDIT_RESTRICTED" }), [state("32")]: ok({ state: "OPEN" }), [state("33")]: ok({ state: "OPEN" }) },
    admins_limited: { [`${G}/g-org/membersByGroupId`]: v1(Array.from({ length: 8 }, (_, i) => ({ accountId: `b${i}`, accountType: "atlassian" }))) },
  },
};
