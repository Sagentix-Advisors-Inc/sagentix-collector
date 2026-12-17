// Fixtures for the atlassian source, shared by test/atlassian.test.ts and the end-to-end run. No test organization exists:
// written from the response schemas in Atlassian's OpenAPI files for the Cloud Admin APIs (read 2026-12-14).
import { atlassian, ATLASSIAN_BASE, domainsPath, eventsPath, keysPath, tokensPath, usersV1, usersV2 } from "../../../src/sources/atlassian.ts";
import { daysAgo, res, type Contract, type Routes } from "../../rest_fakes.ts";

export const ORG = "0f3c2a9e-7b1d-4c55-9a0e-1d2c3b4a5f60";
export const ok = (b: unknown) => res(200, b);
export const user = (id: string, over: Record<string, unknown> = {}) => ({ accountId: id, accountType: "atlassian", status: "active", accountStatus: "active", membershipStatus: "active",
  addedToOrg: daysAgo(400), name: "Never Sent", email: `${id}@acme.example`, claimStatus: "managed", platformRoles: [], mfaEnabled: true, ...over });
export const account = (id: string, over: Record<string, unknown> = {}) => ({ account_id: id, account_type: "atlassian", account_status: "active", name: "Never Sent", email: `${id}@acme.example`,
  access_billable: true, last_active: daysAgo(3), product_access: [{ key: "jira-software", name: "Jira", url: "https://acme.atlassian.net", last_active: daysAgo(3) }], ...over });
export const token = (id: string, over: Record<string, unknown> = {}) => ({ id, label: "never sent", status: "ALLOWED", createdAt: daysAgo(100), expiresAt: daysAgo(-200), lastActiveAt: daysAgo(2),
  user: { id: "u1", name: "Never Sent", email: "u1@acme.example" }, scopes: ["read:jira-work"], ...over });

export const strong = (): Routes => ({
  [`${usersV2(ORG)}?limit=100`]: ok({ data: [user("u1", { platformRoles: ["atlassian/org-admin"] })], links: { next: "c2" } }),
  [`${usersV2(ORG)}?cursor=c2`]: ok({ data: [user("u2"), user("x1", { claimStatus: "unmanaged", mfaEnabled: undefined }), user("u9", { status: "deactivated", mfaEnabled: false })], links: {} }),
  [usersV1(ORG)]: (url) => (url.includes("cursor=n2") ? ok({ data: [account("u2", { last_active: undefined, product_access: [{ key: "confluence", last_active: daysAgo(10) }] }), account("u8", { product_access: [], last_active: undefined })], links: {} })
    : ok({ data: [account("u1")], links: { next: `${ATLASSIAN_BASE}${usersV1(ORG)}?cursor=n2` } })),
  [domainsPath(ORG)]: ok({ data: [{ id: "d", type: "domains", attributes: { name: "acme.example", claim: { type: "http", status: "verified" } } }], links: {} }),
  [tokensPath(ORG)]: ok({ data: [token("t1"), token("t2", { status: "BLOCKED", expiresAt: undefined, lastActiveAt: daysAgo(300) })], links: {} }),
  [keysPath(ORG)]: ok({ data: [{ id: "k1", label: "collector", createdAt: daysAgo(10), expiresAt: daysAgo(-300), scopes: ["read:accounts:admin"] }], links: {} }),
  [eventsPath(ORG)]: ok({ data: [{ id: "e1", type: "events", attributes: { time: daysAgo(1), action: "user_added" } }], meta: { page_size: 1 }, links: { next: "x" } }),
});

export const C: Contract = {
  source: atlassian, clientKey: "atlassian", base: ATLASSIAN_BASE, prefix: "atlassian", strong,
  opts: { "atlassian-org": ORG }, env: { ATLASSIAN_ORG_API_KEY: "ATCTT-TOKEN" },
  rateLimited: { path: `${usersV2(ORG)}?limit=100`, check: "org_admins_limited" },
  fails: {
    org_admins_limited: { [`${usersV2(ORG)}?cursor=c2`]: ok({ data: Array.from({ length: 4 }, (_, i) => user(`a${i}`, { platformRoles: ["atlassian/org-admin"] })), links: {} }) },
    managed_accounts_2sv: { [`${usersV2(ORG)}?cursor=c2`]: ok({ data: [user("u2", { mfaEnabled: false })], links: {} }) },
    managed_accounts_dormant: { [usersV1(ORG)]: ok({ data: [account("u1", { last_active: daysAgo(120) })], links: {} }) },
    external_users_not_admin: { [`${usersV2(ORG)}?cursor=c2`]: ok({ data: [user("x1", { claimStatus: "unmanaged", platformRoles: ["atlassian/site-admin"] })], links: {} }) },
    domain_verified: { [domainsPath(ORG)]: ok({ data: [{ attributes: { name: "acme.example", claim: { status: "unverified" } } }], links: {} }) },
    user_tokens_expire: { [tokensPath(ORG)]: ok({ data: [token("t1", { expiresAt: undefined })], links: {} }) },
    user_tokens_unused: { [tokensPath(ORG)]: ok({ data: [token("t1", { lastActiveAt: undefined, createdAt: daysAgo(200) })], links: {} }) },
    org_keys_scoped: { [keysPath(ORG)]: ok({ data: [{ id: "k2", expiresAt: daysAgo(-30), scopes: [] }], links: {} }) },
    audit_events_recorded: { [eventsPath(ORG)]: ok({ data: [], links: {} }) },
  },
};

// The account list (atlassian.accounts, 2026-12-17). Shape from https://dac-static.atlassian.com/cloud/admin/organization/swagger.v3.json
// (schemas MultiDirectoryUser and User), linked from https://developer.atlassian.com/cloud/admin/organization/rest/intro/, read 2026-12-17.
export const dirUser = (id: string, over: Record<string, unknown> = {}) => ({ accountId: id, accountType: "atlassian", status: "active", accountStatus: "active", membershipStatus: "active",
  addedToOrg: daysAgo(400), name: `Person ${id}`, nickname: id, email: `${id}@example.com`, emailVerified: true, claimStatus: "managed", platformRoles: [], mfaEnabled: true, ...over });
export const managedUser = (id: string, over: Record<string, unknown> = {}) => ({ account_id: id, account_type: "atlassian", account_status: "active", name: `Person ${id}`, picture: "https://picture.example.com/p.png",
  email: `${id}@example.com`, access_billable: true, last_active: daysAgo(3), product_access: [{ key: "confluence", name: "Confluence", url: "https://wiki.example.com", last_active: daysAgo(1) }], ...over });
export const accountRoutes = (): Routes => ({
  [`${usersV2(ORG)}?limit=100`]: ok({ data: [dirUser("ann", { platformRoles: ["atlassian/org-admin"] }), dirUser("bob", { status: "suspended", membershipStatus: "suspended" })], links: { next: "p2" } }),
  [`${usersV2(ORG)}?cursor=p2`]: ok({ data: [dirUser("cat", { status: "deactivated", accountStatus: "inactive" }), dirUser("dan", { claimStatus: "unmanaged", status: "not_invited", membershipStatus: "no_membership" })], links: {} }),
  [usersV1(ORG)]: ok({ data: [managedUser("ann"), managedUser("bob", { last_active: undefined, product_access: [] }), managedUser("bot1", { account_type: "app", email: undefined, name: "Deploy bot", last_active: daysAgo(20), product_access: [] }),
    managedUser("cust1", { account_type: "customer", product_access: [] })], links: {} }),
});
