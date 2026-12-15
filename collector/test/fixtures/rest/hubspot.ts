// Fixtures for the hubspot source, shared by test/hubspot.test.ts and the end-to-end run. No developer test account exists
// yet: the shapes come from HubSpot's API reference (developers.hubspot.com, 2026-09 endpoints), read 2026-12-14.
import { AUDIT, hubspot, HUBSPOT_BASE, LOGINS, USERS } from "../../../src/sources/hubspot.ts";
import { daysAgo, res, type Contract, type Routes } from "../../rest_fakes.ts";

export const ok = (b: unknown) => res(200, b);
export const user = (id: string, superAdmin = false) => ({ id, email: "never@sent.example", superAdmin, roleIds: [] });
export const login = (userId: string, days: number, loginSucceeded = true) => ({ id: `l${userId}${days}`, userId, loginAt: daysAgo(days), loginSucceeded, email: "never@sent.example" });

export const strong = (): Routes => ({
  [USERS]: ok({ results: [user("1", true), user("2")], paging: { next: { after: "2" } } }),
  [`${USERS}&after=2`]: ok({ results: [user("3")] }),
  [LOGINS]: ok({ results: [login("1", 2), login("2", 30), login("3", 89), login("3", 100, true)] }),
  [AUDIT]: ok({ results: [{ id: "a1", category: "USER", action: "UPDATE", occurredAt: daysAgo(3) }], paging: { next: { after: "a1" } } }),
});

export const C: Contract = {
  source: hubspot, clientKey: "hubspot", base: HUBSPOT_BASE, prefix: "hubspot", strong,
  env: { HUBSPOT_SERVICE_KEY: "pat-na1-0123456789" },
  rateLimited: { path: USERS, check: "super_admins_limited" },
  fails: {
    super_admins_limited: { [USERS]: ok({ results: [user("1", true), user("2", true), user("3", true), user("4", true)] }) },
    users_not_dormant: { [LOGINS]: ok({ results: [login("1", 2), login("2", 95), login("3", 5, false)] }) },
    audit_log_available: { [AUDIT]: ok({ results: [] }) },
  },
};
