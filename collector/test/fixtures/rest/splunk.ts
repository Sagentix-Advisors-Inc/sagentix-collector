// Fixtures for the splunk source, shared by test/splunk.test.ts and the end-to-end run. No test stack exists: the shapes
// come from Splunk's REST reference (help.splunk.com, entry[] with content), read 2026-12-14. Names are invented.
import { INDEXES, ROLES, splunk } from "../../../src/sources/splunk.ts";
import { daysAgo, res, type Contract, type Routes } from "../../rest_fakes.ts";

export const BASE = "https://acme.splunkcloud.com:8089";
export const ok = (entry: unknown[]) => res(200, { entry, paging: { total: entry.length, perPage: 0, offset: 0 } });
export const role = (name: string, caps: string[], imported: string[] = []) => ({ name, content: { capabilities: caps, imported_capabilities: imported } });
export const index = (name: string, hoursAgo: number, days: number, over: Record<string, unknown> = {}) => ({ name,
  content: { maxTime: daysAgo(hoursAgo / 24), totalEventCount: 1200, disabled: false, isInternal: false, frozenTimePeriodInSecs: days * 86_400, ...over } });

export const strong = (): Routes => ({
  [ROLES]: ok([role("admin", ["admin_all_objects", "edit_user"]), role("sc_admin", ["edit_roles"]), role("user", ["search"]), role("power", ["schedule_search"])]),
  [INDEXES]: ok([index("main", 1, 400), index("security", 2, 3650), index("_internal", 0, 30, { isInternal: true }), index("empty", 1000, 1, { totalEventCount: 0 })]),
});

export const C: Contract = {
  source: splunk, clientKey: "splunk", base: BASE, prefix: "splunk", strong,
  opts: { "splunk-url": BASE }, env: { SPLUNK_TOKEN: "eyJraWQiOiJzcGx1bmsuc2VjcmV0" },
  rateLimited: { path: ROLES, check: "admin_roles_limited" },
  fails: {
    admin_roles_limited: { [ROLES]: ok([role("admin", ["admin_all_objects"]), role("helpdesk", ["search"], ["edit_user"])]) },
    indexes_receiving: { [INDEXES]: ok([index("main", 1, 400), index("security", 48, 3650)]) },
    index_retention: { [INDEXES]: ok([index("main", 1, 90), index("security", 2, 3650)]) },
  },
};
