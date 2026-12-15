// Fixtures for the statuspage source, shared by test/statuspage.test.ts and the end-to-end run. The shapes are those two
// public pages answered on 2026-12-14 (www.githubstatus.com, status.twilio.com); ids and dates are invented.
import { INCIDENTS, MAINTENANCES, statuspage } from "../../../src/sources/statuspage.ts";
import { daysAgo, res, type Contract, type Routes } from "../../rest_fakes.ts";

export const BASE = "https://status.example.com";
export const PAGE = { id: "abc123def456", name: "Acme", url: BASE, time_zone: "Etc/UTC", updated_at: daysAgo(0) };
export const up = (status: string, days: number, deliver_notifications = true) => ({ status, created_at: daysAgo(days), deliver_notifications, body: "never sent" });
export const incident = (id: string, days: number, over: Record<string, unknown> = {}) => ({ id, name: "never sent", status: "resolved", impact: "minor", created_at: daysAgo(days), started_at: daysAgo(days),
  resolved_at: daysAgo(days - 0.1), page_id: PAGE.id, incident_updates: [up("resolved", days - 0.1), up("investigating", days)], ...over });
export const maintenance = (id: string, days: number, noticeHours: number, over: Record<string, unknown> = {}) => ({ id, name: "never sent", status: "completed", impact: "maintenance", created_at: daysAgo(days + noticeHours / 24),
  scheduled_for: daysAgo(days), scheduled_until: daysAgo(days - 0.1), incident_updates: [up("scheduled", days + noticeHours / 24)], ...over });
export const incidents = (xs: unknown[], page: unknown = PAGE) => res(200, { page, incidents: xs });
export const maintenances = (xs: unknown[]) => res(200, { page: PAGE, scheduled_maintenances: xs });

export const strong = (): Routes => ({
  [INCIDENTS]: incidents([incident("inc000000001", 5), incident("inc000000002", 40, { impact: "major", status: "postmortem" }), incident("inc000000003", 200, { incident_updates: [] })]),
  [MAINTENANCES]: maintenances([maintenance("mnt000000001", 10, 72), maintenance("mnt000000002", 150, 1)]),
});

export const C: Contract = {
  source: statuspage, clientKey: "statuspage", base: BASE, prefix: "statuspage", strong, opts: { "statuspage-url": BASE, "statuspage-postmortem-days": "14" },
  rateLimited: { path: MAINTENANCES, check: "maintenance_announced" },
  fails: {
    incidents_updated: { [INCIDENTS]: incidents([incident("inc000000004", 5, { incident_updates: [up("resolved", 5)] })]) },
    incidents_notified: { [INCIDENTS]: incidents([incident("inc000000004", 5, { incident_updates: [up("resolved", 4, false), up("investigating", 5, false)] })]) },
    major_incident_postmortems: { [INCIDENTS]: incidents([incident("inc000000004", 40, { impact: "critical" })]) },
    maintenance_announced: { [MAINTENANCES]: maintenances([maintenance("mnt000000003", 10, 2)]) },
  },
};
