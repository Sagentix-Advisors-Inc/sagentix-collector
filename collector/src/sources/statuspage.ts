// Atlassian Statuspage, read through the page's own public status API with no key (2026-12-14, soc2-iso-full P07).
//
// Atlassian offers no read-only key: an API key is "a full read/write API key", and to "Does Statuspage offer a read-only
// API key?" it answers "Not at this time", so the management API (api.statuspage.io) is never called and no key is asked for.
//   https://support.atlassian.com/statuspage/docs/what-are-the-different-apis-under-statuspage/ (read 2026-12-14)
// Every public page documents the two reads below at https://<page>/api (read 2026-12-14 on www.githubstatus.com):
//   GET /api/v2/incidents.json               "the 50 most recent incidents"
//     { page: { id }, incidents: [ { id, status, impact, created_at, started_at, resolved_at, page_id,
//       incident_updates: [ { status, deliver_notifications, created_at } ] } ] }
//   GET /api/v2/scheduled-maintenances.json  the 50 most recent; adds scheduled_for and scheduled_until
// Both ignore paging parameters, so when 50 items come back and the oldest end falls inside the period, the population is
// marked incomplete. A private page needs the key, so it cannot be read here: its checks are skipped.
// Other products answer on the same path (a page whose id is not a Statuspage id): they are refused, never judged.
//
// What is not shown without a key: the subscriber count and the page's subscriber settings. Each update says whether it was
// sent to subscribers (deliver_notifications), which shows the practice, not receipt.

import type { Result, Source, SourceContext } from "../types.ts";
import { line, dayOf, population, populationDays } from "../population.ts";
import { DAY_MS, Emitter, arr, fetchRest, firstIds, intOpt, isObj, ok, optStr, realSleep, str, withRetry, type Obj, type RestApi, type Sleep } from "./readonly_http.ts";

export const STATUSPAGE_CHECKS = ["incidents_updated", "incidents_notified", "major_incident_postmortems", "maintenance_announced"] as const;
type C = (typeof STATUSPAGE_CHECKS)[number];
export const DEFAULTS = { lookbackDays: 90, populationDays: 365, noticeHours: 24 } as const;
export const INCIDENTS = "/api/v2/incidents.json", MAINTENANCES = "/api/v2/scheduled-maintenances.json";
/** The public API's window: the 50 most recent. */
export const WINDOW = 50;
const PAGE_ID = /^[a-z0-9]{12}$/;

/** The page's origin: https, a host name, nothing after it. */
export function statuspageUrl(v: unknown): string | undefined {
  const raw = optStr(v);
  if (!raw) return undefined;
  let u: URL;
  try { u = new URL(raw); } catch { return undefined; }
  return u.protocol === "https:" && !u.username && !u.password && !u.search && !u.hash && u.pathname === "/" ? u.origin : undefined;
}

const t = (v: unknown) => { const n = typeof v === "string" ? Date.parse(v) : NaN; return Number.isFinite(n) ? n : undefined; };
const updates = (i: Obj) => arr(i.incident_updates).filter(isObj);
const ids = (xs: Obj[]) => xs.map((x) => String(x.id));

export const statuspage: Source = {
  name: "statuspage",
  options: {
    "statuspage-url": { type: "string", help: "address of the public status page, such as https://status.example.com (no key is used)" },
    "statuspage-lookback-days": { type: "string", help: `days of incidents and maintenances judged (default ${DEFAULTS.lookbackDays})` },
    "statuspage-population-days": { type: "string", help: `days of incidents and maintenances listed for an auditor's sample (default ${DEFAULTS.populationDays})` },
    "statuspage-notice-hours": { type: "string", help: `hours of notice a maintenance needs (default ${DEFAULTS.noticeHours})` },
    "statuspage-postmortem-days": { type: "string", help: "days after its end by which a major or critical incident's postmortem must be published on the page; give it only if your policy asks for public postmortems" },
  },
  emits: STATUSPAGE_CHECKS.map((c) => `statuspage.${c}`),
  describe: (opts) => `status page ${optStr(opts["statuspage-url"]) ?? "(none)"} (public status API, no key)`,
  async run(ctx: SourceContext): Promise<Result[]> {
    const D = DEFAULTS, o = ctx.opts, now = ctx.now;
    const url = statuspageUrl(o["statuspage-url"]);
    const out = new Emitter<C>("statuspage", `status page ${url ?? optStr(o["statuspage-url"]) ?? "(none)"}`);
    if (!url) { out.skipAll(STATUSPAGE_CHECKS, "--statuspage-url is not given as an https address such as https://status.example.com"); return out.results; }
    const given = ctx.clients.statuspage as RestApi | null | undefined;
    if (given === null) { out.skipAll(STATUSPAGE_CHECKS, "no client"); return out.results; }
    const api = withRetry(given ?? fetchRest({ base: url, headers: async () => ({}) }), (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const days = intOpt(o["statuspage-lookback-days"], D.lookbackDays), popDays = populationDays(intOpt(o["statuspage-population-days"], D.populationDays));
    const since = new Date(now.getTime() - days * DAY_MS), popSince = new Date(now.getTime() - popDays * DAY_MS);

    /** One of the two lists, with whether the period reaches past the 50 the API gives. */
    const read = async (path: string, key: string) => {
      const r = await api.get(path);
      const b = isObj(r.body) ? r.body : {};
      if (!ok(r) || !Array.isArray(b[key])) return { error: r };
      if (!isObj(b.page) || !PAGE_ID.test(str(b.page.id) ?? "")) return { other: true as const };
      const all = (b[key] as unknown[]).filter(isObj);
      // The page lists the open ones, then the rest by the time they ended, latest first (seen on three pages, 2026-12-14).
      // What falls off the end therefore ended, and so began, before the oldest end shown.
      const oldest = Math.min(...all.map((x) => t(x.resolved_at) ?? Infinity));
      return { all, whole: (from: Date) => all.length < WINDOW || oldest < from.getTime() };
    };
    const within = (xs: Obj[], from: Date, when: (x: Obj) => number | undefined) => xs.filter((x) => { const w = when(x); return w !== undefined && w >= from.getTime() && w <= now.getTime(); });
    const notStatuspage = "the page answers, but not as an Atlassian Statuspage (its page id is not one); another product serves it";
    const cutNote = (whole: boolean) => (whole ? "" : `; only the ${WINDOW} most recent are public, so earlier ones in the period are not seen`);

    const began = (x: Obj) => t(x.started_at) ?? t(x.created_at);
    const inc = await read(INCIDENTS, "incidents");
    const incidentChecks = ["incidents_updated", "incidents_notified", "major_incident_postmortems"] as const;
    if ("error" in inc) for (const c of incidentChecks) out.skip(c, inc.error!, "incidents");
    else if ("other" in inc) out.skipAll(incidentChecks, notStatuspage);
    else {
      const mine = within(inc.all, since, began), whole = inc.whole(since);
      const meta = { method: "log-sample" as const, itemsRead: mine.length, complete: whole };
      const none = `no incident published in the last ${days} days; nothing to judge`;
      const listed = within(inc.all, popSince, began);
      const pop = population("incidents", popSince, now, listed.map((i) => line(String(i.id), str(i.impact) && `impact ${i.impact}`, str(i.status), `opened ${dayOf(i.started_at ?? i.created_at)}`, dayOf(i.resolved_at) && `resolved ${dayOf(i.resolved_at)}`)), inc.whole(popSince));
      // One update means the page told people once, usually when it was over; two or more means they were kept informed.
      const thin = mine.filter((i) => i.resolved_at && updates(i).length < 2);
      if (!mine.some((i) => i.resolved_at)) out.add("incidents_updated", "skipped", mine.length ? `no incident of the last ${days} days is resolved yet; nothing to judge` : none, out.resource, meta);
      else out.add("incidents_updated", thin.length ? "fail" : "pass", `${mine.length} incident(s) published in the last ${days} days, ${thin.length} resolved with a single update${firstIds(ids(thin))}${cutNote(whole)}; two updates or more required of each resolved one`, out.resource, meta);
      Object.assign(out.results[out.results.length - 1], { population: pop });

      const silent = mine.filter((i) => !updates(i).some((u) => u.deliver_notifications === true));
      if (!mine.length) out.add("incidents_notified", "skipped", none, out.resource, meta);
      else out.add("incidents_notified", silent.length ? "fail" : "pass", `${mine.length} incident(s) published in the last ${days} days, ${silent.length} with no update sent to subscribers${firstIds(ids(silent))}${cutNote(whole)}; one sent update or more required of each`, out.resource, meta);

      // Many organizations keep their reviews to themselves, so a public one is asked for only when the customer says so.
      const asked = optStr(o["statuspage-postmortem-days"]) !== undefined, pmDays = intOpt(o["statuspage-postmortem-days"], 14);
      const due = mine.filter((i) => (i.impact === "major" || i.impact === "critical") && (t(i.resolved_at) ?? Infinity) <= now.getTime() - pmDays * DAY_MS);
      const missing = due.filter((i) => i.status !== "postmortem" && !updates(i).some((u) => u.status === "postmortem"));
      if (!asked) out.add("major_incident_postmortems", "skipped", "whether postmortems are published is your policy; give --statuspage-postmortem-days to have it checked", out.resource, meta);
      else if (!due.length) out.add("major_incident_postmortems", "skipped", `no major or critical incident of the last ${days} days was resolved more than ${pmDays} days ago; nothing to judge`, out.resource, meta);
      else out.add("major_incident_postmortems", missing.length ? "fail" : "pass", `${due.length} major or critical incident(s) resolved more than ${pmDays} days ago, ${missing.length} without a published postmortem${firstIds(ids(missing))}${cutNote(whole)}; one required of each`, out.resource, meta);
    }

    const starts = (x: Obj) => t(x.scheduled_for);
    const mt = await read(MAINTENANCES, "scheduled_maintenances");
    if ("error" in mt) out.skip("maintenance_announced", mt.error!, "scheduled maintenances");
    else if ("other" in mt) out.add("maintenance_announced", "skipped", notStatuspage);
    else {
      const hours = intOpt(o["statuspage-notice-hours"], D.noticeHours);
      const mine = within(mt.all, since, starts), whole = mt.whole(since);
      const late = mine.filter((m) => starts(m)! - (t(m.created_at) ?? Infinity) < hours * 3_600_000);
      const meta = { method: "log-sample" as const, itemsRead: mine.length, complete: whole };
      if (!mine.length) out.add("maintenance_announced", "skipped", `no maintenance started in the last ${days} days; nothing to judge`, out.resource, meta);
      else out.add("maintenance_announced", late.length ? "fail" : "pass", `${mine.length} maintenance(s) started in the last ${days} days, ${late.length} published less than ${hours} h before${firstIds(ids(late))}${cutNote(whole)}; ${hours} h of notice required (--statuspage-notice-hours)`, out.resource, meta);
      Object.assign(out.results[out.results.length - 1], { population: population("maintenances", popSince, now,
        within(mt.all, popSince, starts).map((m) => line(String(m.id), str(m.status), `published ${dayOf(m.created_at)}`, `from ${dayOf(m.scheduled_for)}`, dayOf(m.scheduled_until) && `to ${dayOf(m.scheduled_until)}`)), mt.whole(popSince)) });
    }
    return out.results;
  },
};
