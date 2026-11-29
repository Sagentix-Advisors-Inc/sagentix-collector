// Gusto (GET only), with an OAuth access token a primary or full-access admin grants to the customer's own Gusto app for
// one company, read as joiners, leavers, onboarding and the org chart (hris_common.ts), 2026-11-26 (W4-06).
//
// From Gusto's App Integrations documentation (all read 2026-11-26; guides updated 2025-12-02 and 2026-05-14, reference
// pages 2026-05-26, API version 2026-06-15):
//   Tokens: OAuth 2.0 authorization code; "Only primary admins or full access admins on the Gusto account can enable and
//     authenticate a new application's access", one grant per company. "Access tokens expire 2 hours after they are
//     issued"; a refresh token works once. A system access token "cannot be used for company or employee level access".
//     Requests go to https://api.gusto.com (https://api.gusto-demo.com while developing) with Authorization: Bearer and
//     X-Gusto-API-Version. https://docs.gusto.com/app-integrations/docs/oauth2.md,
//     https://docs.gusto.com/app-integrations/docs/authentication.md, https://docs.gusto.com/app-integrations/docs/system-access-tokens.md,
//     https://docs.gusto.com/app-integrations/docs/api-versioning.md
//   Scopes are assigned to the app at Gusto's review (https://docs.gusto.com/app-integrations/docs/scopes.md); this
//     source needs employees:read, and employments:read only when a terminated employee comes back without a termination.
//     compensations:read is never needed, so pay fields never come back.
//   GET /v1/companies/{company_uuid}/employees?terminated=true|false&page=N&per=100                 employees:read
//     -> [ { uuid, work_email, terminated, onboarded, onboarding_status (onboarding_completed, admin_onboarding_incomplete,
//          self_onboarding_*), manager_uuid, hired_at, jobs: [ { title, hire_date, primary } ],
//          terminations: [ { effective_date ("The employee's last day of work"), active } ], custom_fields (with
//          include=custom_fields) } ]. Pages: page and per (25 by default), headers X-Total-Pages.
//     https://docs.gusto.com/app-integrations/reference/get-v1-companies-company_id-employees.md,
//     https://docs.gusto.com/app-integrations/docs/pagination.md
//   GET /v1/employees/{employee_uuid}/terminations                                                  employments:read
//     https://docs.gusto.com/app-integrations/reference/get-v1-employees-employee_id-terminations.md
//   GET /v1/token_info (the doctor only): the token's scope and the company it is for.
//     https://docs.gusto.com/app-integrations/reference/get-v1-token-info.md
//   Rate: "200 requests per minute" per token; over it, 429. Retry-After is not documented [Unverified]; withRetry waits
//     with backoff when it is absent. https://docs.gusto.com/app-integrations/docs/rate-limits.md
// A termination carries no time it was recorded, so "timely" is judged where it can be: identity-provider access gone
// within N hours of the last day (leaver_access_removed), and every leaver's last day on record (termination_recorded).
//
// Personal data: the employee list answers with names, personal email and date of birth whether or not they are used.
// Each employee is reduced to a Person (uuid, work email, dates, manager uuid, job title) as it is read; nothing else is
// kept. A person is named in a result by the Gusto uuid; the work email is used only for the identity-provider lookup and
// the LMS join, and the personal email is never read.

import type { Read, Result, Source, SourceContext } from "../types.ts";
import { HRIS_CHECKS, hrisChecks, hrisOptionSpecs, hrisOptions, hrisSkipped, isoDay, type HrisOptions, type Person } from "./hris_common.ts";
import { IDP_SECRETS } from "./directory.ts";
import { customField } from "./rippling.ts";
import {
  DAY_MS, arr, enc, fetchRest, firstIds, intOpt, isObj, ok, optStr, realSleep, redact, str, why, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const GUSTO_ENV = { token: "GUSTO_ACCESS_TOKEN" } as const;
export const GUSTO_BASE = { production: "https://api.gusto.com", demo: "https://api.gusto-demo.com" } as const;
export const GUSTO_API_VERSION = "2026-06-15";
export const PER = 100;
export const GUSTO_DEFAULTS = { onboardingDays: 30, maxPages: 100, maxTerminationLookups: 200 } as const;
export const GUSTO_CHECKS = [...HRIS_CHECKS, "onboarding_complete", "termination_recorded"] as const;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FIELD = /^[A-Za-z0-9][A-Za-z0-9_ .-]{0,63}$/;

export const employeesPath = (company: string, terminated: boolean, page: number, customFields = false) =>
  `/v1/companies/${enc(company)}/employees?terminated=${terminated}&page=${page}&per=${PER}${customFields ? "&include=custom_fields" : ""}`;

export function gustoFromEnv(env: NodeJS.ProcessEnv, demo = false, fetchFn: typeof fetch = fetch): RestApi | string {
  const token = env[GUSTO_ENV.token];
  if (!token) return `${GUSTO_ENV.token} is not set`;
  return fetchRest({ base: demo ? GUSTO_BASE.demo : GUSTO_BASE.production, fetchFn,
    headers: async () => ({ authorization: `Bearer ${token}`, "x-gusto-api-version": GUSTO_API_VERSION }) });
}

/** The latest of some YYYY-MM-DD dates. */
const latest = (days: (string | undefined)[]) => days.filter((d): d is string => !!d).sort().at(-1);

/** What a Gusto employee adds to a Person: how far onboarding went, and whether a terminated one has a last day. */
export interface GustoPerson extends Person { onboarded: boolean; onboardingStatus?: string; terminated: boolean }

export function personOf(e: Obj, ackField?: string, backgroundField?: string): GustoPerson {
  const terminated = e.terminated === true;
  const jobs = arr(e.jobs).filter(isObj);
  const job = jobs.find((j) => j.primary === true) ?? jobs[0];
  const status = str(e.onboarding_status);
  return {
    id: String(e.uuid ?? "?").slice(0, 40),
    email: str(e.work_email)?.trim() || undefined,
    status: terminated ? "terminated" : "active",
    hired: isoDay(e.hired_at) ?? latest(jobs.map((j) => isoDay(j.hire_date))),
    left: terminated ? latest(arr(e.terminations).filter(isObj).map((t) => isoDay(t.effective_date))) : undefined,
    managerId: str(e.manager_uuid)?.trim() || undefined,
    title: (job ? str(job.title) : undefined)?.trim() || undefined,
    dates: { ack: ackField ? isoDay(customField(e, ackField)) : undefined, background: backgroundField ? isoDay(customField(e, backgroundField)) : undefined },
    onboarded: e.onboarded === true || status === "onboarding_completed",
    onboardingStatus: status,
    terminated,
  };
}

/** Every employee of one terminated state, page by page, until a short page or X-Total-Pages. */
async function listEmployees(api: RestApi, company: string, terminated: boolean, customFields: boolean): Promise<{ items: Obj[]; pages: number; truncated: boolean } | { error: HttpResponse }> {
  const items: Obj[] = [];
  for (let page = 1; page <= GUSTO_DEFAULTS.maxPages; page++) {
    const r = await api.get(employeesPath(company, terminated, page, customFields));
    if (!ok(r) || !Array.isArray(r.body)) return { error: r };
    items.push(...r.body.filter(isObj));
    const total = Number(r.headers["x-total-pages"]);
    if (r.body.length < PER || (Number.isFinite(total) && page >= total)) return { items, pages: page, truncated: false };
  }
  return { items, pages: GUSTO_DEFAULTS.maxPages, truncated: true };
}

/** Results of the two Gusto-only checks. */
export function gustoChecks(resource: string, people: GustoPerson[], read: Read, o: HrisOptions, onboardingDays: number, now: Date, lookups: { refused?: HttpResponse; skipped: number }): Result[] {
  const out: Result[] = [];
  const add = (check: string, res: string, result: Result["result"], detail: string, extra: Read = read) =>
    out.push({ ...extra, check: `gusto.${check}`, resource: res.slice(0, 300), result, detail: detail.slice(0, 1000) });
  const day = (d: string) => Date.parse(`${d}T00:00:00Z`);
  const period = `since ${o.since.toISOString().slice(0, 10)}`;
  const inPeriod = (d?: string): d is string => !!d && day(d) >= o.since.getTime() && day(d) <= now.getTime();
  const state = (p: GustoPerson) => `onboarding_status ${JSON.stringify(p.onboardingStatus ?? null)}, onboarded ${p.onboarded}`;

  // ── Onboarding: each active person hired in the period, then everyone active from before it, in one line.
  const active = people.filter((p) => !p.terminated);
  const hires = active.filter((p) => inPeriod(p.hired));
  if (!active.length) add("onboarding_complete", resource, "skipped", "Gusto lists no active employee; nothing to judge");
  else {
    for (const p of hires) {
      const res = `${resource} employee ${p.id} started ${p.hired}`;
      const due = day(p.hired!) + onboardingDays * DAY_MS;
      if (p.onboarded) add("onboarding_complete", res, "pass", `${state(p)}; onboarding complete`);
      else if (now.getTime() <= due) add("onboarding_complete", res, "skipped", `${state(p)}, but the ${onboardingDays} days to finish onboarding have not passed`);
      else add("onboarding_complete", res, "fail", `${state(p)}; onboarding must be complete within ${onboardingDays} days of the start (--gusto-onboarding-days)`);
    }
    const older = active.filter((p) => !inPeriod(p.hired));
    if (older.length || !hires.length) {
      const open = older.filter((p) => !p.onboarded && (!p.hired || day(p.hired) + onboardingDays * DAY_MS < now.getTime()));
      add("onboarding_complete", resource, open.length ? "fail" : "pass",
        `${older.length} active employee(s) who started before ${period.slice(6)} or have no start date: ${open.length} with onboarding incomplete${firstIds(open.map((p) => p.id))}`);
    }
  }

  // ── Terminations: every leaver has a last day on record, so leaver_access_removed can time the removal.
  const leavers = people.filter((p) => p.terminated);
  if (!leavers.length) add("termination_recorded", resource, "skipped", "Gusto lists no terminated employee; nothing to judge");
  else {
    const missing = leavers.filter((p) => !p.left);
    const recent = leavers.filter((p) => inPeriod(p.left));
    if (missing.length && lookups.refused) add("termination_recorded", resource, "skipped",
      `${missing.length} terminated employee(s) came back without a termination, and their terminations are not readable: ${why(lookups.refused)} (the scope employments:read)`,
      { ...read, apiError: { status: lookups.refused.status, message: why(lookups.refused) } });
    else add("termination_recorded", resource, missing.length ? "fail" : "pass",
      `${leavers.length} terminated employee(s), ${recent.length} of them ${period}: ${missing.length} without a termination effective date${firstIds(missing.map((p) => p.id))}${lookups.skipped ? ` (${lookups.skipped} not looked up: at most ${GUSTO_DEFAULTS.maxTerminationLookups} per run)` : ""}; every leaver's last day must be recorded`,
      lookups.skipped ? { ...read, complete: false } : read);
  }
  return out;
}

/** A terminated employee whose list entry carried no termination: read their terminations (employments:read). */
async function fillTerminations(api: RestApi, people: GustoPerson[]): Promise<{ refused?: HttpResponse; skipped: number }> {
  let looked = 0, skipped = 0;
  for (const p of people) {
    if (!p.terminated || p.left) continue;
    if (looked++ >= GUSTO_DEFAULTS.maxTerminationLookups) { skipped++; continue; }
    const r = await api.get(`/v1/employees/${enc(p.id)}/terminations`);
    if (!ok(r) || !Array.isArray(r.body)) {
      if (r.status === 401 || r.status === 403) return { refused: r, skipped };
      continue;
    }
    p.left = latest(r.body.filter(isObj).map((t) => isoDay(t.effective_date)));
  }
  return { skipped };
}

export const gusto: Source = {
  name: "gusto",
  options: {
    "gusto-company": { type: "string", help: "the Gusto company uuid the access token was granted for" },
    "gusto-demo": { type: "boolean", help: "read Gusto's demo environment (api.gusto-demo.com) instead of production" },
    "gusto-onboarding-days": { type: "string", help: `days after a start date by which onboarding must be complete (default ${GUSTO_DEFAULTS.onboardingDays})` },
    ...hrisOptionSpecs("gusto"),
  },
  emits: GUSTO_CHECKS.map((c) => `gusto.${c}`),
  describe: (opts) => `Gusto company ${optStr(opts["gusto-company"]) ?? "(none)"} (${opts["gusto-demo"] === true ? "demo" : "production"} API ${GUSTO_API_VERSION}, employees:read)`,
  validate(opts) {
    const c = optStr(opts["gusto-company"]);
    if (c && !UUID.test(c)) return "--gusto-company must be the company uuid (Gusto shows it in the token's company and in the API)";
    for (const k of ["gusto-ack-field", "gusto-background-field"]) {
      const v = optStr(opts[k]);
      if (v && !FIELD.test(v)) return `--${k} must be a custom field name (letters, digits, space, _ . -)`;
    }
    return undefined;
  },
  async run(ctx: SourceContext): Promise<Result[]> {
    const company = optStr(ctx.opts["gusto-company"]);
    const resource = `gusto company ${company ?? "(none)"}`;
    const skippedAll = (detail: string, r?: HttpResponse): Result[] =>
      [...hrisSkipped("gusto", resource, detail, r), ...(["onboarding_complete", "termination_recorded"] as const).map((c) => ({
        check: `gusto.${c}`, resource, result: "skipped" as const, detail, ...(r ? { method: "config-read" as const, apiError: { status: r.status, message: detail.slice(0, 300) } } : {}) }))];
    if (!company || !UUID.test(company)) return skippedAll("--gusto-company is not given as the company uuid");
    const o = hrisOptions("gusto", ctx);
    if (typeof o === "string") return skippedAll(o);
    const given = ctx.clients.gusto as RestApi | null | undefined;
    const built = given !== undefined ? given : gustoFromEnv(ctx.env, ctx.opts["gusto-demo"] === true);
    if (!built || typeof built === "string") return skippedAll(typeof built === "string" ? built : "no Gusto client");
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const secrets = [ctx.env[GUSTO_ENV.token], ...IDP_SECRETS(ctx.env)];

    const named = !!(o.ackField || o.backgroundField);
    const raw: Obj[] = [];
    let pages = 0, truncated = false;
    for (const terminated of [false, true]) {
      const l = await listEmployees(api, company, terminated, named);
      if ("error" in l) return redact(skippedAll(`employees (${terminated ? "terminated" : "current"}) not readable: ${why(l.error)}`, l.error), secrets);
      raw.push(...l.items);
      pages += l.pages; truncated ||= l.truncated;
    }
    const people = raw.map((e) => personOf(e, o.ackField, o.backgroundField));
    // A custom field no employee carries is more likely misnamed than empty for everyone (as in rippling.ts).
    const unseen = [o.ackField, o.backgroundField].map((f) => !!f && !raw.some((e) => customField(e, f) !== undefined));
    raw.length = 0;   // names, personal emails and birth dates go no further than this list
    const lookups = await fillTerminations(api, people);
    const read: Read = { method: "config-read", itemsRead: people.length, pagesRead: pages, complete: !truncated };
    let rs = await hrisChecks("gusto", resource, people, read, o, ctx);
    for (const [i, check, field] of [[0, "gusto.hire_acknowledgement", o.ackField], [1, "gusto.hire_background_check", o.backgroundField]] as const) {
      if (!unseen[i]) continue;
      rs = rs.filter((r) => r.check !== check);
      rs.push({ check, resource, result: "skipped", detail: `no employee carries the custom field "${field}"; check its name and that the app may read custom fields` });
    }
    rs.push(...gustoChecks(resource, people, read, o, intOpt(ctx.opts["gusto-onboarding-days"], GUSTO_DEFAULTS.onboardingDays), ctx.now, lookups));
    return redact(rs, secrets);
  },
};
