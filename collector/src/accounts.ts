// ACCOUNT AND PEOPLE LISTS FOR THE ACCESS REVIEW (soc2-iso-full P17-b, 2026-12-17).
//
// Stéphane decided on 2026-12-17 that the collector may send an identity source's accounts (email, display name, roles,
// admin flag, status, last sign-in) and an HR system's people (email, status, manager's email, leaving date) into the
// client's own sos-app tenant, where an access-review campaign joins them (apps/sos-app/src/reviews/access.ts). They
// travel as the `population` of one result per source and tenant, check `<source>.accounts` or `<hris>.people`; that
// result's own `detail` keeps today's minimisation: counts only, never an email or a name. `--no-account-lists` turns
// every list off for a run; the result is then skipped and says why.
//
// Each line is one JSON object of at most 1,000 characters, the form sos-app's itemProblem() accepts:
//   account  {"id", "email"?, "name"?, "roles"?: string[], "admin"?: boolean, "status"?: "active"|"suspended"|"disabled", "lastSignIn"?: "YYYY-MM-DD"}
//   person   {"email", "name"?, "status": "active"|"leave"|"terminated", "manager"?: email, "left"?: "YYYY-MM-DD", "title"?}
// A line sos-app would refuse is never sent: an account with no id, a person with no usable email, an email that is not
// an address. Such rows are counted in the detail, so a short list says why it is short.

import { MAX_POPULATION_BYTES, MAX_POPULATION_ITEMS } from "./population.ts";
import type { Population, Read, Result, SourceContext } from "./types.ts";

export const MAX_LIST_LINE = 1000;
export const NO_LISTS_OPTION = "no-account-lists";

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

export type AccountStatus = "active" | "suspended" | "disabled";
export type PersonStatus = "active" | "leave" | "terminated";

export interface AccountRow {
  id: string;
  email?: string | null;
  name?: string | null;
  roles?: (string | null | undefined)[];
  admin?: boolean;
  status: AccountStatus;
  /** An ISO time or a day; only its day is sent. */
  lastSignIn?: string | null;
}

export interface PersonRow {
  email?: string | null;
  name?: string | null;
  status: PersonStatus;
  manager?: string | null;
  /** The last day of employment; an ISO time or a day. */
  left?: string | null;
  title?: string | null;
}

const clean = (v: unknown, max: number): string | undefined => {
  if (typeof v !== "string") return undefined;
  const s = v.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
  return s ? s.slice(0, max) : undefined;
};
const email = (v: unknown): string | undefined => {
  const s = clean(v, 254)?.toLowerCase();
  return s && EMAIL.test(s) ? s : undefined;
};
/** An ISO time or day cut to its day, or undefined. */
export const dayOnly = (v: unknown): string | undefined => {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const s = typeof v === "string" ? v.trim() : "";
  if (s && DAY.test(s.slice(0, 10)) && Number.isFinite(Date.parse(s.slice(0, 10)))) return s.slice(0, 10);
  const t = typeof v === "number" ? v : Date.parse(s);
  return Number.isFinite(t) ? new Date(t).toISOString().slice(0, 10) : undefined;
};

/** One account's line, or null when it has no id. Roles are dropped from the end until the line fits. */
export function accountLine(a: AccountRow): string | null {
  const id = clean(a.id, 200);
  if (!id) return null;
  const roles = [...new Set((a.roles ?? []).map((r) => clean(r, 120)).filter((r): r is string => !!r))].slice(0, 50);
  const o: Record<string, unknown> = { id };
  const e = email(a.email);
  if (e) o.email = e;
  const n = clean(a.name, 200);
  if (n) o.name = n;
  o.roles = roles;
  o.admin = a.admin === true;
  o.status = a.status;
  const d = dayOnly(a.lastSignIn);
  if (d) o.lastSignIn = d;
  let s = JSON.stringify(o);
  while (s.length > MAX_LIST_LINE && roles.length) { roles.pop(); o.roles = roles; s = JSON.stringify(o); }
  if (s.length > MAX_LIST_LINE) { delete o.name; s = JSON.stringify(o); }
  return s.length > MAX_LIST_LINE ? null : s;
}

/** One person's line, or null when the HR record has no usable work email (the join key). */
export function personLine(p: PersonRow): string | null {
  const e = email(p.email);
  if (!e) return null;
  const o: Record<string, unknown> = { email: e };
  const n = clean(p.name, 200);
  if (n) o.name = n;
  o.status = p.status;
  const m = email(p.manager);
  if (m) o.manager = m;
  const d = dayOnly(p.left);
  if (d) o.left = d;
  const t = clean(p.title, 200);
  if (t) o.title = t;
  const s = JSON.stringify(o);
  return s.length > MAX_LIST_LINE ? JSON.stringify({ email: e, status: p.status, ...(m ? { manager: m } : {}), ...(d ? { left: d } : {}) }) : s;
}

/** Whether this run sends lists (`--no-account-lists` turns them off). */
export const listsWanted = (ctx: Pick<SourceContext, "opts">) => ctx.opts[NO_LISTS_OPTION] !== true;

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** The list result's population: unique lines, kept under the push's limits; cut short means not complete. */
function listPopulation(kind: "accounts" | "people", lines: string[], complete: boolean, now: Date): Population {
  const day = now.toISOString().slice(0, 10), items: string[] = [], seen = new Set<string>();
  let bytes = 2;
  for (const x of lines) {
    const key = (JSON.parse(x) as { id?: string; email?: string })[kind === "accounts" ? "id" : "email"] ?? x;
    if (seen.has(key)) continue;
    seen.add(key);
    bytes += Buffer.byteLength(JSON.stringify(x)) + 1;
    if (items.length >= MAX_POPULATION_ITEMS || bytes > MAX_POPULATION_BYTES) { complete = false; break; }
    items.push(x);
  }
  return { kind, from: day, to: day, items, complete };
}

/**
 * The result that carries an account list: pass when the source read every account, with the list attached. A list
 * read in part still travels, marked not complete (sos-app does not count that pass). The detail holds counts only.
 */
export function accountsResult(check: string, resource: string, rows: AccountRow[], read: Read, ctx: Pick<SourceContext, "opts" | "now">, note = ""): Result {
  const base = { check, resource: resource.slice(0, 300) };
  if (!listsWanted(ctx)) return { ...base, result: "skipped", detail: `account list not sent: --${NO_LISTS_OPTION} is set for this run` };
  const lines: string[] = [], kept: AccountRow[] = [], seen = new Set<string>();
  let unusable = 0;
  for (const r of rows) {
    const l = accountLine(r);
    if (!l) { unusable++; continue; }
    const id = (JSON.parse(l) as { id: string }).id;
    if (seen.has(id)) continue;   // one account listed twice (two pages, two reads) is one line
    seen.add(id); lines.push(l); kept.push(r);
  }
  const complete = read.complete !== false && unusable === 0;
  const pop = listPopulation("accounts", lines, complete, ctx.now);
  const listed = kept.slice(0, pop.items.length);
  const admins = listed.filter((r) => r.admin).length, inactive = listed.filter((r) => r.status !== "active").length;
  const noSignIn = listed.filter((r) => r.status === "active" && !dayOnly(r.lastSignIn)).length;
  const detail = `${plural(pop.items.length, "account")} listed for the access review (${plural(admins, "administrator")}, ${inactive} suspended or disabled, ` +
    `${noSignIn} active with no recorded sign-in)${unusable ? `; ${unusable} without an id left out` : ""}` +
    `${pop.items.length < lines.length ? `; cut at ${pop.items.length} of ${lines.length}` : ""}${read.complete === false ? "; the source was not read in full" : ""}${note ? `; ${note}` : ""}`;
  return { ...read, ...base, result: "pass", detail: detail.slice(0, 1000), itemsRead: rows.length, complete: pop.complete, population: pop };
}

/** The result that carries an HR system's people list. As accountsResult, for people. */
export function peopleResult(check: string, resource: string, rows: PersonRow[], read: Read, ctx: Pick<SourceContext, "opts" | "now">, note = ""): Result {
  const base = { check, resource: resource.slice(0, 300) };
  if (!listsWanted(ctx)) return { ...base, result: "skipped", detail: `people list not sent: --${NO_LISTS_OPTION} is set for this run` };
  const lines: string[] = [], kept: PersonRow[] = [], seen = new Set<string>();
  let noEmail = 0;
  for (const r of rows) {
    const l = personLine(r);
    if (!l) { noEmail++; continue; }
    const e = (JSON.parse(l) as { email: string }).email;
    if (seen.has(e)) continue;
    seen.add(e); lines.push(l); kept.push(r);
  }
  // A person with no work email cannot be joined to an account, so the list stays complete for the join; the count says so.
  const pop = listPopulation("people", lines, read.complete !== false, ctx.now);
  const listed = kept.slice(0, pop.items.length);
  const left = listed.filter((r) => r.status === "terminated").length, leave = listed.filter((r) => r.status === "leave").length;
  const noManager = listed.filter((r) => r.status === "active" && !email(r.manager)).length;
  const detail = `${plural(pop.items.length, "person", "people")} listed for the access review (${left} left, ${leave} on leave, ${noManager} active with no manager's email)` +
    `${noEmail ? `; ${noEmail} without a work email left out` : ""}${pop.items.length < lines.length ? `; cut at ${pop.items.length} of ${lines.length}` : ""}` +
    `${read.complete === false ? "; the source was not read in full" : ""}${note ? `; ${note}` : ""}`;
  return { ...read, ...base, result: "pass", detail: detail.slice(0, 1000), itemsRead: rows.length, complete: pop.complete, population: pop };
}

/** The list result when the list could not be read. */
export const listSkipped = (check: string, resource: string, detail: string, apiError?: { status: number; message: string }): Result =>
  ({ check, resource: resource.slice(0, 300), result: "skipped", detail: detail.slice(0, 1000), ...(apiError ? { method: "config-read" as const, apiError: { status: apiError.status, message: apiError.message.slice(0, 300) } } : {}) });

/** An error text without Amazon Resource Names: an AccessDenied message names the caller's role session, which under
 *  IAM Identity Center is the person's email, and a list result's detail carries no address. */
export const noArn = (s: string) => s.replace(/arn:aws[a-z-]*:[^\s"',;)]*/g, "arn:…");
