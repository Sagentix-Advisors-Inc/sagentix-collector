// Audit-event forwarding for log correlation (Sagentix SIEM P07, 2026-12-06; sos-app ADR 0008, "The customer path").
//
// `collector forward` reads the audit logs of the providers this collector already reads, with the same read-only
// credentials from its vault, from a cursor kept beside the config, and sends them to sos-app as sagentix-event/1 rows
// (POST /api/collect/events, signed v2 with the collector's key; sos-app fixes the organization from the key, never
// from the body). The resident agent runs it every 5 minutes; a scheduled run may call it once a day.
//
// Read only: every call is a GET through the sources' own read-only clients (fetchRest, fetchCloudflareApi). Nothing
// here writes to a provider. What leaves the machine is each event's who, what, where, when and outcome, plus a
// category the detections key on; never a token, a password, a request body or a provider's raw record.
//
// The providers, each read live from its own reference page on 2026-12-06:
//   Microsoft Entra   GET /auditLogs/directoryAudits ($filter activityDateTime ge, AuditLog.Read.All)
//                     https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0 (updated 2026-07-04)
//                     GET /auditLogs/signIns ($filter createdDateTime ge; page size up to 1,000; AuditLog.Read.All and
//                     "a Microsoft Entra ID P1 or P2 license"; interactive sign-ins only)
//                     https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0 (updated 2025-11-04)
//   Google Workspace  GET /admin/reports/v1/activity/users/all/applications/{admin|login}?startTime= (pageToken,
//                     nextPageToken; scope admin.reports.audit.readonly; admin and login events "Near real time
//                     (couple of minutes)")
//                     https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list and
//                     https://knowledge.workspace.google.com/admin/reports/data-retention-and-lag-times (updated 2026-12-03)
//   Cloudflare        GET /accounts/{id}/logs/audit?since=&before=&direction=asc&limit= (version 2; cursor in
//                     result_info.cursor; permission Audit Logs Read)
//                     https://developers.cloudflare.com/api/resources/accounts/subresources/logs/subresources/audit/methods/list/
// Not yet: Okta's System Log (its actor, client and outcome sub-fields were not readable on its reference page on
// 2026-12-06), AWS CloudTrail LookupEvents (the read-only guard in src/sources/aws/api.ts allows Get, List and
// Describe only, and the page does not describe the CloudTrailEvent fields) and GitHub's organization audit log
// (Enterprise Cloud only). Each needs its own reviewed change.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID, createHash } from "node:crypto";
import { odataNext, odataValues, isObj, str, arr, enc, type RestApi, type Obj } from "./sources/readonly_http.ts";
import { resultOf, ok as cfOk, type CloudflareApi } from "./sources/cloudflare/api.ts";
import { writePrivate } from "./channel.ts";
import { COLLECTOR_VERSION } from "./payload.ts";

export const EVENTS_PATH = "/api/collect/events";
export const EVENTS_FORMAT = "sagentix-events/1";
export const STATE_FILE = "sagentix-collector.forward.json";
export const SCHEMA = "sagentix-event/1";
/** sos-app takes at most this many rows a push (src/routes/evidence/collect-events.ts MAX_EVENTS). */
export const MAX_PUSH_EVENTS = 1000;
/** A source reads at most this many pages a run; the cursor resumes the rest on the next run. */
export const MAX_PAGES = 10;
/** The first run of a source looks back this far. */
export const FIRST_LOOKBACK_MS = 60 * 60_000;
/** Each run re-reads this much before its cursor: providers stamp some events minutes late (Google: "a couple of
 *  minutes"); sos-app de-duplicates by source and event id. */
export const OVERLAP_MS = 10 * 60_000;
export const SUMMARY_MAX = 1000;

export type Category = "" | "token_change" | "admin_role_change" | "audit_tamper" | "scope_grant";
export interface Event {
  schema: string; time: string; source: string; event_id: string; class: string; actor: string; actor_type: string; ip: string;
  action: string; resource: string; outcome: "success" | "failure" | "unknown"; summary: string; ref: string; user_agent: string;
  country: string; raw: { category?: Category; op?: "read" | "write"; self?: true };
}

export interface SourceRead { source: string; status: "ok" | "error"; error?: string; events: Event[]; cursor: string }

const cut = (v: unknown, n: number) => (typeof v === "string" ? v.slice(0, n) : "");
const iso = (v: unknown): string | null => { const t = typeof v === "string" || typeof v === "number" ? Date.parse(String(v)) : NaN; return Number.isNaN(t) ? null : new Date(t).toISOString(); };
const ipOf = (v: unknown) => { const s = cut(v, 45); return /^[0-9a-fA-F:.]+$/.test(s) ? s : ""; };
const country = (v: unknown) => { const s = cut(v, 2).toUpperCase(); return /^[A-Z]{2}$/.test(s) ? s : ""; };
const id = (v: unknown) => cut(String(v ?? ""), 128).replace(/\s+/g, "") || createHash("sha256").update(JSON.stringify(v)).digest("hex").slice(0, 32);

/** Read or write, by the verb that starts the action name (a provider's own words). */
export function opOf(action: string): "read" | "write" | undefined {
  const a = action.trim().toLowerCase();
  if (/^(get|list|describe|read|view|search|export|download)\b/.test(a)) return "read";
  if (/^(add|create|update|delete|remove|set|put|attach|detach|disable|enable|reset|change|revoke|grant|consent|assign|restore|rotate|upload|patch|modify)\b/.test(a)) return "write";
  return undefined;
}

/** The detections' category for an action, from words the providers use. Order matters: a key added to an app is a
 *  token change, a role added to an app is a scope grant. */
export function categoryOf(action: string, target = ""): Category {
  const a = `${action} ${target}`.toLowerCase();
  if (/(stoplogging|delete ?trail|log ?(delivery|push|sink)|audit ?log|diagnostic ?setting|retention)/.test(a) && /(delete|disable|stop|update|remove|change)/.test(a)) return "audit_tamper";
  if (/(consent to application|app role assignment|delegated permission grant|oauth2? ?permission|authorize_api_client|domain_wide_delegation|add_application_to_allowlist|api client access)/.test(a)) return "scope_grant";
  if (/(credential|secret|password ?reset by admin|token|api ?key|access ?key|certificate|service principal credentials|ssh key|deploy key)/.test(a) && opOf(action) !== "read") return "token_change";
  if (/(role|\bmembers?\b|admin|privilege|permission|policy|conditional access|grant_admin|assign_role|unassign_role|delegated_admin)/.test(a) && opOf(action) !== "read") return "admin_role_change";
  return "";
}

function event(source: string, o: Partial<Event> & Pick<Event, "time" | "event_id" | "action">, selfIds: ReadonlySet<string>): Event {
  const action = cut(o.action, 256), resource = cut(o.resource ?? "", 512), actor = cut(o.actor ?? "", 256);
  const category = categoryOf(action, resource);
  const op = opOf(action);
  const self = actor !== "" && selfIds.has(actor.toLowerCase());
  return {
    schema: SCHEMA, time: o.time, source, event_id: o.event_id, class: o.class ?? "api_activity", actor, actor_type: o.actor_type ?? "unknown",
    ip: o.ip ?? "", action, resource, outcome: o.outcome ?? "unknown", summary: cut(o.summary ?? action, SUMMARY_MAX), ref: cut(o.ref ?? `${source}:${o.event_id}`, 512),
    user_agent: cut(o.user_agent ?? "", 512), country: o.country ?? "",
    raw: { ...(category ? { category } : {}), ...(op ? { op } : {}), ...(self ? { self: true as const } : {}) },
  };
}

// ── Microsoft Entra ──────────────────────────────────────────────────────────────────────────────────────────

export function entraAudit(v: Obj, selfIds: ReadonlySet<string>): Event | null {
  const time = iso(v.activityDateTime);
  if (!time) return null;
  const by = isObj(v.initiatedBy) ? v.initiatedBy : {};
  const user = isObj(by.user) ? by.user : null, app = isObj(by.app) ? by.app : null;
  const actor = str(user?.userPrincipalName) ?? str(app?.servicePrincipalId) ?? str(app?.appId) ?? str(app?.displayName) ?? "";
  const targets = arr(v.targetResources).filter(isObj);
  const target = targets.map((t) => str(t.userPrincipalName) ?? str(t.displayName) ?? str(t.id) ?? "").filter(Boolean).join(", ");
  const action = str(v.activityDisplayName) ?? str(v.operationType) ?? "";
  const result = str(v.result);
  const ev = event("entra_audit", {
    time, event_id: id(v.id), action, resource: target, class: /user|group|role|application|serviceprincipal/i.test(String(v.category ?? "")) ? "account_change" : "api_activity",
    actor, actor_type: user ? "user" : app ? "service" : "unknown", ip: ipOf(user?.ipAddress), outcome: result === "success" ? "success" : result === "failure" || result === "timeout" ? "failure" : "unknown",
    summary: `${actor || "someone"}: ${action}${target ? ` on ${target}` : ""}${result && result !== "success" ? ` (${result})` : ""}`,
  }, selfIds);
  return ev;
}

export function entraSignIn(v: Obj, selfIds: ReadonlySet<string>): Event | null {
  const time = iso(v.createdDateTime);
  if (!time) return null;
  const status = isObj(v.status) ? v.status : {};
  const code = typeof status.errorCode === "number" ? status.errorCode : null;
  const loc = isObj(v.location) ? v.location : {};
  const app = str(v.appDisplayName) ?? "";
  const upn = str(v.userPrincipalName) ?? "";
  return event("entra_signin", {
    time, event_id: id(v.id), action: "Sign-in", resource: app, class: "authentication", actor: upn, actor_type: "user", ip: ipOf(v.ipAddress),
    // The page's sample shows errorCode 0 on a successful sign-in; it does not define 0 as success [Unverified].
    outcome: code === 0 ? "success" : code === null ? "unknown" : "failure", country: country(loc.countryOrRegion),
    summary: `${upn || "someone"} signed in to ${app || "an application"}${code ? ` and failed (${cut(status.failureReason, 120) || code})` : ""}`,
  }, selfIds);
}

async function readEntra(api: RestApi, path: string, field: string, since: string, map: (v: Obj) => Event | null): Promise<{ events: Event[]; error?: string }> {
  const out: Event[] = [];
  let url: string | undefined = `${path}?$filter=${enc(`${field} ge ${since}`)}&$top=1000`;
  for (let page = 0; url && page < MAX_PAGES; page++) {
    const r = await api.get(url);
    if (r.status < 200 || r.status >= 300) return { events: out, error: `HTTP ${r.status}` };
    for (const v of odataValues(r.body) ?? []) { if (isObj(v)) { const e = map(v); if (e) out.push(e); } }
    url = odataNext(r);
  }
  return { events: out };
}

// ── Google Workspace ─────────────────────────────────────────────────────────────────────────────────────────

const params = (e: Obj) => Object.fromEntries(arr(e.parameters).filter(isObj).map((p) => [String(p.name ?? ""), p.value ?? p.boolValue ?? p.intValue ?? p.multiValue ?? ""]));

export function googleActivity(application: "admin" | "login", a: Obj, selfIds: ReadonlySet<string>): Event[] {
  const ident = isObj(a.id) ? a.id : {};
  const time = iso(ident.time);
  if (!time) return [];
  const actor = isObj(a.actor) ? a.actor : {};
  const email = str(actor.email) ?? str(actor.key) ?? "";
  const net = isObj(a.networkInfo) ? a.networkInfo : {};
  return arr(a.events).filter(isObj).map((e, i) => {
    const name = str(e.name) ?? "";
    const p = params(e);
    const target = String(p.USER_EMAIL ?? p.ROLE_NAME ?? p.GROUP_EMAIL ?? p.APPLICATION_NAME ?? p.SETTING_NAME ?? "").slice(0, 300);
    const login = application === "login";
    return event(`google_workspace:${application}`, {
      time, event_id: `${id(ident.uniqueQualifier)}-${i}`, action: name, resource: target, class: login ? "authentication" : "account_change",
      actor: email, actor_type: str(actor.callerType) === "KEY" ? "token" : "user", ip: ipOf(a.ipAddress), country: country(net.regionCode),
      outcome: login ? (/failure/i.test(name) ? "failure" : /success/i.test(name) ? "success" : "unknown") : "success",
      summary: `${email || "someone"}: ${name}${target ? ` ${target}` : ""}`,
    }, selfIds);
  });
}

async function readGoogle(api: RestApi, application: "admin" | "login", since: string, customer: string | undefined, selfIds: ReadonlySet<string>): Promise<{ events: Event[]; error?: string }> {
  const out: Event[] = [];
  let token: string | undefined;
  for (let page = 0; page < MAX_PAGES; page++) {
    const q = `startTime=${enc(since)}&maxResults=1000${customer ? `&customerId=${enc(customer)}` : ""}${token ? `&pageToken=${enc(token)}` : ""}`;
    const r = await api.get(`/admin/reports/v1/activity/users/all/applications/${application}?${q}`);
    if (r.status < 200 || r.status >= 300) return { events: out, error: `HTTP ${r.status}` };
    for (const a of isObj(r.body) ? arr(r.body.items) : []) if (isObj(a)) out.push(...googleActivity(application, a, selfIds));
    token = isObj(r.body) ? str(r.body.nextPageToken) : undefined;
    if (!token) break;
  }
  return { events: out };
}

// ── Cloudflare ───────────────────────────────────────────────────────────────────────────────────────────────

export function cloudflareAudit(v: Obj, selfIds: ReadonlySet<string>): Event | null {
  const action = isObj(v.action) ? v.action : {}, actor = isObj(v.actor) ? v.actor : {}, resource = isObj(v.resource) ? v.resource : {}, raw = isObj(v.raw) ? v.raw : {};
  const time = iso(action.time);
  if (!time) return null;
  const type = str(action.type) ?? "";
  const what = [str(resource.product), str(resource.type)].filter(Boolean).join(".");
  const name = `${what}${type ? `.${type}` : ""}` || "audit";
  const who = str(actor.email) ?? str(actor.token_name) ?? str(actor.id) ?? "";
  const kind = str(actor.type) ?? "";
  const verb = { create: "Create", update: "Update", delete: "Delete", view: "View" }[type] ?? type;
  const ev = event("cloudflare_audit", {
    time, event_id: id(v.id), action: `${verb} ${what}`.trim(), resource: cut(str(resource.id) ?? what, 512),
    class: /member|role|token|policy|access/i.test(what) ? "account_change" : "api_activity",
    actor: who, actor_type: kind === "user" ? (str(actor.context) === "api_token" ? "token" : "user") : kind === "system" || kind === "cloudflare_admin" ? "system" : "service",
    ip: ipOf(actor.ip_address), outcome: str(action.result) === "success" ? "success" : str(action.result) === "failure" ? "failure" : "unknown",
    user_agent: cut(raw.user_agent, 512), summary: `${who || "someone"}: ${name}${str(action.description) ? ` (${cut(action.description, 200)})` : ""}`,
  }, selfIds);
  return ev;
}

async function readCloudflare(api: CloudflareApi, account: string, since: string, before: string, selfIds: ReadonlySet<string>): Promise<{ events: Event[]; error?: string }> {
  const out: Event[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_PAGES; page++) {
    const r = await api.get(`/accounts/${enc(account)}/logs/audit?since=${enc(since)}&before=${enc(before)}&direction=asc&limit=1000${cursor ? `&cursor=${enc(cursor)}` : ""}`);
    if (!cfOk(r)) return { events: out, error: `HTTP ${r.status}` };
    for (const v of arr(resultOf(r))) if (isObj(v)) { const e = cloudflareAudit(v, selfIds); if (e) out.push(e); }
    const info = isObj(r.body) && isObj(r.body.result_info) ? r.body.result_info : {};
    cursor = str(info.cursor);
    if (!cursor) break;
  }
  return { events: out };
}

// ── The run ──────────────────────────────────────────────────────────────────────────────────────────────────

export interface Clients { entra?: RestApi | string; google?: RestApi | string; cloudflare?: CloudflareApi | string }
export interface ForwardOptions { sources: string[]; cloudflareAccounts: string[]; googleCustomer?: string; selfIds: string[]; now: Date; cursors: Record<string, string> }

/** Which of the configured sources this collector can forward, by forwarded source id. */
export const FORWARDS: Record<string, string[]> = {
  entra: ["entra_audit", "entra_signin"],
  google_workspace: ["google_workspace:admin", "google_workspace:login"],
  cloudflare: ["cloudflare_audit"],
};

export async function readAll(c: Clients, o: ForwardOptions): Promise<SourceRead[]> {
  const now = o.now.toISOString();
  const self = new Set(o.selfIds.map((s) => s.toLowerCase()).filter(Boolean));
  // From the cursor less the overlap, never more than 7 days back; a source never read starts an hour back.
  const start = (src: string) => {
    const c = Date.parse(o.cursors[src] ?? "");
    return new Date(Number.isNaN(c) ? o.now.getTime() - FIRST_LOOKBACK_MS : Math.max(c - OVERLAP_MS, o.now.getTime() - 7 * 86_400_000)).toISOString();
  };
  const out: SourceRead[] = [];
  const done = (source: string, r: { events: Event[]; error?: string } | string) =>
    out.push(typeof r === "string" ? { source, status: "error", error: r.slice(0, 300), events: [], cursor: o.cursors[source] ?? "" }
      : { source, status: r.error ? "error" : "ok", ...(r.error ? { error: r.error } : {}), events: r.events,
          cursor: r.error ? (o.cursors[source] ?? "") : now });
  const guard = async (source: string, f: () => Promise<{ events: Event[]; error?: string }>) => {
    try { done(source, await f()); } catch (e) { done(source, String((e as Error)?.message ?? e)); }
  };
  if (o.sources.includes("entra")) {
    const api = c.entra;
    for (const [src, path, field, map] of [["entra_audit", "/auditLogs/directoryAudits", "activityDateTime", entraAudit], ["entra_signin", "/auditLogs/signIns", "createdDateTime", entraSignIn]] as const) {
      if (typeof api !== "object" || api === null) done(src, api ?? "no Entra client");
      else await guard(src, () => readEntra(api, path, field, start(src), (v) => map(v, self)));
    }
  }
  if (o.sources.includes("google_workspace")) {
    const api = c.google;
    for (const app of ["admin", "login"] as const) {
      const src = `google_workspace:${app}`;
      if (typeof api !== "object" || api === null) done(src, api ?? "no Google client");
      else await guard(src, () => readGoogle(api, app, start(src), o.googleCustomer, self));
    }
  }
  if (o.sources.includes("cloudflare")) {
    const api = c.cloudflare;
    if (typeof api !== "object" || api === null) done("cloudflare_audit", api ?? "no Cloudflare client");
    else if (!o.cloudflareAccounts.length) done("cloudflare_audit", "no account id: give --account");
    else await guard("cloudflare_audit", async () => {
      const all: Event[] = [];
      for (const a of o.cloudflareAccounts) { const r = await readCloudflare(api, a, start("cloudflare_audit"), now, self); all.push(...r.events); if (r.error) return { events: all, error: r.error }; }
      return { events: all };
    });
  }
  return out;
}

/** The bodies to send: each at most MAX_PUSH_EVENTS rows, every one listing every source read (so a quiet source
 *  still reports that it was read). */
export function bodies(reads: SourceRead[], now: Date, cadenceMinutes: number): Uint8Array<ArrayBuffer>[] {
  const sources = reads.map((r) => ({ source: r.source, cadenceMinutes, status: r.status, ...(r.error ? { error: r.error } : {}) }));
  const events = reads.flatMap((r) => r.events);
  const chunks: Event[][] = [];
  for (let i = 0; i < events.length; i += MAX_PUSH_EVENTS) chunks.push(events.slice(i, i + MAX_PUSH_EVENTS));
  if (!chunks.length) chunks.push([]);
  return chunks.map((ev) => new TextEncoder().encode(JSON.stringify({ format: EVENTS_FORMAT, issuedAt: now.toISOString(), nonce: randomUUID(),
    collector: { version: COLLECTOR_VERSION }, sources, events: ev })) as Uint8Array<ArrayBuffer>);
}

export function readState(dir: string): Record<string, string> {
  const p = join(dir, STATE_FILE);
  if (!existsSync(p)) return {};
  try { const j = JSON.parse(readFileSync(p, "utf8")) as unknown; return isObj(j) && isObj(j.cursors) ? Object.fromEntries(Object.entries(j.cursors).filter(([, v]) => typeof v === "string")) as Record<string, string> : {}; }
  catch { return {}; }
}

export function writeState(dir: string, cursors: Record<string, string>, now: Date): void {
  writePrivate(join(dir, STATE_FILE), JSON.stringify({ updatedAt: now.toISOString(), cursors }, null, 1));
}
