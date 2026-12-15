// Splunk (Cloud Platform or Enterprise) over the REST API on the management port (GET only), with a token of a user whose
// role holds no write capability, in SPLUNK_TOKEN (2026-12-14, soc2-iso-full P08).
//
// Stéphane, 2026-12-14: only what a read-only role can read is collected. Listing users needs edit_user, the SAML settings
// change_authentication and the Admin Config Service's index list indexes_edit, and each of them can also change what it
// reads; a search is always a POST. So users, single sign-on and which hosts or sourcetypes went quiet stay guided uploads.
//
// From Splunk's pages (help.splunk.com, 10.8 for Splunk Cloud Platform, read 2026-12-14):
//   Access. Splunk Cloud opens port 8089 only after the customer adds the collector's address to the search-api allow list
//     (Admin Config Service) or asks support; a free trial cannot use the REST API. Address https://<stack>.splunkcloud.com:8089.
//     .../rest-api-tutorials/access-requirements-and-limitations-for-the-splunk-cloud-platform-rest-api
//   Token. Authorization: Bearer <token>; made under Settings, Tokens, for the collector's user. .../use-authentication-tokens
//   GET /services/authorization/roles?output_mode=json&count=0   no capability stated. entry[].name,
//     entry[].content.capabilities, imported_capabilities.
//   GET /services/data/indexes?output_mode=json&count=0&datatype=all   "By default, all users can list all indexes".
//     entry[].content.maxTime ("ISO8601 timestamp of the newest event time in the index"), totalEventCount, disabled,
//     isInternal, frozenTimePeriodInSecs. Documented for Splunk Enterprise; on Splunk Cloud the introspection group is not
//     in the supported list, so a refusal there is skipped, never failed.
//   Answers carry entry[] and paging {total, perPage, offset}; count=0 asks for all.
//
// The capabilities that make a role an administrator here: admin_all_objects, edit_user, edit_roles, change_authentication
// (each described on .../define-roles-on-the-splunk-platform-with-capabilities as letting a role change users, roles,
// authentication or every object).
//   https://help.splunk.com/en/splunk-cloud-platform/administer/manage-users-and-security/10.8/manage-splunk-platform-users-and-
//   roles/define-roles-on-the-splunk-platform-with-capabilities (read 2026-12-14)
//   https://help.splunk.com/en/splunk-cloud-platform/administer/admin-manual/10.8/manage-your-indexes-and-data-in-splunk-cloud-
//   platform/manage-splunk-cloud-platform-indexes (read 2026-12-14)

import type { Result, Source, SourceContext } from "../types.ts";
import {
  DAY_MS, Emitter, arr, fetchRest, firstIds, intOpt, isObj, ok, optList, optStr, realSleep, redact, str, withRetry,
  type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const SPLUNK_ENV = { token: "SPLUNK_TOKEN" } as const;
export const DEFAULTS = { quietHours: 24, retentionDays: 365 } as const;
export const SPLUNK_CHECKS = ["admin_roles_limited", "indexes_receiving", "index_retention"] as const;
type C = (typeof SPLUNK_CHECKS)[number];
export const ADMIN_CAPS = ["admin_all_objects", "edit_user", "edit_roles", "change_authentication"] as const;
/** Splunk's own administrator roles; any other role holding an admin capability must be named on purpose. */
export const BUILTIN_ADMIN = ["admin", "sc_admin"] as const;
export const ROLES = "/services/authorization/roles?output_mode=json&count=0", INDEXES = "/services/data/indexes?output_mode=json&count=0&datatype=all";

/** The management address: https, a host and an optional port, nothing after it. */
export function splunkUrl(v: unknown): string | undefined {
  const raw = optStr(v);
  if (!raw) return undefined;
  let u: URL;
  try { u = new URL(raw); } catch { return undefined; }
  return u.protocol === "https:" && !u.username && !u.password && !u.search && !u.hash && u.pathname === "/" ? u.origin : undefined;
}

export function splunkFromEnv(env: NodeJS.ProcessEnv, base: string, fetchFn: typeof fetch = fetch): RestApi | string {
  const token = env[SPLUNK_ENV.token];
  if (!token) return `${SPLUNK_ENV.token} is not set`;
  return fetchRest({ base, fetchFn, headers: async () => ({ authorization: `Bearer ${token}` }) });
}

const entries = (b: unknown) => (isObj(b) && Array.isArray(b.entry) ? b.entry.filter(isObj) : undefined);
const content = (e: Obj): Obj => (isObj(e.content) ? e.content : {});
const truthy = (v: unknown) => v === true || v === 1 || v === "1" || v === "true";

export const splunk: Source = {
  name: "splunk",
  options: {
    "splunk-url": { type: "string", help: "management address, such as https://acme.splunkcloud.com:8089" },
    "splunk-admin-role": { type: "string", multiple: true, help: "a role besides admin and sc_admin that holds administrator capabilities on purpose (repeatable)" },
    "splunk-index": { type: "string", multiple: true, help: "index that must keep receiving events and be kept long enough (repeatable; default every non-internal index holding events)" },
    "splunk-quiet-hours": { type: "string", help: `hours without a new event before an index counts as quiet (default ${DEFAULTS.quietHours})` },
    "splunk-retention-days": { type: "string", help: `days each index must keep events at least (default ${DEFAULTS.retentionDays})` },
  },
  emits: SPLUNK_CHECKS.map((c) => `splunk.${c}`),
  describe: (opts) => `Splunk at ${splunkUrl(opts["splunk-url"]) ?? "(none)"} (REST API, a role with no write capability, GET only)`,
  async run(ctx: SourceContext): Promise<Result[]> {
    const o = ctx.opts, url = splunkUrl(o["splunk-url"]);
    const out = new Emitter<C>("splunk", `splunk ${url ?? optStr(o["splunk-url"]) ?? "(none)"}`);
    if (!url) { out.skipAll(SPLUNK_CHECKS, "--splunk-url is not given as an https address such as https://acme.splunkcloud.com:8089"); return out.results; }
    const given = ctx.clients.splunk as RestApi | null | undefined;
    const built = given !== undefined ? given : splunkFromEnv(ctx.env, url);
    if (!built || typeof built === "string") { out.skipAll(SPLUNK_CHECKS, typeof built === "string" ? built : `${SPLUNK_ENV.token} is not set`); return out.results; }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const done = () => redact(out.results, [ctx.env[SPLUNK_ENV.token]]);

    const r = await api.get(ROLES);
    const roles = ok(r) ? entries(r.body) : undefined;
    if (!roles) out.skip("admin_roles_limited", r, "roles");
    else if (!roles.some((e) => Array.isArray(content(e).capabilities))) out.add("admin_roles_limited", "skipped", "no role shows its capabilities to this token; nothing to judge");
    else {
      const allowed = new Set([...BUILTIN_ADMIN, ...optList(o["splunk-admin-role"]).map((x) => x.toLowerCase())]);
      const admin = roles.filter((e) => { const c = content(e); return [...arr(c.capabilities), ...arr(c.imported_capabilities)].some((x) => (ADMIN_CAPS as readonly string[]).includes(String(x))); });
      const extra = admin.map((e) => str(e.name) ?? "?").filter((n) => !allowed.has(n.toLowerCase()));
      out.add("admin_roles_limited", extra.length ? "fail" : "pass", `${roles.length} role(s), ${admin.length} holding an administrator capability (${ADMIN_CAPS.join(", ")}), ${extra.length} beyond admin and sc_admin not named as intended${firstIds(extra)} (--splunk-admin-role); who holds each role is not readable without edit_user`, out.resource, { method: "config-read", itemsRead: roles.length, complete: true });
    }

    const ix = await api.get(INDEXES);
    const list = ok(ix) ? entries(ix.body) : undefined;
    if (!list) { for (const c of ["indexes_receiving", "index_retention"] as const) out.skip(c, ix, "indexes (Splunk Cloud may not offer this list on port 8089)"); return done(); }
    const named = optList(o["splunk-index"]).map((x) => x.toLowerCase());
    const byName = new Map(list.map((e) => [String(e.name ?? "").toLowerCase(), e]));
    const missing = named.filter((n) => !byName.has(n));
    const judged = named.length ? named.filter((n) => byName.has(n)).map((n) => byName.get(n)!)
      : list.filter((e) => { const c = content(e); return !truthy(c.isInternal) && !truthy(c.disabled) && !String(e.name ?? "").startsWith("_") && Number(c.totalEventCount) > 0; });
    const read = { method: "config-read" as const, itemsRead: list.length, complete: true };
    const lost = missing.length ? `; ${missing.length} index(es) named but not found${firstIds(missing)}` : "";
    if (!judged.length && !missing.length) { out.skipAll(["indexes_receiving", "index_retention"], "no index outside Splunk's own holds events; nothing to judge"); return done(); }

    const hours = intOpt(o["splunk-quiet-hours"], DEFAULTS.quietHours), since = ctx.now.getTime() - hours * 3_600_000;
    const quiet = judged.filter((e) => { const t = Date.parse(String(content(e).maxTime ?? "")); return !(t >= since); }).map((e) => String(e.name));
    out.add("indexes_receiving", quiet.length || missing.length ? "fail" : "pass", `${judged.length} index(es) judged, ${quiet.length} with no event in the last ${hours} h${firstIds(quiet)}${lost}; a new event in each required (--splunk-quiet-hours)`, out.resource, read);

    const days = intOpt(o["splunk-retention-days"], DEFAULTS.retentionDays);
    const keep = (e: Obj) => Number(content(e).frozenTimePeriodInSecs);
    const unknown = judged.filter((e) => !Number.isFinite(keep(e))), short = judged.filter((e) => Number.isFinite(keep(e)) && keep(e) * 1000 < days * DAY_MS).map((e) => `${String(e.name)} ${Math.floor(keep(e) / 86_400)} d`);
    if (unknown.length && !short.length && !missing.length) out.add("index_retention", "skipped", `frozenTimePeriodInSecs is not shown for ${unknown.length} of ${judged.length} index(es)${firstIds(unknown.map((e) => String(e.name)))} ; on Splunk Cloud, searchable retention is set in the Admin Config Service, which needs indexes_edit`, out.resource, read);
    else out.add("index_retention", short.length || missing.length ? "fail" : "pass", `${judged.length} index(es) judged, ${short.length} keeping events less than ${days} days${firstIds(short)}${unknown.length ? `, ${unknown.length} not shown` : ""}${lost}; ${days} days required (--splunk-retention-days)`, out.resource, read);
    return done();
  },
};
