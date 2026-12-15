// Cisco Duo over the Admin API (GET only), with an Admin API application that holds read permissions only, in DUO_IKEY,
// DUO_SKEY and DUO_API_HOST (2026-12-14, soc2-iso-full P08).
//
// From Duo's Admin API page (https://duo.com/docs/adminapi, "Last updated: December 10th, 2026") and its policy and
// administration pages, read 2026-12-14:
//   Signing. "v5 signing is the preferred authentication method"; the Policies v2 API "requires v5 signing". The canonical
//     string is seven lines joined by "\n": the Date header (RFC 2822), the method in capitals, the host in lower case, the
//     path, the query (key=value, sorted by key, joined by &, percent-encoded with only A-Z a-z 0-9 _ . ~ - left as they are,
//     upper-case hex), the SHA-512 of the body (a GET has none) and the SHA-512 of the extra X-Duo- headers (none here),
//     both in lower-case hex. The signature is the lower-case hex HMAC-SHA512 of it under the secret key, sent as
//     Authorization: Basic base64(ikey:signature). https://duo.com/docs/adminapi#authentication
//   Permissions. "Grant resource - Read" reads users, groups and every policy endpoint; "Grant administrators - Read" (with
//     resource read) reads administrators. "Grant settings" is the only one that reads /admin/v1/settings and it can also
//     change them, so it is never asked for. The Admin API comes with the Essentials, Advantage and Premier plans.
//   GET /admin/v1/users?limit=300&offset=   status ("active", "bypass", "disabled", "locked out", "pending deletion"),
//     is_enrolled ("true if the user has a phone, hardware token, U2F token, WebAuthn security key, or other WebAuthn method").
//     The group's status "may override the individual user's status", and is not shown in the user's record, so groups are
//     read too: GET /admin/v1/groups?limit=100, status "Active", "Bypass" or "Disabled".
//   GET /admin/v2/policies?limit=100&offset=  each policy's is_global_policy and sections. new_user.new_user_behavior is
//     enroll, no-mfa or deny; authentication_policy.user_auth_behavior is enforce, bypass or deny; trusted_endpoints.
//     trusted_endpoint_checking is allow-all, require-trusted or not-configured. A custom policy lists only the sections it
//     sets; a missing one takes the global policy's value. The list's example shows a bare array, so both shapes are read.
//     https://duo.com/docs/adminapi#retrieve-policies , https://duo.com/docs/adminapi#policy-section-data
//   GET /admin/v1/admins?limit=500&offset=  role_id (owner, service_manager, …; role is the older name of it). Not
//     available to customers provisioned through Cisco Security Cloud Control after 2026-05-11: then skipped.
//   Answers: {"stat":"OK","response":…,"metadata":{"next_offset":…}}; a failure {"stat":"FAIL","code","message"}. A 429
//     carries code 42901; no general rate is published. Values come back as strings unless the page says otherwise.
//
// Personal data: a user is counted, never named.

import { createHash, createHmac } from "node:crypto";
import type { Result, Source, SourceContext } from "../types.ts";
import {
  Emitter, firstIds, intOpt, isObj, ok, optStr, realSleep, redact, str, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const DUO_ENV = { ikey: "DUO_IKEY", skey: "DUO_SKEY", host: "DUO_API_HOST" } as const;
export const DEFAULTS = { maxOwners: 2, maxPages: 200 } as const;
export const DUO_CHECKS = ["new_users_must_enroll", "mfa_not_bypassed_by_policy", "no_bypass_users", "active_users_enrolled", "owners_limited", "trusted_endpoints_required"] as const;
type C = (typeof DUO_CHECKS)[number];
export const HOST = /^api-[a-z0-9]{1,16}\.duosecurity\.com$/;
const EMPTY_SHA512 = createHash("sha512").update("").digest("hex");

/** Percent-encoding as Duo signs it: only A-Z a-z 0-9 _ . ~ - stay as they are, hex in capitals. */
export const duoEncode = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
/** The query in Duo's canonical order. */
export const canonQuery = (params: Record<string, string>) => Object.keys(params).sort().map((k) => `${duoEncode(k)}=${duoEncode(params[k])}`).join("&");

/** The Authorization value for one GET, v5 signing. */
export function signV5(o: { ikey: string; skey: string; host: string; date: string; path: string; query: string }): string {
  const canon = [o.date, "GET", o.host.toLowerCase(), o.path, o.query, EMPTY_SHA512, EMPTY_SHA512].join("\n");
  const sig = createHmac("sha512", o.skey).update(canon).digest("hex");
  return `Basic ${Buffer.from(`${o.ikey}:${sig}`).toString("base64")}`;
}

/** RFC 2822 date, as Duo's reference implementation writes it (email.utils.formatdate). */
export const rfc2822 = (d: Date) => d.toUTCString().replace("GMT", "-0000");

export function duoFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch, clock: () => Date = () => new Date()): RestApi | string {
  const ikey = env[DUO_ENV.ikey], skey = env[DUO_ENV.skey], host = env[DUO_ENV.host]?.trim().toLowerCase();
  if (!ikey || !skey || !host) return `${DUO_ENV.ikey}, ${DUO_ENV.skey} and ${DUO_ENV.host} are not all set`;
  if (!HOST.test(host)) return `${DUO_ENV.host} is not a Duo API host such as api-1a2b3c4d.duosecurity.com`;
  return {
    async get(url: string) {
      // Paths only, signed one by one: a next-page link is never followed blindly, so the key never leaves this host.
      if (/^https?:\/\//i.test(url)) return { status: 0, headers: {}, body: { message: "refused an absolute URL; this client reads one Duo host by path" } };
      const u = new URL(url, `https://${host}`);
      const params: Record<string, string> = {};
      u.searchParams.forEach((v, k) => { params[k] = v; });
      const query = canonQuery(params), date = rfc2822(clock());
      const res = await fetchFn(`https://${host}${u.pathname}${query ? `?${query}` : ""}`, { method: "GET", headers: { accept: "application/json", date,
        authorization: signV5({ ikey, skey, host, date, path: u.pathname, query }) } });
      const headers: Record<string, string> = {};
      res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
      const text = (await res.text()).split(skey).join("[redacted]");
      let body: unknown = text;
      try { body = text ? JSON.parse(text) : null; } catch { /* keep text */ }
      return { status: res.status, headers, body };
    },
  };
}

/** Every item of a Duo list, read by limit and offset; the response's own array or a bare one. */
async function duoAll(api: RestApi, path: string, limit: number): Promise<{ items: Obj[]; truncated: boolean } | { error: HttpResponse }> {
  const items: Obj[] = [];
  let offset: number | undefined = 0;
  for (let page = 0; offset !== undefined; page++) {
    if (page >= DEFAULTS.maxPages) return { items, truncated: true };
    const r = await api.get(`${path}?limit=${limit}&offset=${offset}`);
    const b = r.body;
    const got = Array.isArray(b) ? b : isObj(b) && b.stat === "OK" && Array.isArray(b.response) ? b.response : undefined;
    if (!ok(r) || !got) return { error: r };
    items.push(...got.filter(isObj));
    const n = isObj(b) && isObj(b.metadata) ? Number(b.metadata.next_offset) : NaN;
    offset = Number.isInteger(n) && n > offset! ? n : undefined;
  }
  return { items, truncated: false };
}

const section = (p: Obj, name: string): Obj | undefined => (isObj(p.sections) && isObj(p.sections[name]) ? p.sections[name] as Obj : undefined);
const pname = (p: Obj) => str(p.policy_name) ?? str(p.policy_key) ?? "?";
const isTrue = (v: unknown) => v === true || v === "true";

export const duo: Source = {
  name: "duo",
  options: {
    "duo-max-owners": { type: "string", help: `Duo administrators with the Owner role allowed at most (default ${DEFAULTS.maxOwners})` },
    "duo-require-trusted-endpoints": { type: "boolean", help: "judge whether the global policy lets in only trusted endpoints (it needs a device management system joined to Duo); give it if your policy asks for managed devices" },
  },
  emits: DUO_CHECKS.map((c) => `duo.${c}`),
  describe: (_opts) => "Duo account (Admin API, read permissions, GET only)",
  async run(ctx: SourceContext): Promise<Result[]> {
    const o = ctx.opts;
    const out = new Emitter<C>("duo", `duo account ${ctx.env[DUO_ENV.host]?.trim().toLowerCase() ?? "(none)"}`);
    const given = ctx.clients.duo as RestApi | null | undefined;
    const built = given !== undefined ? given : duoFromEnv(ctx.env);
    if (!built || typeof built === "string") { out.skipAll(DUO_CHECKS, typeof built === "string" ? built : `${DUO_ENV.ikey} is not set`); return out.results; }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const done = () => redact(out.results, [ctx.env[DUO_ENV.skey]]);

    // Policies: the global one, then each custom one with the global value standing in for a section it leaves out.
    const pol = await duoAll(api, "/admin/v2/policies", 100);
    const policyChecks = ["new_users_must_enroll", "mfa_not_bypassed_by_policy", "trusted_endpoints_required"] as const;
    if ("error" in pol) for (const c of policyChecks) out.skip(c, pol.error, "policies");
    else {
      const global = pol.items.find((p) => isTrue(p.is_global_policy));
      const read = { method: "config-read" as const, itemsRead: pol.items.length, complete: !pol.truncated };
      if (!global) out.skipAll(policyChecks, "the global policy is not shown among the policies");
      else {
        const eff = (p: Obj, sec: string, key: string) => str(section(p, sec)?.[key]) ?? str(section(global, sec)?.[key]);
        const judge = (c: C, sec: string, key: string, bad: string, says: string) => {
          const unknown = pol.items.filter((p) => eff(p, sec, key) === undefined), weak = pol.items.filter((p) => eff(p, sec, key) === bad);
          if (unknown.length && !weak.length) out.add(c, "skipped", `${sec}.${key} is not shown for ${unknown.length} of ${pol.items.length} polic(ies)${firstIds(unknown.map(pname))}`, out.resource, read);
          else out.add(c, weak.length ? "fail" : "pass", `${pol.items.length} polic(ies), the global one included; ${weak.length} ${says}${firstIds(weak.map(pname))}; none allowed`, out.resource, read);
        };
        judge("new_users_must_enroll", "new_user", "new_user_behavior", "no-mfa", "let a user who has not enrolled in without a second factor (new_user_behavior no-mfa)");
        judge("mfa_not_bypassed_by_policy", "authentication_policy", "user_auth_behavior", "bypass", "skip the second factor (user_auth_behavior bypass)");
        const te = str(section(global, "trusted_endpoints")?.trusted_endpoint_checking);
        if (o["duo-require-trusted-endpoints"] !== true) out.add("trusted_endpoints_required", "skipped", "not judged: letting in only managed devices needs a device management system joined to Duo; give --duo-require-trusted-endpoints if your policy asks for it", out.resource, read);
        else if (!te) out.add("trusted_endpoints_required", "skipped", "trusted_endpoints.trusted_endpoint_checking is not shown for the global policy", out.resource, read);
        else out.add("trusted_endpoints_required", te === "require-trusted" ? "pass" : "fail", `the global policy's trusted_endpoint_checking is ${te}; require-trusted required`, out.resource, read);
      }
    }

    const users = await duoAll(api, "/admin/v1/users", 300);
    const groups = await duoAll(api, "/admin/v1/groups", 100);
    if ("error" in users) { out.skip("no_bypass_users", users.error, "users"); out.skip("active_users_enrolled", users.error, "users"); }
    else {
      const read = { method: "config-read" as const, itemsRead: users.items.length, complete: !users.truncated };
      const bypass = users.items.filter((u) => str(u.status) === "bypass").length;
      if ("error" in groups) out.skip("no_bypass_users", groups.error, "groups (a group in bypass puts its members in bypass)");
      else {
        const bg = groups.items.filter((g) => str(g.status)?.toLowerCase() === "bypass").map((g) => str(g.name) ?? str(g.group_id) ?? "?");
        out.add("no_bypass_users", bypass || bg.length ? "fail" : "pass", `${users.items.length} user(s), ${bypass} in bypass; ${groups.items.length} group(s), ${bg.length} in bypass${firstIds(bg)}; none allowed`, out.resource, { ...read, complete: read.complete && !groups.truncated });
      }
      const active = users.items.filter((u) => str(u.status) === "active");
      const shown = (u: Obj) => u.is_enrolled !== undefined && u.is_enrolled !== null;
      const unknown = active.filter((u) => !shown(u)), none = active.filter((u) => shown(u) && !isTrue(u.is_enrolled));
      if (!active.length) out.add("active_users_enrolled", "skipped", "no active user is shown", out.resource, read);
      else if (unknown.length) out.add("active_users_enrolled", "skipped", `is_enrolled is not shown for ${unknown.length} of ${active.length} active user(s)`, out.resource, read);
      else out.add("active_users_enrolled", none.length ? "fail" : "pass", `${active.length} active user(s), ${none.length} with no second factor enrolled; every one required`, out.resource, read);
    }

    const adm = await duoAll(api, "/admin/v1/admins", 500);
    const maxOwners = intOpt(o["duo-max-owners"], DEFAULTS.maxOwners);
    if ("error" in adm) out.skip("owners_limited", adm.error, "administrators (not offered to accounts provisioned through Cisco Security Cloud Control since 2026-05-11)");
    else {
      const live = adm.items.filter((a) => str(a.status) !== "Disabled" && str(a.status) !== "Expired");
      const roleOf = (a: Obj) => (str(a.role_id) ?? str(a.role))?.toLowerCase();
      if (live.some((a) => roleOf(a) === undefined)) out.add("owners_limited", "skipped", "no administrator shows a role: the plan has no administrative roles, and on Duo Free every administrator is an Owner");
      else {
        const owners = live.filter((a) => roleOf(a) === "owner").length;
        out.add("owners_limited", owners <= maxOwners ? "pass" : "fail", `${owners} Owner(s) among ${live.length} active administrator(s); at most ${maxOwners} allowed (--duo-max-owners)`, out.resource, { method: "config-read", itemsRead: adm.items.length, complete: !adm.truncated });
      }
    }
    return done();
  },
};
