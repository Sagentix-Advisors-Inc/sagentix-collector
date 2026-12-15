// A HubSpot account over its public API (GET only), with a service key that holds two read scopes, in HUBSPOT_SERVICE_KEY
// (2026-12-14, soc2-iso-full P08).
//
// From HubSpot's pages, read 2026-12-14:
//   Key. "As of October 26, 2026, legacy private apps can no longer be created"
//     (developers.hubspot.com/docs/apps/legacy-apps/private-apps/overview). A service key replaces one for a tool that only
//     reads: Development, Keys, Service keys, Create service key; Bearer header; rotation every 3, 6 or 12 months.
//     developers.hubspot.com/docs/apps/developer-platform/build-apps/authentication/account-service-keys
//     Scopes settings.users.read and account-info.security.read, both "Available to all accounts", both read only.
//     Whether a service key may hold account-info.security.read is not said on its page: a refusal is skipped, never failed.
//   GET /settings/users/2026-09            results[] of id, email, superAdmin, roleIds. settings.users.read.
//   GET /account-info/2026-09/activity/login   results[] of loginAt (ISO 8601), loginSucceeded, userId; the last 90 days.
//     account-info.security.read.
//   GET /account-info/2026-09/activity/audit-logs   Enterprise only. account-info.security.read.
//   Paging: paging.next.after, "omitted or empty on the last page"; no limit maximum is documented, so 100 is asked.
//     developers.hubspot.com/docs/api-reference/latest/account/settings/user-provisioning/get-users.md ,
//     .../account/audit-logs/get-login.md , .../account/audit-logs/get-audit-logs.md
//
// Not read, and why. No API shows whether two-factor sign-in or single sign-on is required: Starter, Professional and
// Enterprise accounts require two-factor sign-in for everyone and cannot turn it off
// (knowledge.hubspot.com/account-security/set-up-two-factor-authentication-for-your-hubspot-login), and single sign-on's
// state is known only from change events. No API lists the connected apps or the keys with their scopes. A user record
// carries no active or deactivated field: whether a deactivated user is still listed is not said, so the dormant check
// names what it saw. These stay screenshots.
//
// Personal data: users are counted, never named.

import type { Result, Source, SourceContext } from "../types.ts";
import {
  DAY_MS, Emitter, enc, fetchRest, getAll, intOpt, isObj, listRead, ok, realSleep, redact, str, withRetry,
  type HttpResponse, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const HUBSPOT_BASE = "https://api.hubapi.com";
export const HUBSPOT_ENV = { key: "HUBSPOT_SERVICE_KEY" } as const;
export const DEFAULTS = { maxSuperAdmins: 3, dormantDays: 90 } as const;
export const HUBSPOT_CHECKS = ["super_admins_limited", "users_not_dormant", "audit_log_available"] as const;
type C = (typeof HUBSPOT_CHECKS)[number];

export function hubspotFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch): RestApi | string {
  const key = env[HUBSPOT_ENV.key];
  if (!key) return `${HUBSPOT_ENV.key} is not set`;
  return fetchRest({ base: HUBSPOT_BASE, fetchFn, headers: async () => ({ authorization: `Bearer ${key}` }) });
}

export const USERS = "/settings/users/2026-09?limit=100", LOGINS = "/account-info/2026-09/activity/login?limit=100", AUDIT = "/account-info/2026-09/activity/audit-logs?limit=1";
const results = (b: unknown) => (isObj(b) && Array.isArray(b.results) ? b.results : undefined);
const nextOf = (path: string) => (r: HttpResponse) => {
  const a = isObj(r.body) && isObj(r.body.paging) && isObj(r.body.paging.next) ? str(r.body.paging.next.after) : undefined;
  return a ? `${path}&after=${enc(a)}` : undefined;
};

export const hubspot: Source = {
  name: "hubspot",
  options: {
    "hubspot-max-super-admins": { type: "string", help: `Super Admins allowed at most (default ${DEFAULTS.maxSuperAdmins})` },
    "hubspot-dormant-days": { type: "string", help: `days without a successful sign-in before a user counts as dormant (default and most HubSpot keeps: ${DEFAULTS.dormantDays})` },
  },
  emits: HUBSPOT_CHECKS.map((c) => `hubspot.${c}`),
  describe: () => "HubSpot account (public API, service key with read scopes, GET only)",
  async run(ctx: SourceContext): Promise<Result[]> {
    const o = ctx.opts;
    const out = new Emitter<C>("hubspot", "hubspot account");
    const given = ctx.clients.hubspot as RestApi | null | undefined;
    const built = given !== undefined ? given : hubspotFromEnv(ctx.env);
    if (!built || typeof built === "string") { out.skipAll(HUBSPOT_CHECKS, typeof built === "string" ? built : `${HUBSPOT_ENV.key} is not set`); return out.results; }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const done = () => redact(out.results, [ctx.env[HUBSPOT_ENV.key]]);

    const u = await getAll(api, USERS, results, nextOf(USERS));
    if ("error" in u) { out.skip("super_admins_limited", u.error, "users"); out.skip("users_not_dormant", u.error, "users"); }
    else {
      const users = u.items.filter(isObj), read = listRead(u);
      const max = intOpt(o["hubspot-max-super-admins"], DEFAULTS.maxSuperAdmins), supers = users.filter((x) => x.superAdmin === true).length;
      if (!users.length) out.add("super_admins_limited", "skipped", "no user is shown to this key", out.resource, read);
      else out.add("super_admins_limited", supers <= max ? "pass" : "fail", `${supers} Super Admin(s) among ${users.length} user(s); at most ${max} allowed (--hubspot-max-super-admins)`, out.resource, read);

      // HubSpot keeps 90 days of sign-ins: a longer window cannot be judged.
      const days = Math.min(intOpt(o["hubspot-dormant-days"], DEFAULTS.dormantDays), DEFAULTS.dormantDays), since = ctx.now.getTime() - days * DAY_MS;
      const l = await getAll(api, LOGINS, results, nextOf(LOGINS));
      if ("error" in l) out.skip("users_not_dormant", l.error, "sign-in history (the key needs account-info.security.read)");
      else {
        const seen = new Set(l.items.filter(isObj).filter((x) => x.loginSucceeded === true && Date.parse(String(x.loginAt ?? "")) >= since).map((x) => String(x.userId)));
        const idle = users.filter((x) => !seen.has(String(x.id))).length;
        if (!users.length) out.add("users_not_dormant", "skipped", "no user is shown to this key", out.resource, read);
        else out.add("users_not_dormant", idle ? "fail" : "pass", `${users.length} user(s) listed, ${idle} without a successful sign-in in the last ${days} days; none allowed (a deactivated user still listed counts too: remove it)`, out.resource,
          { method: "log-sample", itemsRead: l.items.length, complete: !l.truncated && !u.truncated });
      }
    }

    const a = await api.get(AUDIT);
    if (a.status === 403) out.add("audit_log_available", "skipped", "HTTP 403: the audit log comes with Enterprise, and the key needs account-info.security.read", out.resource, { method: "config-read", apiError: { status: 403, message: "audit log not available to this account or key" } });
    else if (!ok(a) || !results(a.body)) out.skip("audit_log_available", a, "the audit log");
    else out.add("audit_log_available", results(a.body)!.length ? "pass" : "fail", results(a.body)!.length ? "the audit log is readable and holds entries" : "the audit log is readable but empty");
    return done();
  },
};
