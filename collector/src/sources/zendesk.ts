// A Zendesk account over the Support API (GET only), with an OAuth confidential client of an admin, limited to read
// scopes, in ZENDESK_CLIENT_ID and ZENDESK_CLIENT_SECRET (2026-12-14, soc2-iso-full P08).
//
// From Zendesk's pages, read 2026-12-14:
//   Token. POST https://{subdomain}.zendesk.com/oauth/tokens with grant_type client_credentials, client_id, client_secret
//     and scope, as JSON or a form; the scope is always sent, since one left out "defaults it to read write". The answer
//     holds access_token and, in the migration guide's example, expires_in 1800 (the reference page's example leaves it out, so 1800 is assumed); no refresh token, so
//     the collector asks again when it ends. https://developer.zendesk.com/api-reference/ticketing/oauth/grant_type_tokens/ ,
//     https://developer.zendesk.com/documentation/authentication/oauth-migration/
//   Scopes. read, security:read ("View security and sign-in settings … Read only"), account_settings:read, users:read.
//     The OAuth client list needs the broad read scope, which reaches every GET of the account; nothing narrower is
//     documented. Security settings, the OAuth clients and the audit log are "Allowed For Admins", so the client belongs to
//     an admin. API tokens are not used: unscoped, and "permanently deactivated on April 30, 2027".
//   GET /api/v2/security_settings     authentication.agent.enforce_sso, authentication.agent.two_factor_enforce (in the field
//     table, missing from the sample: a missing one is not shown, never false), ip.ip_restriction_enabled.
//     https://developer.zendesk.com/api-reference/ticketing/account-configuration/security_settings/
//   GET /api/v2/account/settings      settings.api.api_token_access ("true" in the sample, a boolean in the table: both read),
//     settings.tickets.private_attachments ("Users must sign in to access attachments").
//     https://developer.zendesk.com/api-reference/ticketing/account-configuration/account_settings/
//   GET /api/v2/users?role[]=admin&page[size]=100   users[].active, suspended. https://developer.zendesk.com/api-reference/ticketing/users/users/
//   GET /api/v2/oauth/clients?page[size]=100        clients[].scopes (empty means unrestricted).
//     https://developer.zendesk.com/api-reference/ticketing/oauth/oauth_clients/
//   GET /api/v2/audit_logs?page[size]=1             Enterprise only; a 403 means the plan or the role, never a failed control.
//     https://developer.zendesk.com/api-reference/ticketing/account-configuration/audit_logs/
//   Paging: links.next while meta.has_more. https://developer.zendesk.com/api-reference/introduction/pagination/
//
// Not read: the API token list (no documented endpoint), automatic redaction (credit card numbers, privacy add-on
// triggers) and attachment expiry: no read field is documented. They stay a screenshot.
//
// Personal data: an admin is counted, never named; an OAuth client is named by its name.

import type { Result, Source, SourceContext } from "../types.ts";
import { cachedToken, tokenGrant } from "./oauth.ts";
import {
  Emitter, fetchRest, firstIds, getAll, intOpt, isObj, listRead, ok, optStr, realSleep, redact, str, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const ZENDESK_ENV = { client: "ZENDESK_CLIENT_ID", secret: "ZENDESK_CLIENT_SECRET" } as const;
export const ZENDESK_SCOPE = "read security:read account_settings:read users:read";
export const DEFAULTS = { maxAdmins: 3 } as const;
export const ZENDESK_CHECKS = ["agents_sso_enforced", "agents_2fa_required", "admins_limited", "api_tokens_off", "oauth_clients_scoped", "audit_log_available", "secure_downloads_on", "ip_restriction_on"] as const;
type C = (typeof ZENDESK_CHECKS)[number];
export const SUBDOMAIN = /^[a-z0-9][a-z0-9-]{0,62}$/;

export const zendeskBase = (sub: string) => `https://${sub}.zendesk.com`;
export function zendeskFromEnv(env: NodeJS.ProcessEnv, sub: string, fetchFn: typeof fetch = fetch): RestApi | string {
  const client = env[ZENDESK_ENV.client], secret = env[ZENDESK_ENV.secret];
  if (!client || !secret) return `${ZENDESK_ENV.client} and ${ZENDESK_ENV.secret} are not both set`;
  const base = zendeskBase(sub);
  // Zendesk's own example answer leaves expires_in out; its migration guide shows 1800 seconds, the default since 2026-04-30.
  const token = cachedToken(async () => {
    const b = await tokenGrant(`${base}/oauth/tokens`, { grant_type: "client_credentials", client_id: client, client_secret: secret, scope: ZENDESK_SCOPE }, fetchFn);
    const ttl = Number(b.expires_in);
    return { token: b.access_token, expiresAt: Date.now() + (Number.isFinite(ttl) && ttl > 0 ? ttl : 1800) * 1000 };
  });
  return fetchRest({ base, fetchFn, headers: async () => ({ authorization: `Bearer ${await token()}` }) });
}

export const SECURITY = "/api/v2/security_settings", SETTINGS = "/api/v2/account/settings";
export const ADMINS = "/api/v2/users?role%5B%5D=admin&page%5Bsize%5D=100", CLIENTS = "/api/v2/oauth/clients?page%5Bsize%5D=100", AUDIT = "/api/v2/audit_logs?page%5Bsize%5D=1";
const next = (r: HttpResponse) => (isObj(r.body) && isObj(r.body.meta) && r.body.meta.has_more === true && isObj(r.body.links) ? str(r.body.links.next) : undefined);
/** More pages announced, but no link to the next one: the list is cut, never whole. */
const cut = (r: HttpResponse) => isObj(r.body) && isObj(r.body.meta) && r.body.meta.has_more === true && !next(r);
/** getAll, with a page that says has_more but gives no link read as a truncated list. */
async function all(api: RestApi, first: string, key: string) {
  let broken = false;
  const l = await getAll(api, first, items(key), (r) => { if (cut(r)) broken = true; return next(r); });
  return "error" in l ? l : { ...l, truncated: l.truncated || broken };
}
const items = (key: string) => (b: unknown) => (isObj(b) && Array.isArray(b[key]) ? b[key] as unknown[] : undefined);
const at = (o: unknown, ...path: string[]): unknown => path.reduce<unknown>((v, k) => (isObj(v) ? v[k] : undefined), o);
/** A setting given as a boolean or as "true"/"false". */
const flag = (v: unknown) => (v === true || v === "true" ? true : v === false || v === "false" ? false : undefined);

export const zendesk: Source = {
  name: "zendesk",
  options: {
    "zendesk-subdomain": { type: "string", help: "Zendesk subdomain (acme for acme.zendesk.com)" },
    "zendesk-max-admins": { type: "string", help: `active admins allowed at most (default ${DEFAULTS.maxAdmins})` },
    "zendesk-require-ip-restriction": { type: "boolean", help: "judge whether sign-in is limited to allowed IP ranges; give it if your policy asks for it" },
  },
  emits: ZENDESK_CHECKS.map((c) => `zendesk.${c}`),
  describe: (opts) => `Zendesk account ${optStr(opts["zendesk-subdomain"]) ?? "(none)"} (Support API, OAuth client with read scopes, GET only)`,
  async run(ctx: SourceContext): Promise<Result[]> {
    const o = ctx.opts, sub = optStr(o["zendesk-subdomain"])?.toLowerCase();
    const out = new Emitter<C>("zendesk", `zendesk account ${sub ?? "(none)"}`);
    if (!sub || !SUBDOMAIN.test(sub)) { out.skipAll(ZENDESK_CHECKS, "--zendesk-subdomain is not given as the account's subdomain"); return out.results; }
    const given = ctx.clients.zendesk as RestApi | null | undefined;
    const built = given !== undefined ? given : zendeskFromEnv(ctx.env, sub);
    if (!built || typeof built === "string") { out.skipAll(ZENDESK_CHECKS, typeof built === "string" ? built : `${ZENDESK_ENV.client} is not set`); return out.results; }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const done = () => redact(out.results, [ctx.env[ZENDESK_ENV.secret]]);

    const s = await api.get(SECURITY);
    const secChecks = ["agents_sso_enforced", "agents_2fa_required", "ip_restriction_on"] as const;
    if (!ok(s) || !isObj(s.body) || !isObj(s.body.security_settings)) for (const c of secChecks) out.skip(c, s, "security settings");
    else {
      const sec = s.body.security_settings;
      const sso = flag(at(sec, "authentication", "agent", "enforce_sso"));
      if (sso === undefined) out.add("agents_sso_enforced", "skipped", "authentication.agent.enforce_sso is not shown");
      else out.add("agents_sso_enforced", sso ? "pass" : "fail", `authentication.agent.enforce_sso is ${sso}: team members ${sso ? "must" : "need not"} sign in through single sign-on; true required`);
      const tfa = flag(at(sec, "authentication", "agent", "two_factor_enforce"));
      if (sso) out.add("agents_2fa_required", "pass", "team members must sign in through single sign-on, so none signs in with a Zendesk password; the second factor is judged at the identity provider");
      else if (tfa === undefined) out.add("agents_2fa_required", "skipped", "authentication.agent.two_factor_enforce is not shown (Zendesk's sample answer leaves it out)");
      else out.add("agents_2fa_required", tfa ? "pass" : "fail", `authentication.agent.two_factor_enforce is ${tfa}; true required`);
      const ip = flag(at(sec, "ip", "ip_restriction_enabled"));
      if (o["zendesk-require-ip-restriction"] !== true) out.add("ip_restriction_on", "skipped", "not judged: give --zendesk-require-ip-restriction if your policy limits sign-in to known networks");
      else if (ip === undefined) out.add("ip_restriction_on", "skipped", "ip.ip_restriction_enabled is not shown");
      else out.add("ip_restriction_on", ip ? "pass" : "fail", `ip.ip_restriction_enabled is ${ip}; true required (--zendesk-require-ip-restriction)`);
    }

    const a = await api.get(SETTINGS);
    if (!ok(a) || !isObj(a.body) || !isObj(a.body.settings)) { out.skip("api_tokens_off", a, "account settings"); out.skip("secure_downloads_on", a, "account settings"); }
    else {
      const tok = flag(at(a.body.settings, "api", "api_token_access")), priv = flag(at(a.body.settings, "tickets", "private_attachments"));
      if (tok === undefined) out.add("api_tokens_off", "skipped", "settings.api.api_token_access is not shown");
      else out.add("api_tokens_off", tok ? "fail" : "pass", `settings.api.api_token_access is ${tok}; false required: API tokens carry every right of the person who uses them, and Zendesk ends them on 2027-04-30 (use OAuth clients with scopes)`);
      if (priv === undefined) out.add("secure_downloads_on", "skipped", "settings.tickets.private_attachments is not shown");
      else out.add("secure_downloads_on", priv ? "pass" : "fail", `settings.tickets.private_attachments is ${priv}: attachments ${priv ? "need" : "do not need"} a signed-in user; true required`);
    }

    const ad = await all(api, ADMINS, "users");
    const max = intOpt(o["zendesk-max-admins"], DEFAULTS.maxAdmins);
    if ("error" in ad) out.skip("admins_limited", ad.error, "admins");
    else {
      const live = ad.items.filter(isObj).filter((u) => u.active !== false && u.suspended !== true && u.role === "admin");
      out.add("admins_limited", live.length <= max ? "pass" : "fail", `${live.length} active admin(s), the account owner included; at most ${max} allowed (--zendesk-max-admins)`, out.resource, listRead(ad));
    }

    const cl = await all(api, CLIENTS, "clients");
    if ("error" in cl) out.skip("oauth_clients_scoped", cl.error, "OAuth clients");
    else {
      const all = cl.items.filter(isObj), open = all.filter((c) => !Array.isArray(c.scopes) || !(c.scopes as unknown[]).length).map((c: Obj) => str(c.name) ?? str(c.identifier) ?? String(c.id));
      if (!all.length) out.add("oauth_clients_scoped", "skipped", "no OAuth client is shown (the collector's own should be): nothing to judge", out.resource, listRead(cl));
      else if (!open.length && cl.truncated) out.add("oauth_clients_scoped", "skipped", `${all.length} OAuth client(s) read, all with scopes, but the list was cut short; the rest are not seen`, out.resource, listRead(cl));
      else out.add("oauth_clients_scoped", open.length ? "fail" : "pass", `${all.length} OAuth client(s), ${open.length} with no scope limit (scopes empty means unrestricted)${firstIds(open)}; a list of scopes required on each`, out.resource, listRead(cl));
    }

    const au = await api.get(AUDIT);
    if (au.status === 403) out.add("audit_log_available", "skipped", "HTTP 403: the audit log comes with the Enterprise plan and only an admin reads it", out.resource, { method: "config-read", apiError: { status: 403, message: "audit log not available to this account or client" } });
    else if (!ok(au) || !isObj(au.body) || !Array.isArray(au.body.audit_logs)) out.skip("audit_log_available", au, "the audit log");
    else out.add("audit_log_available", au.body.audit_logs.length ? "pass" : "fail", au.body.audit_logs.length ? "the audit log is readable and holds entries" : "the audit log is readable but empty; it should record every admin change");
    return done();
  },
};
