// Per-account checks over the Cloudflare API (GET only).
//
// Endpoints and the read permission each needs (Cloudflare OpenAPI, x-api-token-group, unless noted):
//   GET /accounts/{a}                                      Account Settings Read
//   GET /accounts/{a}/members                              Account Settings Read
//   GET /accounts/{a}/audit_logs                           Account Settings Read
//   GET /accounts/{a}/tokens                               Account API Tokens Read
//   GET /accounts/{a}/alerting/v3/policies                 Notifications Read (or Account Settings Read)
//   GET /accounts/{a}/access/apps                          Access: Apps and Policies Read
//   GET /accounts/{a}/access/apps/{id}/policies            Access: Apps and Policies Read
//   GET /accounts/{a}/access/organizations                 Access: Organizations, Identity Providers, and Groups Read
//   GET /accounts/{a}/gateway/rules                        Zero Trust Read [unconfirmed: the OpenAPI names no group]
//   GET /accounts/{a}/devices/posture                      Zero Trust Read [unconfirmed: the OpenAPI names no group]
//   GET /accounts/{a}/gateway/locations                    Zero Trust Read (named by the OpenAPI at api-schemas bdeecc5c, read 2026-10-20)
//   GET /accounts/{a}/devices/physical-devices             Zero Trust Read [unconfirmed: the OpenAPI names no group]
//   GET /accounts/{a}/r2/buckets                           Workers R2 Storage Read
//   GET /accounts/{a}/r2/buckets/{b}/domains/managed       Workers R2 Storage Read (com.cloudflare.edge.r2.bucket.read)
//   GET /accounts/{a}/gateway/configuration                Zero Trust Read [unconfirmed: the OpenAPI names no group]
//   GET /accounts/{a}/alerting/v3/available_alerts         Notifications Read (or Account Settings Read)
//   GET /accounts/{a}/cfd_tunnel                           Cloudflare Tunnel Read (or Cloudflare One Connectors Read)
//   GET /accounts/{a}/cfd_tunnel/{id}/configurations       Cloudflare Tunnel Read (or Cloudflare One Connectors Read)
//   GET /accounts/{a}/r2/buckets/{b}/lock                  Workers R2 Storage Read [unconfirmed: the page names no group] (P13)
//   GET /accounts/{a}/ai-gateway/gateways                  AI Gateway Read (P13, 2026-11-30)
//   GET /accounts/{a}/workers/scripts[/{name}/settings]    Workers Scripts Read (P13, 2026-11-30)

import type { Outcome, Read, Result } from "../../types.ts";
import { arr, cutNote, durationSeconds, getAll, isObj, ok, resultOf, safeGet, str, why, type CfResponse, type CloudflareApi, type Obj } from "./api.ts";

export const ACCOUNT_CHECKS = [
  "account_enforces_2fa", "members_have_2fa", "super_admins_limited", "audit_log_available",
  "account_tokens_expire", "security_notifications", "access_apps_have_policies", "access_mfa_required",
  "access_session_duration", "gateway_dns_filtering", "device_posture_rules", "r2_public_access_off",
  "gateway_antivirus", "usage_notification", "tunnels_behind_access",
  "r2_retention_lock", "ai_gateway_authenticated", "ai_gateway_logging", "ai_gateway_output_filtered", "workers_no_plaintext_secrets",
] as const;

/** Names that say a value is a credential: the Vercel source's SECRET_NAME, repeated so both judge a name alike. */
export const SECRET_NAME = /(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|API_?KEY|ACCESS_?KEY|SIGNING_?KEY|DATABASE_URL|_DSN$|WEBHOOK)/i;
// A name that ends by saying what kind of value it holds (a list of names, an id, a count, a time limit) describes a
// credential, it is not one: a variable such as SERVICE_TOKEN_NAMES lists names, not tokens (2026-12-08). An id is public
// by design (AWS_ACCESS_KEY_ID beside its secret). A name ending _URL still counts only as DATABASE_URL, which carries a
// password.
export const NOT_A_SECRET_NAME = /_(NAMES?|IDS?|LABELS?|PREFIX(ES)?|COUNT|LIMIT|TTL|MAX|MIN|ENABLED|SCOPES?|HEADER)$/i;
export type AccountCheck = (typeof ACCOUNT_CHECKS)[number];

export const DEFAULT_MAX_SUPER_ADMINS = 3;
export const MAX_ACCESS_SESSION_SECONDS = 24 * 3600;
export const SUPER_ADMIN = "Super Administrator - All Privileges";

/** Notification types that tell someone about an attack or a security finding (Cloudflare's alert_type enum). */
export const SECURITY_ALERT_TYPES = new Set([
  "dos_attack_l4", "dos_attack_l7", "advanced_ddos_attack_l4_alert", "advanced_ddos_attack_l7_alert",
  "fbm_dosd_attack", "fbm_volumetric_attack", "clickhouse_alert_fw_anomaly", "clickhouse_alert_fw_ent_anomaly",
  "security_insights_alert", "bot_traffic_basic_alert", "custom_bot_detection_alert", "traffic_anomalies_alert",
  "bgp_hijack_notification", "scriptmonitor_alert_new_malicious_scripts", "scriptmonitor_alert_new_malicious_url",
  "scriptmonitor_alert_new_malicious_hosts", "scriptmonitor_alert_new_code_change_detections",
]);

/** Notification types about spend or usage against a limit (P08, 2026-11-28). "List Notification policies" and "Get Alert
 *  Types" (developers.cloudflare.com/api/resources/alerting/subresources/policies/methods/list/ and …/available_alerts/
 *  methods/list/, read 2026-11-28): of the alert_type enum's 91 values, only these two concern usage or a budget;
 *  billing_usage_alert carries filters product[] and limit[]. "Available notifications" (developers.cloudflare.com/
 *  notifications/notification-available/, read 2026-11-28): usage-based billing needs a Professional plan or higher on a
 *  Pay-as-you-go account; "Most Enterprise contract accounts are not supported". */
export const USAGE_ALERT_TYPES = new Set(["billing_usage_alert", "billing_budget_alert"]);

/** Access application types that carry no access policies of their own. */
const NO_POLICY_APP_TYPES = new Set(["bookmark", "app_launcher", "warp", "biso"]);

const enc = encodeURIComponent;
const j = (v: unknown) => JSON.stringify(v);

class Out {
  results: Result[] = [];
  readonly resource: string;
  constructor(resource: string) { this.resource = resource; }
  add(check: AccountCheck, result: Outcome, detail: string, resource = this.resource, read?: Read) {
    this.results.push({ ...read, check: `cloudflare.${check}`, resource, result, detail });
  }
  skip(check: AccountCheck, r: CfResponse, what: string, resource = this.resource) {
    this.add(check, "skipped", `${what} not readable: ${why(r)}`, resource, { method: "config-read", apiError: { status: r.status, message: why(r) } });
  }
}

export function accountSkipped(resource: string, reason: string): Result[] {
  return ACCOUNT_CHECKS.map((c) => ({ check: `cloudflare.${c}`, resource, result: "skipped" as const, detail: reason }));
}

export interface AccountOptions { maxSuperAdmins: number }

export async function accountChecks(api: CloudflareApi, account: string, o: AccountOptions): Promise<Result[]> {
  const out = new Out(`account ${account}`);
  const ap = `/accounts/${enc(account)}`;

  const acct = await safeGet(api, ap);
  if (ok(acct)) {
    const r = resultOf(acct);
    const enforced = isObj(r) && isObj(r.settings) ? r.settings.enforce_twofactor : undefined;
    if (typeof enforced === "boolean") out.add("account_enforces_2fa", enforced ? "pass" : "fail", `enforce_twofactor is ${enforced}; true required`);
    else out.add("account_enforces_2fa", "skipped", "the API did not return settings.enforce_twofactor");
  } else out.skip("account_enforces_2fa", acct, "account");

  await members(api, ap, out, o.maxSuperAdmins);

  const al = await safeGet(api, `${ap}/audit_logs?per_page=1&direction=desc`);
  if (ok(al) && Array.isArray(resultOf(al))) {
    const first = (resultOf(al) as unknown[])[0];
    const when = isObj(first) ? first.when : undefined;
    out.add("audit_log_available", first ? "pass" : "fail",
      first ? `account audit log readable; latest entry at ${String(when)}` : "account audit log readable but empty");
  } else out.skip("audit_log_available", al, "audit log");

  await tokens(api, ap, out);
  await notifications(api, ap, out);
  await access(api, ap, out);

  const gw = await safeGet(api, `${ap}/gateway/rules`);
  if (!ok(gw) || !Array.isArray(resultOf(gw))) out.skip("gateway_dns_filtering", gw, "Gateway rules");
  else {
    const rules = (resultOf(gw) as unknown[]).filter(isObj);
    const dns = rules.filter((r) => r.enabled === true && arr(r.filters).includes("dns") && r.action === "block");
    const head = `${rules.length} Gateway rule(s), ${dns.length} enabled DNS block rule(s)${dns.length ? ` (${dns.slice(0, 5).map((r) => j(r.name)).join(", ")})` : ""}`;
    if (!dns.length) out.add("gateway_dns_filtering", "fail", `${head}; at least one required`);
    else {
      // A DNS rule filters nothing until a query reaches Gateway: through a DNS location (a network
      // pointed at Gateway's resolvers) or an enrolled device. The dashboard calls such rules
      // "inactive"; so does this check (2026-10-16).
      const loc = await safeGet(api, `${ap}/gateway/locations`);
      const dev = await safeGet(api, `${ap}/devices/physical-devices?per_page=1`);
      const count = (r: CfResponse) => ok(r) && Array.isArray(resultOf(r)) ? (resultOf(r) as unknown[]).length : undefined;
      const nLoc = count(loc), nDev = count(dev);
      if ((nLoc ?? 0) > 0 || (nDev ?? 0) > 0) {
        out.add("gateway_dns_filtering", "pass",
          `${head}; in force: ${nLoc ?? "?"} DNS location(s), ${nDev === undefined ? "?" : nDev > 0 ? "at least one" : "0"} enrolled device(s)`);
      } else if (nLoc === undefined || nDev === undefined) {
        out.skip("gateway_dns_filtering", nLoc === undefined ? loc : dev, nLoc === undefined ? "Gateway DNS locations" : "enrolled devices");
      } else {
        out.add("gateway_dns_filtering", "fail",
          `${head}, but 0 DNS locations and 0 enrolled devices send queries to Gateway, so the rules filter nothing; a location or an enrolled device required`);
      }
    }
  }

  const dp = await safeGet(api, `${ap}/devices/posture`);
  if (!ok(dp) || !Array.isArray(resultOf(dp))) out.skip("device_posture_rules", dp, "device posture rules");
  else {
    const rules = (resultOf(dp) as unknown[]).filter(isObj);
    const types = [...new Set(rules.map((r) => String(r.type)))];
    out.add("device_posture_rules", rules.length ? "pass" : "fail",
      `${rules.length} device posture rule(s)${types.length ? ` (types: ${types.join(", ")})` : ""}; at least one required`);
  }

  await r2(api, ap, out);
  await antivirus(api, ap, out);
  await tunnels(api, ap, out);
  await aiGateways(api, ap, out);
  await workers(api, ap, out);
  return out.results;
}

// Gateway anti-virus scanning. "Get Zero Trust account configuration" (developers.cloudflare.com/api/resources/
// zero_trust/subresources/gateway/subresources/configurations/methods/get/, read 2026-10-26): GET
// /accounts/{a}/gateway/configuration, result.settings.antivirus { enabled_download_phase, enabled_upload_phase,
// fail_closed } and settings.tls_decrypt.enabled ("whether to inspect encrypted HTTP traffic"). "AV scanning"
// (developers.cloudflare.com/cloudflare-one/traffic-policies/http-policies/antivirus-scanning/, last updated
// 2026-10-12, read 2026-10-26): Gateway "inspects files as they pass through the proxy and blocks any file that contains
// a known malicious payload". "TLS decryption" (.../http-policies/tls-decryption/, last updated 2026-10-15, read
// 2026-10-26): without inspection "you will lose the ability to ... perform AV scanning", so HTTPS downloads, most of
// them, are scanned only with TLS decryption on. Downloads are where malicious code comes in; uploads are reported.
// The OpenAPI (api-schemas 1a8429dc, read 2026-10-26) names no token group for this endpoint, as for gateway/rules:
// Zero Trust Read [unconfirmed].
async function antivirus(api: CloudflareApi, ap: string, out: Out): Promise<void> {
  const r = await safeGet(api, `${ap}/gateway/configuration`);
  const res = resultOf(r);
  if (!ok(r) || !isObj(res)) return out.skip("gateway_antivirus", r, "Gateway account configuration");
  const st = isObj(res.settings) ? res.settings : {};
  const av = isObj(st.antivirus) ? st.antivirus : {};
  const tls = isObj(st.tls_decrypt) ? st.tls_decrypt.enabled : undefined;
  const down = av.enabled_download_phase === true;
  out.add("gateway_antivirus", down && tls === true ? "pass" : "fail",
    `antivirus.enabled_download_phase ${j(av.enabled_download_phase ?? null)}, enabled_upload_phase ${j(av.enabled_upload_phase ?? null)}, fail_closed ${j(av.fail_closed ?? null)}; tls_decrypt.enabled ${j(tls ?? null)}; download scanning and TLS decryption on required (only traffic sent through Gateway is scanned)`);
}

async function members(api: CloudflareApi, ap: string, out: Out, maxSuper: number): Promise<void> {
  const m = await getAll(api, `${ap}/members`);
  if ("error" in m) {
    out.skip("members_have_2fa", m.error, "members");
    out.skip("super_admins_limited", m.error, "members");
    return;
  }
  // Both checks judge the whole membership: an unfinished list could hide a member without 2FA or another Super Admin.
  if (m.truncated) {
    out.add("members_have_2fa", "skipped", cutNote("member", m), out.resource, { method: "config-read", itemsRead: m.items.length, pagesRead: m.pages, complete: false });
    out.add("super_admins_limited", "skipped", cutNote("member", m), out.resource, { method: "config-read", itemsRead: m.items.length, pagesRead: m.pages, complete: false });
    return;
  }
  // Emails are never sent to sos-app; member ids are.
  let with2fa = 0, unknown = 0;
  const without: string[] = [], supers: string[] = [];
  for (const x of m.items.filter(isObj)) {
    if (x.status !== undefined && x.status !== "accepted" && x.status !== "pending") continue;
    const roleNames = arr(x.roles).filter(isObj).map((r) => String(r.name));
    const groupNames = arr(x.policies).filter(isObj).flatMap((p) => (p.access === "deny" ? [] : arr(p.permission_groups).filter(isObj).map((g) => String(g.name))));
    if ([...roleNames, ...groupNames].includes(SUPER_ADMIN)) supers.push(String(x.id ?? "?"));
    if (x.status === "pending") continue;
    const tfa = isObj(x.user) ? x.user.two_factor_authentication_enabled : undefined;
    if (tfa === true) with2fa++;
    else if (tfa === false) without.push(String(x.id ?? "?"));
    else unknown++;
  }
  if (with2fa + without.length === 0) out.add("members_have_2fa", "skipped", "the API did not show two_factor_authentication_enabled for any accepted member");
  else out.add("members_have_2fa", without.length ? "fail" : "pass",
    `${with2fa} accepted member(s) with 2FA, ${without.length} without${without.length ? ` (member ids ${without.slice(0, 20).join(", ")})` : ""}${unknown ? `, ${unknown} not shown` : ""}; all required`);
  out.add("super_admins_limited", supers.length <= maxSuper ? "pass" : "fail",
    `${supers.length} member(s) hold "${SUPER_ADMIN}"${supers.length ? ` (member ids ${supers.slice(0, 20).join(", ")})` : ""}; at most ${maxSuper} allowed (--max-super-admins)`);
}

async function tokens(api: CloudflareApi, ap: string, out: Out): Promise<void> {
  const t = await getAll(api, `${ap}/tokens`);
  if ("error" in t) return out.skip("account_tokens_expire", t.error, "account-owned API tokens");
  // Each token seen is still judged; the tokens past the last page read get one explicit skipped result for the account.
  if (t.truncated) out.add("account_tokens_expire", "skipped", cutNote("API token", t), out.resource, { method: "config-read", itemsRead: t.items.length, pagesRead: t.pages, complete: false });
  const active = t.items.filter(isObj).filter((x) => x.status === undefined || x.status === "active");
  if (!active.length) return out.add("account_tokens_expire", "skipped", "no active account-owned API token is listed");
  for (const x of active) {
    const exp = str(x.expires_on);
    out.add("account_tokens_expire", exp ? "pass" : "fail",
      exp ? `expires_on ${exp}` : "no expires_on: the token never expires; an expiry is required",
      `api token ${String(x.name ?? "")} (${String(x.id ?? "?")})`.slice(0, 300));
  }
}

async function notifications(api: CloudflareApi, ap: string, out: Out): Promise<void> {
  const n = await safeGet(api, `${ap}/alerting/v3/policies`);
  if (!ok(n) || !Array.isArray(resultOf(n))) {
    out.skip("security_notifications", n, "notification policies");
    return out.skip("usage_notification", n, "notification policies");
  }
  const all = (resultOf(n) as unknown[]).filter(isObj);
  const sec = all.filter((p) => p.enabled === true && SECURITY_ALERT_TYPES.has(String(p.alert_type)));
  const types = [...new Set(sec.map((p) => String(p.alert_type)))];
  out.add("security_notifications", sec.length ? "pass" : "fail",
    `${all.length} notification polic(ies), ${sec.length} enabled for attack or security alerts${types.length ? ` (${types.join(", ")})` : ""}; at least one required`);

  // usage_notification: an enabled usage or budget alert; when none, available_alerts tells "not set" from "not offered".
  const use = all.filter((p) => p.enabled === true && USAGE_ALERT_TYPES.has(String(p.alert_type)));
  if (use.length) return out.add("usage_notification", "pass", `${use.length} enabled usage or budget notification polic(ies) (${[...new Set(use.map((p) => String(p.alert_type)))].join(", ")})`);
  const av = await safeGet(api, `${ap}/alerting/v3/available_alerts`);
  const groups = resultOf(av);
  if (!ok(av) || !isObj(groups)) return out.skip("usage_notification", av, "the account's available alert types");
  const offered = Object.values(groups).flatMap((g) => arr(g).filter(isObj).map((x) => String(x.type))).filter((t) => USAGE_ALERT_TYPES.has(t));
  if (!offered.length) out.add("usage_notification", "skipped", "the account is not offered a usage-based billing or budget alert (Cloudflare offers them to Pay-as-you-go accounts on a paid plan; most Enterprise contracts are not supported)");
  else out.add("usage_notification", "fail", `${all.length} notification polic(ies), none enabled for usage or budget (${offered.join(", ")} offered to this account); at least one required`);
}

// tunnels_behind_access (P08, 2026-11-28): every public hostname a remotely managed Cloudflare Tunnel
// publishes either requires Access at the tunnel (originRequest.access.required) or is the domain of an Access application.
// "List Cloudflare Tunnels" (developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/
// methods/list/, read 2026-11-28): permission Cloudflare Tunnel Read (also Cloudflare One Connectors Read, Cloudflare One
// Connector: cloudflared Read or Connectivity Directory Read); ?is_deleted=false; config_src local|cloudflare (remote_config is
// deprecated); per_page up to 1000. "Get configuration" (…/cloudflared/subresources/configurations/methods/get/, read
// 2026-11-28): result.config.ingress[] { hostname, service, originRequest.access { required, teamName, audTag } }, and a
// top-level config.originRequest. A locally managed tunnel keeps its ingress in a file on the origin, so it is skipped.
// Access applications (…/access/subresources/applications/methods/list/, read 2026-11-28): destinations[].uri for public
// destinations, then domain; self_hosted_domains is deprecated ("supported until November 21, 2025") and not read.
const hostOf = (u: string) => u.replace(/^[a-z]+:\/\//i, "").split(/[/:]/)[0].toLowerCase();
async function tunnels(api: CloudflareApi, ap: string, out: Out): Promise<void> {
  const t = await getAll(api, `${ap}/cfd_tunnel?is_deleted=false`, 1000, 10);
  if ("error" in t) return out.skip("tunnels_behind_access", t.error, "Cloudflare Tunnels (the token needs Cloudflare Tunnel Read)");
  const live = t.items.filter(isObj).filter((x) => !x.deleted_at);
  if (!live.length) return out.add("tunnels_behind_access", "skipped", "the account has no Cloudflare Tunnel");
  const apps = await getAll(api, `${ap}/access/apps`);
  if ("error" in apps) return out.skip("tunnels_behind_access", apps.error, "Access applications");
  const covered = new Set<string>();
  for (const a of apps.items.filter(isObj)) {
    for (const d of arr(a.destinations).filter(isObj)) if (d.type === "public" && typeof d.uri === "string") covered.add(hostOf(d.uri));
    if (typeof a.domain === "string") covered.add(hostOf(a.domain));
  }
  // A wildcard application ("*.example.com") covers the names under it.
  const isCovered = (h: string) => covered.has(h) || [...covered].some((c) => c.startsWith("*.") && h.endsWith(c.slice(1)));
  for (const x of live) {
    const resource = `tunnel ${String(x.name ?? "")} (${String(x.id ?? "?")})`.slice(0, 300);
    const remote = x.config_src === "cloudflare" || (x.config_src === undefined && x.remote_config === true);
    if (!remote) { out.add("tunnels_behind_access", "skipped", "locally managed tunnel: its ingress rules live in a file on the origin, not readable through the API", resource); continue; }
    const c = await safeGet(api, `${ap}/cfd_tunnel/${enc(String(x.id))}/configurations`);
    const res = resultOf(c);
    if (!ok(c) || !isObj(res)) { out.skip("tunnels_behind_access", c, "the tunnel's configuration", resource); continue; }
    const cfg = isObj(res.config) ? res.config : {};
    const top = isObj(cfg.originRequest) && isObj(cfg.originRequest.access) && cfg.originRequest.access.required === true;
    const rules = arr(cfg.ingress).filter(isObj).filter((r) => typeof r.hostname === "string" && r.hostname);
    if (!rules.length) { out.add("tunnels_behind_access", "skipped", "the tunnel publishes no public hostname", resource); continue; }
    const open = rules.filter((r) => {
      const own = isObj(r.originRequest) && isObj(r.originRequest.access) ? r.originRequest.access.required : undefined;
      return !(own === true || (own === undefined && top) || isCovered(String(r.hostname).toLowerCase()));
    }).map((r) => String(r.hostname));
    out.add("tunnels_behind_access", open.length ? "fail" : "pass",
      `${rules.length} public hostname(s), ${open.length} neither requiring Access at the tunnel nor matching an Access application${open.length ? ` (${open.slice(0, 10).join(", ")})` : ""}; none allowed`, resource);
  }
}

type Rule = Obj;
const ruleKeys = (rules: unknown): string[] => arr(rules).filter(isObj).flatMap((r) => Object.keys(r));
const hasMfa = (rules: unknown) => arr(rules).filter(isObj).some((r) => isObj(r.auth_method) && r.auth_method.auth_method === "mfa");

// Access "independent MFA" prompts for a second factor in Access itself, so it works with any identity
// provider (the auth_method rule needs one that reports AMR: Okta, Entra ID, generic OIDC or SAML).
// Precedence is policy > application > organisation; an mfa_config with mfa_disabled turns it off at
// that level, one with authenticators turns it on, and none defers to the level above.
// https://developers.cloudflare.com/cloudflare-one/access-controls/policies/mfa-requirements/
type MfaLevel = "on" | "off" | "inherit";
const mfaLevel = (o: Obj): MfaLevel => {
  if (!isObj(o.mfa_config)) return "inherit";
  if (o.mfa_config.mfa_disabled === true) return "off";
  return arr(o.mfa_config.allowed_authenticators).length ? "on" : "inherit";
};
const independentMfa = (policy: Obj, app: Obj, orgOn: boolean): boolean => {
  for (const level of [mfaLevel(policy), mfaLevel(app)]) if (level !== "inherit") return level === "on";
  return orgOn;
};

async function access(api: CloudflareApi, ap: string, out: Out): Promise<void> {
  const checks: AccountCheck[] = ["access_apps_have_policies", "access_mfa_required", "access_session_duration"];
  const apps = await getAll(api, `${ap}/access/apps`);
  if ("error" in apps) { for (const c of checks) out.skip(c, apps.error, "Access applications"); return; }
  if (apps.truncated) for (const c of checks) out.add(c, "skipped", cutNote("Access application", apps), out.resource, { method: "config-read", itemsRead: apps.items.length, pagesRead: apps.pages, complete: false });
  const list = apps.items.filter(isObj).filter((a) => !NO_POLICY_APP_TYPES.has(String(a.type)));
  if (!list.length) { for (const c of checks) out.add(c, "skipped", "the account has no Access application that takes policies"); return; }
  // An unreadable organisation counts as no organisation-wide MFA: the app and policy levels still show.
  const org = await safeGet(api, `${ap}/access/organizations`);
  const o = ok(org) && isObj(resultOf(org)) ? resultOf(org) as Obj : {};
  const orgOn = o.mfa_required_for_all_apps === true && isObj(o.mfa_config) && arr(o.mfa_config.allowed_authenticators).length > 0;
  for (const a of list) {
    const resource = `access app ${String(a.name ?? "")} (${String(a.domain ?? a.id ?? "?")})`.slice(0, 300);
    const sd = str(a.session_duration);
    const appSecs = sd === undefined ? MAX_ACCESS_SESSION_SECONDS : durationSeconds(sd);
    const appShown = sd === undefined ? "not set (Access default 24h)" : j(sd);

    const pr = await safeGet(api, `${ap}/access/apps/${enc(String(a.id))}/policies`);
    if (!ok(pr) || !Array.isArray(resultOf(pr))) {
      out.skip("access_apps_have_policies", pr, "the application's policies", resource);
      out.skip("access_mfa_required", pr, "the application's policies", resource);
      // A policy's own duration can be longer than the application's, so a short application value proves nothing alone.
      if (appSecs !== undefined && appSecs > MAX_ACCESS_SESSION_SECONDS) out.add("access_session_duration", "fail", `session_duration is ${appShown}; 24h or less required`, resource);
      else out.skip("access_session_duration", pr, "the application's policies (a policy session duration overrides the application's)", resource);
      continue;
    }
    const pols = (resultOf(pr) as unknown[]).filter(isObj) as Rule[];
    const allow = pols.filter((p) => p.decision === "allow");

    // The application token lasts the policy session duration, "which defaults to the application session
    // duration" (developers.cloudflare.com/cloudflare-one/access-controls/access-settings/session-management/,
    // last updated 2026-10-14, read 2026-10-26: "Policy session — Controls access to a specific application for
    // users matching a specific policy"). So the longest allow policy is what a user gets, not the application value.
    const lens = allow.map((p) => { const ps = str(p.session_duration); return { ps, secs: ps === undefined ? appSecs : durationSeconds(ps) }; });
    const own = lens.filter((l) => l.ps !== undefined);
    const unparsed = own.find((l) => l.secs === undefined);
    if (unparsed) out.add("access_session_duration", "skipped", `a policy session_duration ${j(unparsed.ps)} does not parse`, resource);
    else if (lens.some((l) => l.secs === undefined) || (!allow.length && appSecs === undefined)) out.add("access_session_duration", "skipped", `session_duration ${j(sd)} does not parse`, resource);
    else {
      const worst = Math.max(...(allow.length ? lens.map((l) => l.secs as number) : [appSecs as number]));
      const ownLongest = own.length ? Math.max(...own.map((l) => l.secs as number)) : 0;
      out.add("access_session_duration", worst <= MAX_ACCESS_SESSION_SECONDS ? "pass" : "fail",
        `session_duration is ${appShown}${own.length ? `; ${own.length} of ${allow.length} allow polic(ies) set their own, which overrides it (longest ${Math.round(ownLongest / 60)} min)` : ""}; 24h or less required for every allow policy`,
        resource);
    }

    // Service Auth (decision non_identity) admits a service token or a client certificate instead of a person:
    // "Service Auth rules in Cloudflare Access enforce authentication flows that do not require an identity
    // provider IdP login, such as service tokens and mutual TLS" (developers.cloudflare.com/cloudflare-one/
    // access-controls/policies/, last updated 2026-10-01, read 2026-10-26). One that names its tokens or
    // certificates counts as naming who may enter; one that includes everyone is as open as a bypass.
    const service = pols.filter((p) => p.decision === "non_identity" && ruleKeys(p.include).length && !ruleKeys(p.include).includes("everyone"));
    const openBypass = pols.filter((p) => (p.decision === "bypass" || p.decision === "non_identity") && ruleKeys(p.include).includes("everyone"));
    const openAllow = allow.filter((p) => ruleKeys(p.include).every((k) => k === "everyone") && !arr(p.require).length);
    const named = allow.length - openAllow.length + service.length;
    out.add("access_apps_have_policies", named > 0 && !openBypass.length ? "pass" : "fail",
      `${pols.length} polic(ies): ${allow.length} allow (${openAllow.length} let everyone in), ${service.length} service auth naming its tokens or certificates, ${openBypass.length} bypass or service-auth for everyone; an allow or service auth policy that names who may enter, and no bypass for everyone, required`,
      resource);
    const mfa = allow.filter((p) => hasMfa(p.require) || hasMfa(p.include) || independentMfa(p, a, orgOn));
    // A service-auth-only application admits no person, so there is no one to ask for a second factor.
    if (!allow.length && service.length) { out.add("access_mfa_required", "skipped", `no allow policy: the application admits only service tokens or certificates (${service.length} service auth polic(ies))`, resource); continue; }
    out.add("access_mfa_required", allow.length > 0 && mfa.length === allow.length ? "pass" : "fail",
      `${mfa.length} of ${allow.length} allow polic(ies) require MFA (an auth_method "mfa" rule, or Access independent MFA set on the policy, the application or the organisation); all required (MFA enforced only at the identity provider is not visible here)`,
      resource);
  }
}

async function r2(api: CloudflareApi, ap: string, out: Out): Promise<void> {
  const names: string[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < 10; page++) {
    const b = await safeGet(api, `${ap}/r2/buckets?per_page=1000${cursor ? `&cursor=${enc(cursor)}` : ""}`);
    const res = resultOf(b);
    if (!ok(b) || !isObj(res)) { out.skip("r2_retention_lock", b, "R2 buckets"); return out.skip("r2_public_access_off", b, "R2 buckets"); }
    names.push(...arr(res.buckets).filter(isObj).map((x) => String(x.name)));
    cursor = isObj(b.body) && isObj((b.body as Obj).result_info) ? str(((b.body as Obj).result_info as Obj).cursor) : undefined;
    if (!cursor) break;
  }
  if (!names.length) {
    out.add("r2_public_access_off", "skipped", "the account has no R2 bucket");
    return out.add("r2_retention_lock", "skipped", "the account has no R2 bucket");
  }
  for (const name of names) {
    const resource = `r2 bucket ${name}`;
    const d = await safeGet(api, `${ap}/r2/buckets/${enc(name)}/domains/managed`);
    if (!ok(d) || !isObj(resultOf(d))) { out.skip("r2_public_access_off", d, "the bucket's r2.dev setting", resource); continue; }
    const en = (resultOf(d) as Obj).enabled;
    out.add("r2_public_access_off", en === false ? "pass" : "fail", `public access through r2.dev enabled is ${j(en)}; false required`, resource);
  }
  await r2Locks(api, ap, names, out);
}

// r2_retention_lock (P13, 2026-11-30): at least one bucket holds its objects under an enabled bucket lock, the
// write-once store for audit archives and backups. "Get lock rules for a bucket" (developers.cloudflare.com/api/
// resources/r2/subresources/buckets/subresources/locks/methods/get/, read 2026-11-30): GET /accounts/{a}/r2/buckets/{b}/lock,
// result.rules[] { id, enabled, prefix?, condition: { type "Age", maxAgeSeconds } | { type "Date", date } |
// { type "Indefinite" } }. The page names no token group; Workers R2 Storage Read, as for the bucket list [unconfirmed].
// Account-level: which bucket should be locked is the organization's choice, so the detail names the locked ones and
// counts the rest; an account whose buckets are all unlocked fails.
async function r2Locks(api: CloudflareApi, ap: string, names: string[], out: Out): Promise<void> {
  const locked: string[] = [];
  let refused: CfResponse | undefined, read = 0;
  for (const name of names) {
    const l = await safeGet(api, `${ap}/r2/buckets/${enc(name)}/lock`);
    const res = resultOf(l);
    if (!ok(l) || !isObj(res)) { refused ??= l; continue; }
    read++;
    const rules = arr(res.rules).filter(isObj).filter((r) => r.enabled === true && isObj(r.condition));
    if (!rules.length) continue;
    const span = (c: Obj) => c.type === "Age" ? `${Math.round(Number(c.maxAgeSeconds) / 86400)}d` : c.type === "Date" ? `until ${String(c.date)}` : String(c.type);
    locked.push(`${name}: ${rules.slice(0, 2).map((r) => `${str(r.prefix) ? `${String(r.prefix)} ` : ""}${span(r.condition as Obj)}`).join(", ")}`);
  }
  if (!read && refused) return out.skip("r2_retention_lock", refused, "R2 bucket lock rules");
  out.add("r2_retention_lock", locked.length ? "pass" : "fail",
    `${locked.length} of ${read} bucket(s) with an enabled lock rule${locked.length ? ` (${locked.slice(0, 5).join("; ")})` : ""}${read < names.length ? `; ${names.length - read} not readable` : ""}; at least one locked bucket (audit archive or backups) required`);
}

// AI Gateway (P13, 2026-11-30). "List Gateways" (developers.cloudflare.com/api/resources/ai_gateway/methods/list/, read
// 2026-11-30): GET /accounts/{a}/ai-gateway/gateways (page, per_page 1-100), accepted permissions include
// "AI Gateway Read"; each gateway has authentication (boolean; "New gateways must have it enabled, and it cannot be
// disabled once enabled"), collect_logs, logpush, guardrails { prompt, response } (categories P1, S1-S14 set to FLAG or
// BLOCK) and dlp, either { enabled, action, profiles } or { enabled, policies: [{ enabled, action, check: REQUEST |
// RESPONSE [], profiles }] }. "Data Loss Prevention (DLP)" (developers.cloudflare.com/ai-gateway/features/dlp/, last
// updated 2026-10-12, read 2026-11-30) scans "User prompts" and "AI responses". The first dlp shape names no check list;
// it is read as scanning responses [unconfirmed].
async function aiGateways(api: CloudflareApi, ap: string, out: Out): Promise<void> {
  const checks = ["ai_gateway_authenticated", "ai_gateway_logging", "ai_gateway_output_filtered"] as const;
  const g = await getAll(api, `${ap}/ai-gateway/gateways`, 50, 20);
  if ("error" in g) { for (const c of checks) out.skip(c, g.error, "AI Gateways"); return; }
  const gws = g.items.filter(isObj);
  if (!gws.length) { for (const c of checks) out.add(c, "skipped", "the account has no AI Gateway"); return; }
  for (const gw of gws) {
    const resource = `ai gateway ${String(gw.id ?? "?")}`;
    out.add("ai_gateway_authenticated", gw.authentication === true ? "pass" : "fail",
      `authentication is ${j(gw.authentication ?? null)}; true required, so only callers holding a gateway token reach the models`, resource);
    out.add("ai_gateway_logging", gw.collect_logs === true ? "pass" : "fail",
      `collect_logs is ${j(gw.collect_logs ?? null)}, logpush ${j(gw.logpush ?? null)}; collect_logs true required`, resource);
    const dlp = isObj(gw.dlp) ? gw.dlp : undefined;
    const policies = dlp ? arr(dlp.policies).filter(isObj) : [];
    const dlpResp = !!dlp && dlp.enabled === true && (policies.length
      ? policies.some((p) => p.enabled === true && arr(p.check).includes("RESPONSE"))
      : dlp.policies === undefined);
    const resp = isObj(gw.guardrails) && isObj(gw.guardrails.response) ? Object.entries(gw.guardrails.response).filter(([, v]) => v === "FLAG" || v === "BLOCK") : [];
    out.add("ai_gateway_output_filtered", dlpResp || resp.length ? "pass" : "fail",
      `DLP on responses ${dlpResp}; guardrails on responses: ${resp.length} categor(ies)${resp.length ? ` (${resp.slice(0, 5).map(([k, v]) => `${k} ${String(v)}`).join(", ")})` : ""}; DLP or a guardrail on model responses required`, resource);
  }
}

// workers_no_plaintext_secrets (P13, 2026-11-30): no Worker keeps a credential as a plain-text variable. "List Workers"
// (developers.cloudflare.com/api/resources/workers/subresources/scripts/methods/list/) and "Get Settings" (…/scripts/
// subresources/script_and_version_settings/methods/get/), both read 2026-11-30: GET /accounts/{a}/workers/scripts and
// GET /accounts/{a}/workers/scripts/{name}/settings, accepted permissions include "Workers Scripts Read"; result.bindings[]
// has { name, type } with plain_text carrying `text` and secret_text / secrets_store_secret the encrypted kinds. Only a
// binding's name and type are read; its text never leaves this function.
async function workers(api: CloudflareApi, ap: string, out: Out): Promise<void> {
  const c = "workers_no_plaintext_secrets";
  const l = await safeGet(api, `${ap}/workers/scripts`);
  if (!ok(l) || !Array.isArray(resultOf(l))) return out.skip(c, l, "Workers scripts");
  const names = (resultOf(l) as unknown[]).filter(isObj).map((s) => str(s.id)).filter((x): x is string => !!x);
  // A token without Workers Scripts Read was answered 200 with an empty list on Sagentix's own account (P13 dry run,
  // 2026-11-30), so an empty list cannot tell "no Worker" from "not allowed to see them".
  if (!names.length) return out.add(c, "skipped", "the token lists no Worker: the account has none, or the token lacks Workers Scripts Read");
  for (const name of names) {
    const resource = `worker ${name}`;
    const s = await safeGet(api, `${ap}/workers/scripts/${enc(name)}/settings`);
    const res = resultOf(s);
    if (!ok(s) || !isObj(res)) { out.skip(c, s, "the Worker's settings", resource); continue; }
    const binds = arr(res.bindings).filter(isObj).map((b) => ({ name: String(b.name ?? "?"), type: String(b.type ?? "?") }));
    const plain = binds.filter((b) => b.type === "plain_text" || b.type === "json");
    const bad = plain.filter((b) => SECRET_NAME.test(b.name) && !NOT_A_SECRET_NAME.test(b.name)).map((b) => b.name);
    const enc_ = binds.filter((b) => b.type === "secret_text" || b.type === "secrets_store_secret").length;
    out.add(c, bad.length ? "fail" : "pass",
      `${binds.length} binding(s): ${plain.length} plain-text or JSON variable(s), ${bad.length} named like a credential${bad.length ? ` (${bad.slice(0, 5).join(", ")})` : ""}, ${enc_} secret(s); a credential kept as a secret required (names only were read)`, resource);
  }
}
