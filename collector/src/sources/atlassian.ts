// An Atlassian organization over the Cloud Admin REST APIs (GET only), with an organization API key that carries read
// scopes only, in ATLASSIAN_ORG_API_KEY (2026-12-14, soc2-iso-full P07).
//
// From Atlassian's OpenAPI files and pages, all read 2026-12-14 (host https://api.atlassian.com, Authorization: Bearer):
//   GET /admin/v1/orgs/{org}/users?cursor                     managed accounts: account_id, account_status (active, inactive,
//     closed), last_active, product_access[].key. links.next is a URL.                              read:accounts:admin
//   GET /admin/v2/orgs/{org}/directories/-/users?limit&cursor all directories: accountId, accountType, status (active, suspended,
//     not_invited, deactivated, for_deletion), claimStatus (managed, unmanaged), platformRoles, mfaEnabled ("Whether or not
//     a managed account has two-step verification enabled"), addedToOrg. links.next is a bare cursor, and "If present, all
//     other parameters are discarded". Deprecated: "will no longer work after June 30, 2027"; the replacement is a POST
//     search, so this source must move to it before then.                                            read:directories:admin
//   The documented GET .../directories/-/users/stats answered 403 to a key holding read:directories:admin on a live
//   organization (2026-12-14), so organization admins are counted from the user list's platformRoles instead.
//   GET /admin/v1/orgs/{org}/domains?cursor                   attributes.name, attributes.claim.status (verified).  read:domains:admin
//   GET /admin/v1/orgs/{org}/events-stream?from&to&limit      from and to are epoch milliseconds.   read:events:admin
//     https://developer.atlassian.com/cloud/admin/organization/rest/
//   GET /admin/api-access/v1/orgs/{org}/api-tokens?pageSize=1000&cursor   users' API tokens: id, status (ALLOWED, BLOCKED),
//     createdAt, expiresAt (absent when the token never expires), lastActiveAt, scopes.              read:tokens:admin
//   GET /admin/api-access/v1/orgs/{org}/api-keys?pageSize=100&cursor      the organization's own keys; "scopes" is empty for a
//     key made without scopes, which opens every admin API.                                           read:keys:admin
//     A cursor there needs the other parameters sent again. https://developer.atlassian.com/cloud/admin/api-access/rest/
//   Rate: 429 with X-RateLimit-Reset as an ISO 8601 time; Retry-After is not documented. The retry keeps Retry-After when it
//     comes and backs off otherwise. https://developer.atlassian.com/cloud/admin/organization/rest/intro/
//
// What no Atlassian API shows (2026-12-14): the authentication policies' own settings (single sign-on enforced, two-step
// verification mandatory, session length, API tokens allowed) and the external user policy. They stay an export or a
// screenshot: Atlassian Administration > Directory > Managed accounts > Export members names each account's policy and its
// settings (https://support.atlassian.com/security-and-access-policies/docs/export-managed-accounts/).
//
// Leavers are not judged here: the HR source does it, with "atlassian" among its --<hr>-idp names (directory.ts).
//
// Personal data: an account is named by its Atlassian account id, a token or key by its own id; no name or email leaves,
// except in the account list below, which goes to the client's own sos-app tenant only.
//
// ACCOUNT LIST for the access review, check atlassian.accounts (soc2-iso-full P17-b, 2026-12-17). Built from the two user
// lists the checks above already read, with the scopes already held; no extra call. From the OpenAPI file
// https://dac-static.atlassian.com/cloud/admin/organization/swagger.v3.json, linked from
// https://developer.atlassian.com/cloud/admin/organization/rest/intro/ (both read 2026-12-17), and
// https://developer.atlassian.com/cloud/admin/organization/rest/api-group-users/ and https://developer.atlassian.com/cloud/admin/scopes/
// (both read 2026-12-17):
//   GET /admin/v2/orgs/{org}/directories/-/users (read:directories:admin) gives every account in every directory, managed or
//     not: accountId, name, email, status, accountStatus, membershipStatus, platformRoles ("The admin role IDs of the user":
//     atlassian/org-admin, atlassian/site-admin, atlassian/user-access-admin, atlassian/ai-access). Its accountType is
//     documented as "atlassian" only. It is deprecated: "This API is deprecated and will no longer work after June 30, 2027";
//     the replacement is POST .../directories/{directoryId}/users/search, and this list must move with the checks above.
//   GET /admin/v1/orgs/{org}/users (read:accounts:admin) gives the managed accounts: account_type (atlassian, customer, app),
//     account_status (active, inactive, closed), last_active and product_access[].last_active. The latest of those is sent as
//     lastSignIn (Atlassian records activity, not sign-ins); an account it does not list has none.
//   Status, from the documented values of `status` ("a composite of accountStatus and membershipStatus"): active -> active;
//     suspended -> suspended; not_invited (in none of the organization's directories), deactivated (accountStatus inactive)
//     and for_deletion -> disabled. A value outside those is sent as active and marks the list not complete. An app account
//     from the v1 list: account_status active -> active, inactive or closed -> disabled.
//   admin = a platform role of org-admin, site-admin or user-access-admin (ADMIN_ROLES). roles = the platformRoles as given.
//   App accounts (account_type "app", integrations the organization manages) hold access like a person, so they are listed
//     with the role "app". Customer accounts (account_type "customer") are Jira Service Management help centre users
//     ("Can visit help center, submit help requests, and view articles (non-billable)", roleIds in the same file): not
//     workforce access, so left out and counted in the detail.
//   Left out, to ask the owner: product roles (atlassian/admin, atlassian/user on each app) come from
//     GET .../directories/-/users/{accountId}/role-assignments, one call per account; read:directories:admin covers it, but
//     the call count grows with the organization, so this list carries platform roles only.

import type { Result, Source, SourceContext } from "../types.ts";
import { accountsResult, listSkipped, type AccountRow, type AccountStatus } from "../accounts.ts";
import {
  DAY_MS, Emitter, arr, enc, fetchRest, firstIds, getAll, intOpt, isObj, listRead, ok, optStr, realSleep, redact, str, withRetry, why,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const ATLASSIAN_BASE = "https://api.atlassian.com";
export const ATLASSIAN_ENV = { key: "ATLASSIAN_ORG_API_KEY" } as const;
export const DEFAULTS = { maxOrgAdmins: 4, dormantDays: 90, tokenIdleDays: 90, eventDays: 30 } as const;
export const ATLASSIAN_CHECKS = [
  "org_admins_limited", "managed_accounts_2sv", "managed_accounts_dormant", "external_users_not_admin", "domain_verified",
  "user_tokens_expire", "user_tokens_unused", "org_keys_scoped", "audit_events_recorded", "accounts",
] as const;
type C = (typeof ATLASSIAN_CHECKS)[number];
const ORG_ID = /^[0-9a-z-]{8,64}$/i;
export const ORG_ADMIN = "atlassian/org-admin";
const ADMIN_ROLES = new Set([ORG_ADMIN, "atlassian/site-admin", "atlassian/user-access-admin"]);

export function atlassianFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch): RestApi | string {
  const key = env[ATLASSIAN_ENV.key];
  if (!key) return `${ATLASSIAN_ENV.key} is not set`;
  return fetchRest({ base: ATLASSIAN_BASE, fetchFn, headers: async () => ({ authorization: `Bearer ${key}` }) });
}

const data = (b: unknown) => (isObj(b) && Array.isArray(b.data) ? b.data : undefined);
const nextLink = (r: HttpResponse) => (isObj(r.body) && isObj(r.body.links) ? str(r.body.links.next) || undefined : undefined);
/** links.next as a cursor: a bare one, or the cursor of a URL. `again` is the query the API needs sent with it. */
export const cursorNext = (path: string, again = "") => (r: HttpResponse): string | undefined => {
  const n = nextLink(r);
  if (!n) return undefined;
  const c = /^https?:|^\/|\?/.test(n) ? new URL(n, ATLASSIAN_BASE).searchParams.get("cursor") : n;
  return c ? `${path}?${again}cursor=${enc(c)}` : undefined;
};

export const usersV1 = (org: string) => `/admin/v1/orgs/${enc(org)}/users`;
export const usersV2 = (org: string) => `/admin/v2/orgs/${enc(org)}/directories/-/users`;
export const domainsPath = (org: string) => `/admin/v1/orgs/${enc(org)}/domains`;
export const tokensPath = (org: string) => `/admin/api-access/v1/orgs/${enc(org)}/api-tokens`;
export const keysPath = (org: string) => `/admin/api-access/v1/orgs/${enc(org)}/api-keys`;
export const eventsPath = (org: string) => `/admin/v1/orgs/${enc(org)}/events-stream`;

const time = (v: unknown) => { const t = typeof v === "string" ? Date.parse(v) : NaN; return Number.isFinite(t) ? t : undefined; };
const cut = (l: { truncated: boolean }) => (l.truncated ? "; the list was cut short" : "");

type Paged = Awaited<ReturnType<typeof getAll>>;
interface UserReads { managed?: number; v2: Paged; v1: Paged }

/** Judges the people checks; returns both user lists and how many active accounts the organization manages (undefined: not readable). */
async function people(api: RestApi, org: string, o: { dormantDays: number; idp?: string; maxAdmins: number }, out: Emitter<C>, now: Date): Promise<UserReads> {
  const v2 = await getAll(api, `${usersV2(org)}?limit=100`, data, cursorNext(usersV2(org)));
  const users = "error" in v2 ? undefined : v2.items.filter(isObj);
  if ("error" in v2) {
    out.skip("org_admins_limited", v2.error, "users");
    out.skip("managed_accounts_2sv", v2.error, "users");
    out.skip("external_users_not_admin", v2.error, "users");
  } else {
    const read = listRead(v2);
    // Counted from the user list: the statistics call refused "-" (every directory) on a live organization, 2026-12-14.
    const live = users!.filter((u) => u.status === "active"), rolesHidden = live.filter((u) => !Array.isArray(u.platformRoles)).length;
    const orgAdmins = live.filter((u) => arr(u.platformRoles).includes(ORG_ADMIN)).map((u) => String(u.accountId));
    if (!live.length) out.add("org_admins_limited", "skipped", "no active user is shown to this key");
    else if (rolesHidden && orgAdmins.length <= o.maxAdmins) out.add("org_admins_limited", "skipped", `platformRoles is not shown for ${rolesHidden} of ${live.length} active user(s)`, out.resource, read);
    else out.add("org_admins_limited", orgAdmins.length <= o.maxAdmins ? "pass" : "fail", `${orgAdmins.length} organization admin(s) among ${live.length} active user(s)${firstIds(orgAdmins)}${cut(v2)}; at most ${o.maxAdmins} allowed (--atlassian-max-org-admins)`, out.resource, read);
    const managed = users!.filter((u) => u.claimStatus === "managed" && u.status === "active");
    if (o.idp) out.add("managed_accounts_2sv", "skipped", `${managed.length} active managed account(s) sign in through ${o.idp} (--atlassian-idp), so the second factor is the identity provider's; its own source shows it`);
    else if (!managed.length) out.add("managed_accounts_2sv", "skipped", "no active managed account; verify your domain and claim its accounts, then this can be read");
    else {
      const unread = managed.filter((u) => typeof u.mfaEnabled !== "boolean");
      const off = managed.filter((u) => u.mfaEnabled === false).map((u) => String(u.accountId));
      if (!off.length && unread.length) out.add("managed_accounts_2sv", "skipped", `mfaEnabled is not shown for ${unread.length} of ${managed.length} active managed account(s)`, out.resource, read);
      else out.add("managed_accounts_2sv", off.length ? "fail" : "pass",
        `${managed.length} active managed account(s), ${off.length} without two-step verification${firstIds(off)}${cut(v2)}; none required. If they sign in through an identity provider, name it with --atlassian-idp`, out.resource, read);
    }
    const external = users!.filter((u) => u.claimStatus === "unmanaged" && u.status === "active");
    const untold = external.filter((u) => !Array.isArray(u.platformRoles)).length;
    const admins = external.filter((u) => arr(u.platformRoles).some((r) => ADMIN_ROLES.has(String(r)))).map((u) => String(u.accountId));
    // Until a domain is verified and its accounts claimed, Atlassian counts every account as external, its own admins
    // included (seen live, 2026-12-14): the check would say only what domain_verified says.
    if (!users!.length) out.add("external_users_not_admin", "skipped", "no user is shown to this key");
    else if (!managed.length) out.add("external_users_not_admin", "skipped", "the organization manages no account yet, so every account counts as external; verify your domain and claim its accounts first", out.resource, read);
    else if (!admins.length && untold) out.add("external_users_not_admin", "skipped", `platformRoles is not shown for ${untold} of ${external.length} active external user(s)`, out.resource, read);
    else out.add("external_users_not_admin", admins.length ? "fail" : "pass",
      `${external.length} active external user(s) (accounts the organization does not manage), ${admins.length} holding an admin role${firstIds(admins)}${cut(v2)}; none required`, out.resource, read);
  }

  const v1 = await getAll(api, usersV1(org), data, cursorNext(usersV1(org)));
  const count = users ? users.filter((u) => u.claimStatus === "managed" && u.status === "active").length : undefined;
  if ("error" in v1) { out.skip("managed_accounts_dormant", v1.error, "managed accounts"); return { managed: count, v2, v1 }; }
  const added = new Map((users ?? []).map((u) => [String(u.accountId), time(u.addedToOrg)]));
  const before = now.getTime() - o.dormantDays * DAY_MS;
  // Only an account that opens a product: one with no product access has nothing to take away here.
  const people = v1.items.filter(isObj).filter((u) => u.account_status === "active" && u.account_type !== "app");
  const active = people.filter((u) => !Array.isArray(u.product_access) || u.product_access.length);
  const dormant: string[] = [];
  let unknown = 0;
  for (const u of active) {
    const seen = time(u.last_active) ?? Math.max(...arr(u.product_access).filter(isObj).map((p) => time(p.last_active) ?? -Infinity));
    if (Number.isFinite(seen)) { if (seen < before) dormant.push(String(u.account_id)); continue; }
    const since = added.get(String(u.account_id));
    if (since === undefined) unknown++; else if (since < before) dormant.push(String(u.account_id));
  }
  const detail = `${active.length} active managed account(s) with product access (or with none shown), ${dormant.length} not active in the last ${o.dormantDays} days${firstIds(dormant)}${unknown ? `, ${unknown} never active and with no join date shown` : ""}${cut(v1)}; none required (--atlassian-dormant-days)`;
  if (!active.length) out.add("managed_accounts_dormant", "skipped", "no active managed account with product access; nothing to judge");
  else out.add("managed_accounts_dormant", dormant.length ? "fail" : "pass", detail, out.resource, { ...listRead(v1), ...(unknown ? { complete: false } : {}) });
  return { managed: count, v2, v1 };
}

const V2_STATUS: Record<string, AccountStatus> = { active: "active", suspended: "suspended", not_invited: "disabled", deactivated: "disabled", for_deletion: "disabled" };
const V1_STATUS: Record<string, AccountStatus> = { active: "active", inactive: "disabled", closed: "disabled" };
/** The latest activity Atlassian records for a managed account, as an ISO time. */
const lastActive = (u: Obj): string | undefined => {
  const t = Math.max(time(u.last_active) ?? -Infinity, ...arr(u.product_access).filter(isObj).map((p) => time(p.last_active) ?? -Infinity));
  return Number.isFinite(t) ? new Date(t).toISOString() : undefined;
};

/** The account list for the access review, from the two user lists people() read. Counts only in its detail. */
export function accountList(reads: UserReads, ctx: Pick<SourceContext, "opts" | "now">, resource: string): Result {
  const check = "atlassian.accounts";
  if ("error" in reads.v2) return listSkipped(check, resource, `account list not readable: ${why(reads.v2.error)}`, { status: reads.v2.error.status, message: why(reads.v2.error) });
  const v1 = "error" in reads.v1 ? undefined : reads.v1.items.filter(isObj);
  const managed = new Map((v1 ?? []).map((u) => [String(u.account_id), u]));
  const rows: AccountRow[] = [], seen = new Set<string>();
  let rolesHidden = 0, oddStatus = 0;
  for (const u of reads.v2.items.filter(isObj)) {
    const id = str(u.accountId);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const roles = Array.isArray(u.platformRoles) ? u.platformRoles.map(String) : undefined;
    if (!roles) rolesHidden++;
    const status = V2_STATUS[String(u.status)];
    if (!status) oddStatus++;
    const m = managed.get(id);
    rows.push({ id, email: str(u.email), name: str(u.name), roles: roles ?? [], admin: (roles ?? []).some((r) => ADMIN_ROLES.has(r)), status: status ?? "active", lastSignIn: m ? lastActive(m) : undefined });
  }
  let customers = 0;
  for (const u of v1 ?? []) {
    const id = str(u.account_id);
    if (!id || seen.has(id)) continue;
    if (u.account_type === "customer") { customers++; continue; }
    seen.add(id);
    // An app account, or a managed account the directory list did not show: its platform roles are not known.
    if (u.account_type !== "app") rolesHidden++;
    const status = V1_STATUS[String(u.account_status)];
    if (!status) oddStatus++;
    rows.push({ id, email: str(u.email), name: str(u.name), roles: u.account_type === "app" ? ["app"] : [], admin: false, status: status ?? "active", lastSignIn: lastActive(u) });
  }
  const notes = [
    "error" in reads.v1 ? `last activity and app accounts not read (HTTP ${reads.v1.error.status} on the managed account list, scope read:accounts:admin)` : "",
    customers ? `${customers} Jira Service Management customer account(s) left out` : "",
    rolesHidden ? `platform roles not shown for ${rolesHidden} account(s)` : "",
    oddStatus ? `${oddStatus} account(s) with an undocumented status, sent as active` : "",
  ].filter(Boolean).join("; ");
  const complete = !reads.v2.truncated && !("error" in reads.v1) && !reads.v1.truncated && !rolesHidden && !oddStatus;
  return accountsResult(check, resource, rows, { ...listRead(reads.v2), complete }, ctx, notes);
}

async function tokens(api: RestApi, org: string, idleDays: number, out: Emitter<C>, now: Date, managed?: number): Promise<void> {
  const q = "pageSize=1000&";
  const l = await getAll(api, `${tokensPath(org)}?pageSize=1000`, data, cursorNext(tokensPath(org), q));
  if ("error" in l) {
    out.skip("user_tokens_expire", l.error, "user API tokens");
    out.skip("user_tokens_unused", l.error, "user API tokens");
  } else if (managed === 0 && !l.items.length) {
    // The list holds the tokens of managed accounts only: with none managed, an empty list proves nothing.
    for (const c of ["user_tokens_expire", "user_tokens_unused"] as const) out.add(c, "skipped", "the organization manages no account yet, so its users' API tokens are not listed; verify your domain and claim its accounts first");
  } else {
    const read = listRead(l), usable = l.items.filter(isObj).filter((t) => t.status !== "BLOCKED" && !((time(t.expiresAt) ?? Infinity) <= now.getTime()));
    const id = (t: Obj) => String(t.id ?? "?");
    const forever = usable.filter((t) => time(t.expiresAt) === undefined).map(id);
    out.add("user_tokens_expire", forever.length ? "fail" : "pass", `${usable.length} usable user API token(s), ${forever.length} with no expiry date${firstIds(forever, 5)}${cut(l)}; an expiry date on every one required`, out.resource, read);
    const before = now.getTime() - idleDays * DAY_MS;
    const idle = usable.filter((t) => (time(t.lastActiveAt) ?? time(t.createdAt) ?? Infinity) < before).map(id);
    out.add("user_tokens_unused", idle.length ? "fail" : "pass", `${usable.length} usable user API token(s), ${idle.length} not used in the last ${idleDays} days${firstIds(idle, 5)}${cut(l)}; none required (--atlassian-token-idle-days)`, out.resource, read);
  }
  const k = await getAll(api, `${keysPath(org)}?pageSize=100`, data, cursorNext(keysPath(org), "pageSize=100&"));
  if ("error" in k) return out.skip("org_keys_scoped", k.error, "organization API keys");
  const live = k.items.filter(isObj).filter((x) => !((time(x.expiresAt) ?? Infinity) <= now.getTime()));
  const unread = live.filter((x) => x.scopes !== undefined && !Array.isArray(x.scopes)).length;
  const open = live.filter((x) => !arr(x.scopes).length).map((x) => String(x.id ?? "?"));
  if (unread) return out.add("org_keys_scoped", "skipped", `scopes not shown for ${unread} of ${live.length} organization API key(s)`);
  out.add("org_keys_scoped", open.length ? "fail" : "pass", `${live.length} organization API key(s), ${open.length} without scopes, so open to every admin API${firstIds(open, 5)}${cut(k)}; scopes on every one required`, out.resource, listRead(k));
}

export const atlassian: Source = {
  name: "atlassian",
  options: {
    "atlassian-org": { type: "string", help: "Atlassian organization id (the address of admin.atlassian.com/o/<id>)" },
    "atlassian-idp": { type: "string", help: "the identity provider managed accounts sign in through, when single sign-on is enforced (the second factor is then judged there)" },
    "atlassian-max-org-admins": { type: "string", help: `organization admins allowed at most (default ${DEFAULTS.maxOrgAdmins})` },
    "atlassian-dormant-days": { type: "string", help: `days without activity before a managed account is dormant (default ${DEFAULTS.dormantDays})` },
    "atlassian-token-idle-days": { type: "string", help: `days without use before a user API token is unused (default ${DEFAULTS.tokenIdleDays})` },
  },
  emits: ATLASSIAN_CHECKS.map((c) => `atlassian.${c}`),
  describe: (opts) => `Atlassian organization ${optStr(opts["atlassian-org"]) ?? "(none)"} (Cloud Admin API, GET only)`,
  async run(ctx: SourceContext): Promise<Result[]> {
    const org = optStr(ctx.opts["atlassian-org"]);
    const out = new Emitter<C>("atlassian", `atlassian organization ${org ?? "(none)"}`);
    if (!org || !ORG_ID.test(org)) { out.skipAll(ATLASSIAN_CHECKS, "--atlassian-org is not given as the organization id"); return out.results; }
    const given = ctx.clients.atlassian as RestApi | null | undefined;
    const built = given !== undefined ? given : atlassianFromEnv(ctx.env);
    if (!built || typeof built === "string") { out.skipAll(ATLASSIAN_CHECKS, typeof built === "string" ? built : `${ATLASSIAN_ENV.key} is not set`); return out.results; }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const o = ctx.opts, D = DEFAULTS;

    const reads = await people(api, org, { dormantDays: intOpt(o["atlassian-dormant-days"], D.dormantDays), idp: optStr(o["atlassian-idp"]),
      maxAdmins: intOpt(o["atlassian-max-org-admins"], D.maxOrgAdmins) }, out, ctx.now);
    const managed = reads.managed;

    const dm = await getAll(api, domainsPath(org), data, cursorNext(domainsPath(org)));
    // A key with read:domains:admin got 404 "Organization not found" here on a new organization with no domain
    // added (2026-12-14), while every other call on the same organization answered: say so, never guess further.
    if ("error" in dm && dm.error.status === 404) out.add("domain_verified", "skipped", "Atlassian answered 404 to the domain list, as it did on an organization with no domain added; add and verify your domain, then run again");
    else if ("error" in dm) out.skip("domain_verified", dm.error, "domains");
    else {
      const all = dm.items.filter(isObj).map((d) => (isObj(d.attributes) ? d.attributes : {}));
      const good = all.filter((a) => isObj(a.claim) && a.claim.status === "verified").map((a) => String(a.name ?? "?"));
      out.add("domain_verified", good.length ? "pass" : "fail", `${all.length} domain(s), ${good.length} verified${firstIds(good)}; at least one required, or no account is managed by the organization`, out.resource, listRead(dm));
    }

    await tokens(api, org, intOpt(o["atlassian-token-idle-days"], D.tokenIdleDays), out, ctx.now, managed);

    const from = ctx.now.getTime() - D.eventDays * DAY_MS;
    const ev = await api.get(`${eventsPath(org)}?from=${from}&to=${ctx.now.getTime()}&limit=1&sortOrder=desc`);
    const events = ok(ev) ? data(ev.body) : undefined;
    if (!events) out.skip("audit_events_recorded", ev, "organization audit log");
    else out.add("audit_events_recorded", events.length ? "pass" : "fail", events.length ? `the organization audit log holds an event of the last ${D.eventDays} days`
      : `the organization audit log shows no event in the last ${D.eventDays} days; without Atlassian Guard or an Enterprise plan it stores none`, out.resource, { method: "log-sample" });
    out.results.push(accountList(reads, ctx, out.resource));
    return redact(out.results, [ctx.env[ATLASSIAN_ENV.key]]);
  },
};
