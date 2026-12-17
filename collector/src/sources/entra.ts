// Microsoft Entra ID over Microsoft Graph v1.0 (GET only), as an app registration with application
// permissions and the client-credentials grant.
//
// Endpoint → application permission the collector asks for (each API page's Permissions table, v1.0,
// read 2026-10-20; the pages are listed below):
//   GET /reports/authenticationMethods/userRegistrationDetails     AuditLog.Read.All      (Entra ID P1 or P2)
//   GET /identity/conditionalAccess/policies                       Policy.Read.All        (P1)
//   GET /policies/identitySecurityDefaultsEnforcementPolicy        Policy.Read.All
//   GET /policies/authorizationPolicy                              Policy.Read.All
//   GET /roleManagement/directory/roleAssignments                  RoleManagement.Read.Directory
//   GET /roleManagement/directory/roleAssignmentSchedules          RoleManagement.Read.Directory (PIM: P2 or ID Governance)
//   GET /roleManagement/directory/roleEligibilitySchedules         RoleManagement.Read.Directory (PIM: P2 or ID Governance)
//   GET /users ($select=signInActivity)                            User.Read.All + AuditLog.Read.All (P1)
//   GET /auditLogs/directoryAudits                                 AuditLog.Read.All
//   GET /subscribedSkus                                            LicenseAssignment.Read.All
//   GET /users ($select=id,accountEnabled,userType,userPrincipalName) User.Read.All
//   GET /groups/{id}/transitiveMembers                             GroupMember.Read.All (see below)
//   GET /roleManagement/directory/roleDefinitions                  RoleManagement.Read.Directory (entra.accounts)
//
// entra.accounts (soc2-iso-full P17-b, Stéphane's decision of 2026-12-17) sends the tenant's users as a list into the
// client's own tenant for the access review (../accounts.ts), with no permission beyond those above. Pages read 2026-12-17:
//   https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0 (updated 2026-05-14): User.Read.All is the
//     least-privileged permission; "When signInActivity is selected or filtered on, the maximum page size is 500";
//     signInActivity needs AuditLog.Read.All and Entra ID P1 or P2.
//   https://learn.microsoft.com/en-us/graph/api/resources/signinactivity?view=graph-rest-1.0 (updated 2025-07-05):
//     lastSuccessfulSignInDateTime is "the user's most recent successful interactive or non-interactive sign-in",
//     available from 1 December 2023 and not backfilled; it is the day sent.
//   https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0 and
//   .../rbacapplication-list-roledefinitions?view=graph-rest-1.0 (both updated 2025-07-23): RoleManagement.Read.Directory;
//     an assignment names principalId, roleDefinitionId and directoryScopeId ("/" is the whole tenant); a definition
//     names its displayName.
// The list is the stale-accounts read itself, with displayName, mail and userPrincipalName added to its $select; without
// P1 (signInActivity refused) the users are read again without it and the last sign-in is left out. Only active
// assignments at tenant scope are named as roles: a role given through a group, or eligible only through Privileged
// Identity Management, is not. admin is a role whose name ends in "Administrator"; a guest gets the role "Guest".
//
// users_mfa_covered, written from these pages, all read 2026-10-20 (ms.date, then the page's updated_at):
//   https://learn.microsoft.com/en-us/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0
//     2024-07-30, updated 2025-07-23. Application permission AuditLog.Read.All, no other listed (the
//     UserRegistrationDetails.Read.All we were asked about is on neither this page nor the permissions reference).
//     "This method doesn't work for disabled users."
//   https://learn.microsoft.com/en-us/graph/api/resources/userregistrationdetails?view=graph-rest-1.0
//     2024-07-22, updated 2025-12-03. isMfaCapable: "registered a strong authentication method for multifactor
//     authentication. The method must be allowed by the authentication methods policy" (isMfaRegistered: "may not
//     necessarily be allowed"); userType member or guest; methodsRegistered values are given only by example
//     ("such as mobilePhone, email, passKeyDeviceBound"), so PHISHING_RESISTANT is a name match [Unverified].
//   https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity
//     2025-10-22, updated 2026-06-15. "A Microsoft Entra ID P1 or P2 license is required"; the sentence names
//     Usage and insights, and the resource page above points to it for the report's licence.
//   https://learn.microsoft.com/en-us/graph/api/authentication-list-methods?view=graph-rest-1.0
//     2024-09-13, updated 2026-06-19. Not used as a fallback: Microsoft does not recommend it "where you need to
//     iterate over your entire user population for auditing or security check purposes", it needs
//     UserAuthenticationMethod.Read.All, and its method objects carry phone numbers. A tenant without the report
//     gets skipped.
//   https://learn.microsoft.com/en-us/graph/throttling-limits  2025-01-14, updated 2026-09-17. Identity and access
//     reports: five requests per 10 seconds per app per tenant. The check makes no report call of its own: it
//     reuses the registration report read for mfa_registered. 429s are retried by withRetry.
//   https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0  2025-05-16, updated 2026-05-14.
//     User.Read.All; $top at most 999. The page also names "User.EnableDisableAccount.All + User.Read.All" for
//     "read and write" of accountEnabled; reading it with User.Read.All alone, as stale_accounts does, is [Unverified].
//   https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessusers?view=graph-rest-1.0
//     2024-07-22, updated 2024-11-21. include/exclude Users, Groups, Roles; includeUsers may be None, All or
//     GuestsOrExternalUsers. conditionalaccessguestsorexternalusers (2024-04-03, updated 2025-12-03):
//     guestOrExternalUserTypes is a string and may name b2bCollaborationMember, who have userType member.
//   https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessgrantcontrols?view=graph-rest-1.0
//     2026-04-06, updated 2026-04-28. operator AND or OR; builtInControls; customAuthenticationFactors; termsOfUse;
//     authenticationStrength. authenticationstrengthpolicy (2024-07-22, updated 2026-02-13): requirementsSatisfied
//     none or mfa. conditionalaccessroot-list-policies (2024-10-17, updated 2025-07-23) shows the strength inline.
//   https://learn.microsoft.com/en-us/graph/api/group-list-transitivemembers?view=graph-rest-1.0
//     2024-05-20, updated 2025-07-23. The page names GroupMember.ReadBasic.All as least privileged, but the
//     permissions reference (https://learn.microsoft.com/en-us/graph/permissions-reference, 2026-09-14, updated
//     2026-09-15) has no such permission [Unverified]; GroupMember.Read.All, the page's next choice, is in both.
//     Default page size 100. Hidden-membership groups need Member.Read.Hidden; how they answer without it is
//     [Unverified], and an unreadable group never counts toward coverage.
//   https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults  2025-07-21, updated 2026-10-16. Admins
//     do MFA at every sign-in; other users "whenever necessary", as Microsoft decides.
//
// Each is the page's least-privileged application permission except for the two PIM schedules: their pages
// now name RoleAssignmentSchedule.Read.Directory and RoleEligibilitySchedule.Read.Directory as least
// privileged and list RoleManagement.Read.Directory as higher. The collector keeps RoleManagement.Read.Directory
// because roleAssignments needs it anyway, and it covers all three, so the app holds one permission, not three.
// With $select=signInActivity a page holds at most 500 users (user-list), hence $top=500.
//
// Pages: https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails
//   https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies
//   https://learn.microsoft.com/graph/api/identitysecuritydefaultsenforcementpolicy-get
//   https://learn.microsoft.com/graph/api/authorizationpolicy-get
//   https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments
//   https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentschedules
//   https://learn.microsoft.com/graph/api/rbacapplication-list-roleeligibilityschedules
//   https://learn.microsoft.com/graph/api/user-list
//   https://learn.microsoft.com/graph/api/directoryaudit-list
//   https://learn.microsoft.com/graph/api/subscribedsku-list
// Licences: https://learn.microsoft.com/graph/api/resources/authenticationmethods-usage-insights-overview (P1 or
// P2 for the registration report), https://learn.microsoft.com/entra/identity/conditional-access/overview (P1;
// risk-based policies need P2), https://learn.microsoft.com/entra/id-governance/licensing-fundamentals (PIM),
// all read 2026-10-20.
//
// Personal data: results carry counts and Entra object ids, never user principal names or names.

import { readFileSync } from "node:fs";
import type { Result, Source, SourceContext } from "../types.ts";
import { accountsResult, listSkipped, type AccountRow } from "../accounts.ts";
import { cachedToken, entraClientAssertion, sharedToken, tokenRequest } from "./oauth.ts";
import { optList, odataNext, odataValues, DAY_MS, Emitter, arr, enc, fetchRest, firstIds, getAll, intOpt, isObj, ok, realSleep, redact, str, why, withRetry, type HttpResponse, type Obj, type RestApi, type Sleep, listRead } from "./readonly_http.ts";

export const GRAPH_BASE = "https://graph.microsoft.com/v1.0";
export const ENTRA_ENV = { tenant: "ENTRA_TENANT_ID", client: "ENTRA_CLIENT_ID", secret: "ENTRA_CLIENT_SECRET", cert: "ENTRA_CLIENT_CERT_FILE" } as const;
export const GLOBAL_ADMIN_ROLE = "62e90394-69f5-4237-9190-012177145e10";
export const DEFAULTS = { maxGlobalAdmins: 4, maxPermanentAdmins: 2, staleDays: 90, idleMinutes: 60 };

/** "hh:mm:ss" or "d.hh:mm:ss" (the definition's WebSessionIdleTimeout) in minutes; undefined when it does not parse. */
export function idleMinutes(v: unknown): number | undefined {
  const m = typeof v === "string" ? v.match(/^(?:(\d+)\.)?(\d{1,2}):(\d{2}):(\d{2})$/) : null;
  return m ? Number(m[1] ?? 0) * 1440 + Number(m[2]) * 60 + Number(m[3]) + Number(m[4]) / 60 : undefined;
}
/** Groups and roles whose members users_mfa_covered may look up in one run. */
export const MAX_MEMBER_LOOKUPS = 100;

export const ENTRA_CHECKS = [
  "mfa_registered", "admins_phishing_resistant", "ca_mfa_all_users", "ca_blocks_legacy_auth", "security_defaults",
  "global_admins_limited", "pim_no_permanent_admins", "guest_invites_restricted", "stale_accounts",
  "audit_log_available", "risk_policies", "users_mfa_covered", "ca_compliant_device", "idle_session_timeout", "ca_avd_mfa", "accounts",
] as const;
type C = (typeof ENTRA_CHECKS)[number];

/** methodsRegistered values that resist phishing: FIDO2 security keys and passkeys, Windows Hello for Business, certificates. */
export const PHISHING_RESISTANT = /fido2|passkey|windowshello|x509|certificate/i;

const nextLink = odataNext;
const values = odataValues;
const list = (api: RestApi, path: string) => getAll(api, path, values, nextLink, 200);
type Listed = Awaited<ReturnType<typeof list>>;
const listOpt = optList;

/**
 * Builds a Graph client from ENTRA_* variables, or explains what is missing. `target` names another resource API
 * reached with the same client-credentials grant (the Defender for Endpoint API: defender_endpoint.ts).
 */
export function entraFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch,
  target: { base: string; scope: string } = { base: GRAPH_BASE, scope: "https://graph.microsoft.com/.default" }): RestApi | string {
  const tenant = env[ENTRA_ENV.tenant], client = env[ENTRA_ENV.client], secret = env[ENTRA_ENV.secret], certFile = env[ENTRA_ENV.cert];
  if (!tenant || !client || (!secret && !certFile)) return `${ENTRA_ENV.tenant}, ${ENTRA_ENV.client} and ${ENTRA_ENV.secret} or ${ENTRA_ENV.cert} are not all set`;
  const url = `https://login.microsoftonline.com/${enc(tenant)}/oauth2/v2.0/token`;
  // Shared with every other client of this app and scope in the run (Intune, the HR leaver join): one token request.
  const token = sharedToken(fetchFn, ["entra", tenant, client, target.scope, secret ?? "", certFile ?? ""], () => cachedToken(() => {
    const form: Record<string, string> = { grant_type: "client_credentials", client_id: client, scope: target.scope };
    if (certFile) {
      form.client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
      form.client_assertion = entraClientAssertion(readFileSync(certFile, "utf8"), tenant, client, Math.floor(Date.now() / 1000));
    } else form.client_secret = secret!;
    return tokenRequest(url, form, fetchFn);
  }));
  return fetchRest({ base: target.base, fetchFn, headers: async () => ({ authorization: `Bearer ${await token()}` }) });
}

export interface EntraOptions {
  maxGlobalAdmins: number; maxPermanentAdmins: number; staleDays: number;
  /** The run's options, for --no-account-lists (entra.accounts). */
  opts?: SourceContext["opts"];
  /** --entra-idle-minutes: the longest default web-session idle timeout idle_session_timeout accepts (default 60). */
  idleMinutes?: number;
  /** --entra-mfa-exempt: object ids or user principal names (any case) that users_mfa_covered does not judge. */
  mfaExempt?: string[];
  /** --entra-avd: people use Azure Virtual Desktop, so ca_avd_mfa is judged. */
  avd?: boolean;
}

// ca_avd_mfa (2026-12-14, soc2-iso-full P08). learn.microsoft.com/azure/virtual-desktop/set-up-mfa (updated 2026-07-29, read
// 2026-12-14): a policy for the Azure Virtual Desktop users targets the app "Azure Virtual Desktop" (9cdead84-…, shown as
// "Windows Virtual Desktop" in older tenants) and grants "Require multifactor authentication"; with single sign-on a second
// policy targets "Windows Cloud Login" (270efc09-…). The Resource Manager provider app (50e95039-…) "must not have
// multifactor authentication enforced", so it is never asked for.
export const AVD_APP = "9cdead84-a844-4324-93f2-b2e6bb768d07", WINDOWS_CLOUD_LOGIN = "270efc09-cd0d-444b-a71f-39af4910ec45";

interface Ca { readable: true; policies: Obj[]; mfaAll: Obj[] }
const enabled = (p: Obj) => p.state === "enabled";
const cond = (p: Obj) => (isObj(p.conditions) ? p.conditions : {});
const usersOf = (p: Obj) => (isObj(cond(p).users) ? (cond(p).users as Obj) : {});
const appsOf = (p: Obj) => (isObj(cond(p).applications) ? (cond(p).applications as Obj) : {});
const grant = (p: Obj) => (isObj(p.grantControls) ? p.grantControls : {});
const allUsers = (p: Obj) => arr(usersOf(p).includeUsers).includes("All");
const allApps = (p: Obj) => arr(appsOf(p).includeApplications).includes("All");
/** No risk, location, platform or client-app condition narrows when the policy applies. */
const unconditional = (p: Obj) => {
  const c = cond(p), apps = arr(c.clientAppTypes);
  return !arr(c.signInRiskLevels).length && !arr(c.userRiskLevels).length && !isObj(c.locations) && !isObj(c.platforms)
    && (!apps.length || apps.includes("all"));
};
const exclusions = (p: Obj) => ["excludeUsers", "excludeGroups", "excludeRoles"].reduce((n, k) => n + arr(usersOf(p)[k]).length, 0);
const name = (p: Obj) => JSON.stringify(String(p.displayName ?? p.id ?? "?"));

// ── users_mfa_covered ────────────────────────────────────────────────────────────────────────────────

/**
 * The policy makes MFA mandatory: mfa, or an authentication strength that grants the MFA claim, with no other
 * control that would do instead under OR (with mfa OR a device control, the device alone lets the user in).
 */
export const mfaMandatory = (p: Obj) => {
  const g = grant(p), builtIn = arr(g.builtInControls).map(String);
  const strength = isObj(g.authenticationStrength) ? g.authenticationStrength : undefined;
  // requirementsSatisfied is none or mfa; a strength returned without it is taken as MFA [Unverified].
  const viaStrength = strength !== undefined && strength.requirementsSatisfied !== "none";
  if (!builtIn.includes("mfa") && !viaStrength) return false;
  const others = builtIn.filter((c) => c !== "mfa").length + arr(g.customAuthenticationFactors).length + arr(g.termsOfUse).length;
  return g.operator === "AND" || others === 0;
};
/** guestOrExternalUserTypes is documented as a comma-separated string; a list is accepted too. */
const guestTypes = (v: unknown) => (isObj(v) ? [...arr(v.guestOrExternalUserTypes), ...(str(v.guestOrExternalUserTypes) ?? "").split(",")] : [])
  .map((t) => String(t).trim()).filter(Boolean);
const ids = (v: unknown) => arr(v).map(String);
const KEYWORDS = new Set(["All", "None", "GuestsOrExternalUsers"]);

interface Member { id: string; upn?: string; enabled: boolean; guest: boolean }
type Lookup = Set<string> | "unreadable";

/** Resolves groups and directory roles to user ids, each once, within MAX_MEMBER_LOOKUPS calls. */
class Directory {
  private cache = new Map<string, Lookup | "notGroup">();
  private calls = 0;
  failure?: string;
  private readonly api: RestApi;
  private readonly userIds: Set<string>;
  constructor(api: RestApi, userIds: Set<string>) { this.api = api; this.userIds = userIds; }
  private spend() {
    if (this.calls >= MAX_MEMBER_LOOKUPS) { this.failure ??= `more than ${MAX_MEMBER_LOOKUPS} group and role lookups were needed`; return false; }
    this.calls++;
    return true;
  }
  /** Transitive user members of a group; "notGroup" on 404 (a deleted group, or a principal that is not a group). */
  async group(id: string): Promise<Lookup | "notGroup"> {
    const hit = this.cache.get(`g:${id}`);
    if (hit) return hit;
    let v: Lookup | "notGroup";
    if (!this.spend()) v = "unreadable";
    else {
      const r = await list(this.api, `/groups/${enc(id)}/transitiveMembers`);
      if ("error" in r) {
        if (r.error.status === 404) v = "notGroup";
        else { v = "unreadable"; this.failure ??= `group members not readable: ${why(r.error)} (GroupMember.Read.All)`; }
      } else if (r.truncated) { v = "unreadable"; this.failure ??= "a group's member list was truncated at 200 pages"; }
      else v = new Set(r.items.filter(isObj)
        .filter((m) => m["@odata.type"] === undefined || m["@odata.type"] === "#microsoft.graph.user").map((m) => String(m.id)));
    }
    this.cache.set(`g:${id}`, v);
    return v;
  }
  async groups(gs: string[]): Promise<Lookup> {
    const out = new Set<string>();
    for (const g of gs) {
      const m = await this.group(g);
      if (m === "unreadable") return m;
      if (m !== "notGroup") for (const u of m) out.add(u);
    }
    return out;
  }
  /** Users holding a directory role (template id) by active assignment, directly or through a role-assignable group. */
  async role(id: string): Promise<Lookup> {
    const hit = this.cache.get(`r:${id}`);
    if (hit) return hit as Lookup;
    let v: Lookup;
    if (!this.spend()) v = "unreadable";
    else {
      const r = await list(this.api, `/roleManagement/directory/roleAssignments?$filter=${enc(`roleDefinitionId eq '${id}'`)}`);
      if ("error" in r) { v = "unreadable"; this.failure ??= `role assignments not readable: ${why(r.error)}`; }
      else {
        const holders = new Set<string>();
        v = holders;
        for (const pid of new Set(r.items.filter(isObj).map((a) => String(a.principalId ?? "")).filter(Boolean))) {
          if (this.userIds.has(pid)) { holders.add(pid); continue; }
          const m = await this.group(pid);   // a service principal answers 404 and holds no user
          if (m === "unreadable") { v = m; break; }
          if (m !== "notGroup") for (const u of m) holders.add(u);
        }
      }
    }
    this.cache.set(`r:${id}`, v);
    return v;
  }
  async roles(rs: string[]): Promise<Lookup> {
    const out = new Set<string>();
    for (const r of rs) {
      const m = await this.role(r);
      if (m === "unreadable") return m;
      for (const u of m) out.add(u);
    }
    return out;
  }
}

/** Who one policy covers, or why it is not credited. A failed include lookup only narrows the scope; a failed exclude lookup drops the policy. */
async function policyScope(p: Obj, dir: Directory): Promise<{ covers: (id: string) => boolean } | { dropped: string }> {
  const u = usersOf(p);
  if (guestTypes(u.excludeGuestsOrExternalUsers).includes("b2bCollaborationMember"))
    return { dropped: "excludes B2B collaboration members, member accounts this check cannot tell apart" };
  const exc = new Set(ids(u.excludeUsers));
  for (const part of [await dir.groups(ids(u.excludeGroups)), await dir.roles(ids(u.excludeRoles))]) {
    if (part === "unreadable") return { dropped: "has exclusions that could not be resolved" };
    for (const x of part) exc.add(x);
  }
  const all = ids(u.includeUsers).includes("All");
  const inc = new Set(ids(u.includeUsers).filter((x) => !KEYWORDS.has(x)));
  if (!all) for (const part of [await dir.groups(ids(u.includeGroups)), await dir.roles(ids(u.includeRoles))]) {
    if (part !== "unreadable") for (const x of part) inc.add(x);
  }
  return { covers: (id) => (all || inc.has(id)) && !exc.has(id) };
}

/**
 * mfa_registered: every member in the registration report has an MFA method registered. A B2B guest signs in with
 * its home account and registers here only when this tenant first asks for MFA, so a guest with no method yet counts
 * as covered when an enabled, unconditional, all-apps Conditional Access policy makes MFA mandatory for it (the same
 * policies users_mfa_covered credits) and the policy excludes no guest type. UAT-028 (2026-12-07,
 * Sagentix's own tenant): five guests with no sign-in since the MFA policy went on were counted as accounts without MFA.
 * Sources: userRegistrationDetails userType "member" | "guest" (learn.microsoft.com/graph/api/resources/
 * userregistrationdetails, read 2026-10-20); conditionalAccessUsers includeUsers "All" covers guests and
 * excludeGuestsOrExternalUsers takes guest types out (learn.microsoft.com/graph/api/resources/conditionalaccessusers,
 * read 2026-11-28); B2B guests and MFA: learn.microsoft.com/entra/external-id/authentication-conditional-access.
 */
async function mfaRegistered(api: RestApi, out: Emitter<C>, users: Obj[], ca: Ca | undefined) {
  const id = (u: Obj) => String(u.id ?? "?");
  const guest = (u: Obj) => String(u.userType ?? "").toLowerCase() === "guest";
  const without = users.filter((u) => u.isMfaRegistered !== true);
  const members = without.filter((u) => !guest(u)).map(id);
  const guests = without.filter(guest).map(id);
  let covered: string[] = [], credited: string[] = [];
  if (guests.length && ca) {
    const dir = new Directory(api, new Set(users.map(id)));
    const scopes: ((x: string) => boolean)[] = [];
    for (const p of ca.policies.filter((p) => enabled(p) && allApps(p) && unconditional(p) && mfaMandatory(p))) {
      if (guestTypes(usersOf(p).excludeGuestsOrExternalUsers).length) continue;
      const s = await policyScope(p, dir);
      if ("dropped" in s) continue;
      scopes.push(s.covers);
      credited.push(name(p));
    }
    covered = guests.filter((g) => scopes.some((f) => f(g)));
    if (!covered.length) credited = [];
  }
  const open = [...members, ...guests.filter((g) => !covered.includes(g))];
  out.add("mfa_registered", open.length ? "fail" : "pass",
    `${users.length - without.length} of ${users.length} users in the registration report registered for MFA; ${members.length} member(s) not${firstIds(members)}`
    + (guests.length ? `; ${guests.length} guest(s) not, ${covered.length} of them required to use MFA at sign-in by ${credited.length ? credited.slice(0, 3).join(", ") : "no credited Conditional Access policy"}${firstIds(guests.filter((g) => !covered.includes(g)))}` : "")
    + "; every member must register, and every guest must register or be required to use MFA");
}

/**
 * Every enabled member account has a strong method registered and allowed by policy (isMfaCapable) and is in scope of
 * an MFA requirement: security defaults, or an enabled, unconditional, all-apps Conditional Access policy whose
 * include and exclude lists are resolved to users. Guests and disabled accounts are counted, not judged; accounts named
 * by --entra-mfa-exempt (break-glass) are listed by object id, not judged.
 */
async function usersMfaCovered(api: RestApi, out: Emitter<C>, regs: Listed, ca: Ca | undefined, sdOn: boolean | undefined, exempt: string[]) {
  const C_ = "users_mfa_covered" as const;
  if ("error" in regs) {
    out.add(C_, "skipped", `authentication methods registration report not readable: ${why(regs.error)}; the report needs AuditLog.Read.All and Entra ID P1 or P2`);
    return;
  }
  const report = new Map(regs.items.filter(isObj).map((r) => [String(r.id ?? "?"), r] as const));
  const guestType = (v: unknown) => String(v ?? "").toLowerCase() === "guest";

  // Who is judged: /users when readable, else the report itself (which leaves disabled users out).
  const us = await list(api, "/users?$select=id,accountEnabled,userType,userPrincipalName&$top=999");
  const people: Member[] = "error" in us
    ? [...report.values()].map((r) => ({ id: String(r.id ?? "?"), upn: str(r.userPrincipalName), enabled: true, guest: guestType(r.userType) }))
    : us.items.filter(isObj).map((u) => ({ id: String(u.id ?? "?"), upn: str(u.userPrincipalName), enabled: u.accountEnabled !== false, guest: guestType(u.userType) }));
  const truncated = regs.truncated || (!("error" in us) && us.truncated);

  const wanted = new Set(exempt.map((e) => e.toLowerCase()));
  const matched = new Set<string>();
  const isExempt = (m: Member) => {
    const hit = [m.id, m.upn, str(report.get(m.id)?.userPrincipalName)].filter((k): k is string => !!k).map((k) => k.toLowerCase()).filter((k) => wanted.has(k));
    for (const k of hit) matched.add(k);
    return hit.length > 0;
  };
  const live = people.filter((m) => !m.guest && m.enabled);
  const exempted = live.filter(isExempt);
  const judged = live.filter((m) => !exempted.includes(m));
  const capable = (id: string) => report.get(id)?.isMfaCapable === true;
  const resistant = (id: string) => arr(report.get(id)?.methodsRegistered).some((x) => PHISHING_RESISTANT.test(String(x)));

  const notes = [`not judged: ${people.filter((m) => m.guest).length} guest(s), ${people.filter((m) => !m.guest && !m.enabled).length} disabled`];
  if (exempted.length) notes.push(`${exempted.length} exempt by --entra-mfa-exempt${firstIds(exempted.map((m) => m.id))}, ${exempted.filter((m) => capable(m.id)).length} of them with a strong method registered`);
  if (wanted.size > matched.size) notes.push(`${wanted.size - matched.size} --entra-mfa-exempt value(s) matched no enabled member account`);
  if ("error" in us) notes.push(`accounts taken from the registration report because /users is not readable: ${why(us.error)}`);
  if (!judged.length) { out.add(C_, "skipped", `no enabled member account to judge; ${notes.join("; ")}`); return; }
  // 2026-12-01 (Sagentix's own tenant, the hour Entra ID P1 arrived): the report answered 200 with no row at all while
  // two enabled members exist, and every one was counted as having no strong method. An empty report beside enabled
  // members is a report not yet filled ("may take up to 24 hours" after licensing is the usual Microsoft wording for these
  // reports [unconfirmed for this one]), so the check waits for it instead of failing every account.
  if (report.size === 0) { out.add(C_, "skipped", `the registration report lists no user yet while ${judged.length} enabled member account(s) exist; it fills in after Entra ID P1 or P2 is first licensed; ${notes.join("; ")}`); return; }

  // Coverage: security defaults cover everyone; otherwise each credited Conditional Access policy covers its resolved scope.
  const dir = new Directory(api, new Set([...people.map((m) => m.id), ...report.keys()]));
  let covers: (id: string) => boolean;
  let how: string;
  if (sdOn === true) {
    covers = () => true;
    how = "security defaults are on (admins at every sign-in, other users when Microsoft judges it necessary)";
  } else if (ca) {
    const scopes: ((id: string) => boolean)[] = [], dropped: string[] = [];
    for (const p of ca.policies.filter((p) => enabled(p) && allApps(p) && unconditional(p) && mfaMandatory(p))) {
      const s = await policyScope(p, dir);
      if ("dropped" in s) dropped.push(`${name(p)} ${s.dropped}`);
      else scopes.push(s.covers);
    }
    covers = (id) => scopes.some((f) => f(id));
    how = `${scopes.length} enabled Conditional Access polic(ies) for all apps, without risk, location, platform or client-app conditions, make MFA mandatory`;
    if (dropped.length) notes.push(`not credited: ${dropped.slice(0, 3).join("; ")}`);
  } else {
    out.add(C_, "skipped", `${judged.length} enabled member account(s), but security defaults are ${sdOn === false ? "off" : "not readable"} and Conditional Access is not readable, so MFA coverage cannot be seen; ${notes.join("; ")}`);
    return;
  }

  const weak = judged.filter((m) => !capable(m.id)).map((m) => m.id);
  const absent = judged.filter((m) => !report.has(m.id)).length;
  const uncovered = judged.filter((m) => !covers(m.id)).map((m) => m.id);
  const pr = judged.filter((m) => capable(m.id) && resistant(m.id)).length;
  const summary = `${judged.length} enabled member account(s) judged; ${judged.length - weak.length} have a strong method registered and allowed by policy (isMfaCapable), ${pr} of them a phishing-resistant one; ${judged.length - uncovered.length} are in scope of MFA: ${how}`;
  const tail = notes.join("; ");
  if (!weak.length && !uncovered.length) {
    if (truncated) out.add(C_, "skipped", `${summary}; but a list was truncated at 200 pages, so not every account was seen; ${tail}`);
    else out.add(C_, "pass", `${summary}; ${tail}`);
  } else if (!weak.length && dir.failure) {
    out.add(C_, "skipped", `${summary}; ${uncovered.length} not shown covered${firstIds(uncovered)}, but ${dir.failure}; ${tail}`);
  } else {
    out.add(C_, "fail", `${summary}; ${weak.length} without a strong method${absent ? ` (${absent} missing from the registration report)` : ""}${firstIds(weak)}; ${uncovered.length} not covered${firstIds(uncovered)}; both required of every account${dir.failure ? `; ${dir.failure}` : ""}; ${tail}`);
  }
}

export async function entraChecks(api: RestApi, tenant: string, o: EntraOptions, now: Date): Promise<Result[]> {
  const out = new Emitter<C>("entra", `entra tenant ${tenant}`);

  // Licences decide whether a missing P2 feature is "skipped" rather than "fail".
  const skus = await list(api, "/subscribedSkus");
  const plans = "error" in skus ? undefined : new Set(skus.items.filter(isObj).filter((s) => s.capabilityStatus === undefined || s.capabilityStatus === "Enabled")
    .flatMap((s) => arr(s.servicePlans).filter(isObj).map((p) => String(p.servicePlanName))));
  const p2 = plans ? plans.has("AAD_PREMIUM_P2") : undefined;
  // PIM comes with P2 or with Entra ID Governance: "You need either Microsoft Entra ID Governance licenses or Microsoft
  // Entra ID P2 licenses to use PIM" (learn.microsoft.com/entra/id-governance/licensing-fundamentals, updated
  // 2026-10-16, read 2026-10-26). Governance's service plan is Entra_Identity_Governance (licensing-service-plan-
  // reference, updated 2026-09-29, read 2026-10-26), also inside Microsoft 365 E7 and the Entra Suite.
  const pim = plans ? plans.has("AAD_PREMIUM_P2") || plans.has("Entra_Identity_Governance") : undefined;
  const premium = plans ? plans.has("AAD_PREMIUM") || plans.has("AAD_PREMIUM_P2") : undefined;

  // Authentication methods registration.
  const regs = await list(api, "/reports/authenticationMethods/userRegistrationDetails");
  if ("error" in regs) {
    out.skip("mfa_registered", regs.error, "authentication methods registration report");
    out.skip("admins_phishing_resistant", regs.error, "authentication methods registration report");
  } else {
    const users = regs.items.filter(isObj);
    if (!users.length) out.add("mfa_registered", "skipped", "the registration report lists no user");
    const admins = users.filter((u) => u.isAdmin === true);
    const weak = admins.filter((u) => !arr(u.methodsRegistered).some((m) => PHISHING_RESISTANT.test(String(m)))).map((u) => String(u.id ?? "?"));
    if (!admins.length) out.add("admins_phishing_resistant", "skipped", "the registration report flags no user as admin (isAdmin)");
    else out.add("admins_phishing_resistant", weak.length ? "fail" : "pass",
      `${admins.length - weak.length} of ${admins.length} admins have a phishing-resistant method registered (FIDO2 or passkey, Windows Hello for Business, certificate); ${weak.length} do not${firstIds(weak)}`);
  }

  // Conditional Access.
  const caR = await list(api, "/identity/conditionalAccess/policies");
  let ca: Ca | undefined;
  if ("error" in caR) {
    for (const c of ["ca_mfa_all_users", "ca_blocks_legacy_auth", "risk_policies", "ca_compliant_device"] as const) out.skip(c, caR.error, "Conditional Access policies");
    if (o.avd) out.skip("ca_avd_mfa", caR.error, "Conditional Access policies");
    else out.add("ca_avd_mfa", "skipped", "not judged: give --entra-avd if people use Azure Virtual Desktop");
  } else {
    const policies = caR.items.filter(isObj);
    const mfaAll = policies.filter((p) => enabled(p) && allUsers(p) && allApps(p) && unconditional(p)
      && (arr(grant(p).builtInControls).includes("mfa") || isObj(grant(p).authenticationStrength)));
    ca = { readable: true, policies, mfaAll };
    const reportOnly = policies.filter((p) => p.state === "enabledForReportingButNotEnforced").length;
    out.add("ca_mfa_all_users", mfaAll.length ? "pass" : "fail",
      `${policies.length} Conditional Access polic(ies), ${reportOnly} report-only; ${mfaAll.length} enabled for all users and all apps, without risk, location, platform or client-app conditions, requiring MFA or an authentication strength${mfaAll.length ? ` (${mfaAll.slice(0, 5).map((p) => `${name(p)} with ${exclusions(p)} exclusion(s)`).join(", ")})` : ""}; at least one required`);
    const legacy = policies.filter((p) => enabled(p) && allUsers(p) && arr(grant(p).builtInControls).includes("block")
      && ["exchangeActiveSync", "other"].every((t) => arr(cond(p).clientAppTypes).includes(t)));
    out.add("ca_blocks_legacy_auth", legacy.length ? "pass" : "fail",
      `${legacy.length} enabled polic(ies) block clientAppTypes exchangeActiveSync and other for all users${legacy.length ? ` (${legacy.slice(0, 5).map(name).join(", ")})` : ""}; at least one required`);
    // ca_compliant_device (P08, 2026-11-28): an enabled policy for all users and all apps whose grant needs a
    // compliant or hybrid-joined device. conditionalaccessgrantcontrols (learn.microsoft.com/graph/api/resources/
    // conditionalaccessgrantcontrols?view=graph-rest-1.0, read 2026-11-28): builtInControls include compliantDevice and
    // domainJoinedDevice; operator AND or OR. With OR, any other control in the list (mfa, for one) lets a person in from
    // a device nobody checked, so a device control counts only under AND or as the policy's only kind of control.
    // conditionalaccessapplications and conditionalaccessusers (same date): includeApplications and includeUsers "All".
    // Licence: Entra ID P1 (learn.microsoft.com/entra/identity/conditional-access/overview, read 2026-11-28).
    const DEVICE = ["compliantDevice", "domainJoinedDevice"];
    const device = policies.filter((p) => {
      const g = grant(p), bic = arr(g.builtInControls).map(String);
      if (!enabled(p) || !allUsers(p) || !allApps(p) || !bic.some((c) => DEVICE.includes(c))) return false;
      return g.operator === "AND" || bic.every((c) => DEVICE.includes(c));
    });
    // Without Entra ID P1 a tenant cannot run Conditional Access, so "none" is a licence, not a setting (as risk_policies
    // treats P2): skipped, never failed. Found on Sagentix's own tenant on 2026-11-28 (security defaults, no P1).
    const deviceHead = `${device.length} enabled polic(ies) for all users and all apps require a compliant or hybrid-joined device (under AND, or as the only grant)`;
    if (device.length) out.add("ca_compliant_device", "pass", `${deviceHead} (${device.slice(0, 5).map((p) => `${name(p)} with ${exclusions(p)} exclusion(s)`).join(", ")})`);
    else if (premium === false) out.add("ca_compliant_device", "skipped", `${deviceHead}, and the tenant has no Entra ID P1 (AAD_PREMIUM) to run one`);
    else if (premium === undefined) out.add("ca_compliant_device", "skipped", `${deviceHead}; licences not readable, so P1 cannot be confirmed (/subscribedSkus)`);
    else out.add("ca_compliant_device", "fail", `${deviceHead}; the tenant has Entra ID P1, and at least one is required`);
    // Azure Virtual Desktop: an enabled policy that reaches the app (by its id or All) and makes MFA mandatory.
    // The app must be reached and not excluded, the policy must apply to someone (all users, or a named group or user, as
    // Microsoft's own example scopes it to the Virtual Desktop users), and no location, risk, platform or client-app
    // condition may narrow when MFA is asked for.
    const reaches = (p: Obj, app: string) => (allApps(p) || arr(appsOf(p).includeApplications).includes(app)) && !arr(appsOf(p).excludeApplications).includes(app);
    const someone = (p: Obj) => { const u = usersOf(p), inc = arr(u.includeUsers); return !inc.includes("None") && (inc.length > 0 || arr(u.includeGroups).length > 0 || arr(u.includeRoles).length > 0); };
    const avd = policies.filter((p) => enabled(p) && reaches(p, AVD_APP) && someone(p) && unconditional(p) && (mfaMandatory(p) || isObj(grant(p).authenticationStrength)));
    const cloudLogin = avd.some((p) => reaches(p, WINDOWS_CLOUD_LOGIN));
    if (!o.avd) out.add("ca_avd_mfa", "skipped", "not judged: give --entra-avd if people use Azure Virtual Desktop");
    else out.add("ca_avd_mfa", avd.length ? "pass" : "fail", `${avd.length} enabled polic(ies) reach the Azure Virtual Desktop app (${AVD_APP}, or All, without excluding it) for a set of users, with no location, risk, platform or client-app condition, and require MFA or an authentication strength${avd.length ? ` (${avd.slice(0, 5).map((p) => `${name(p)} with ${exclusions(p)} exclusion(s)`).join(", ")})` : ""}; at least one required. Windows Cloud Login, which single sign-on to the session hosts uses, is ${cloudLogin ? "" : "not "}covered by one of them`);
    const risk = policies.filter((p) => enabled(p) && (arr(cond(p).signInRiskLevels).length > 0 || arr(cond(p).userRiskLevels).length > 0));
    if (risk.length) out.add("risk_policies", "pass", `${risk.length} enabled polic(ies) act on sign-in or user risk (${risk.slice(0, 5).map(name).join(", ")})`);
    else if (p2 === false) out.add("risk_policies", "skipped", "no risk-based policy, and the tenant has no Entra ID P2 (AAD_PREMIUM_P2) to run one");
    else if (p2 === undefined) out.add("risk_policies", "skipped", "no risk-based policy; licences not readable, so P2 cannot be confirmed (/subscribedSkus)");
    else out.add("risk_policies", "fail", "the tenant has Entra ID P2 but no enabled Conditional Access policy acts on sign-in or user risk");
  }

  // Security defaults: on, or off because Conditional Access requires MFA for everyone.
  const sd = await api.get("/policies/identitySecurityDefaultsEnforcementPolicy");
  const sdOn = ok(sd) && isObj(sd.body) ? sd.body.isEnabled : undefined;
  if (typeof sdOn !== "boolean") out.skip("security_defaults", sd, "security defaults policy");
  else if (sdOn) out.add("security_defaults", "pass", "security defaults isEnabled is true");
  else if (!ca) out.add("security_defaults", "skipped", "security defaults are off and Conditional Access is not readable, so the replacement cannot be seen");
  else out.add("security_defaults", ca.mfaAll.length ? "pass" : "fail",
    `security defaults isEnabled is false; ${ca.mfaAll.length} enabled Conditional Access polic(ies) require MFA for all users and apps; one of the two is required`);

  if (!("error" in regs) && regs.items.some(isObj)) await mfaRegistered(api, out, regs.items.filter(isObj), ca);

  // Per account: a strong method registered, and in scope of an MFA requirement.
  await usersMfaCovered(api, out, regs, ca, typeof sdOn === "boolean" ? sdOn : undefined, o.mfaExempt ?? []);

  // Global Administrators.
  const ga = await list(api, `/roleManagement/directory/roleAssignments?$filter=${enc(`roleDefinitionId eq '${GLOBAL_ADMIN_ROLE}'`)}`);
  if ("error" in ga) out.skip("global_admins_limited", ga.error, "Global Administrator role assignments");
  else {
    const principals = [...new Set(ga.items.filter(isObj).filter((a) => a.roleDefinitionId === undefined || a.roleDefinitionId === GLOBAL_ADMIN_ROLE).map((a) => String(a.principalId ?? "?")))];
    const over = principals.length > o.maxGlobalAdmins;
    out.add("global_admins_limited", over ? "fail" : "pass",
      `${principals.length} principal(s) hold Global Administrator as an active assignment${over ? firstIds(principals) : ""}; at most ${o.maxGlobalAdmins} allowed (--entra-max-global-admins)`);
  }

  // PIM: permanent active vs eligible Global Administrator.
  if (pim === false) out.add("pim_no_permanent_admins", "skipped", "Privileged Identity Management needs Entra ID P2 (AAD_PREMIUM_P2) or Entra ID Governance (Entra_Identity_Governance); the tenant has neither");
  else {
    const act = await list(api, "/roleManagement/directory/roleAssignmentSchedules");
    const elig = "error" in act ? act : await list(api, "/roleManagement/directory/roleEligibilitySchedules");
    if ("error" in act) out.skip("pim_no_permanent_admins", act.error, "role assignment schedules");
    else if ("error" in elig) out.skip("pim_no_permanent_admins", elig.error, "role eligibility schedules");
    else {
      const isGa = (s: Obj) => s.roleDefinitionId === GLOBAL_ADMIN_ROLE;
      const expiry = (s: Obj) => (isObj(s.scheduleInfo) && isObj(s.scheduleInfo.expiration) ? s.scheduleInfo.expiration.type : undefined);
      const permanent = act.items.filter(isObj).filter((s) => isGa(s) && s.assignmentType !== "Activated" && (expiry(s) === "noExpiration" || expiry(s) === undefined));
      const eligible = elig.items.filter(isObj).filter(isGa);
      const ids = permanent.map((s) => String(s.principalId ?? "?"));
      const over = permanent.length > o.maxPermanentAdmins;
      out.add("pim_no_permanent_admins", over ? "fail" : "pass",
        `${permanent.length} permanent active and ${eligible.length} eligible Global Administrator assignment(s)${over ? firstIds(ids) : ""}; at most ${o.maxPermanentAdmins} permanent (break-glass) allowed (--entra-max-permanent-admins)`);
    }
  }

  // Guests.
  const az = await api.get("/policies/authorizationPolicy");
  const azBody = ok(az) ? (isObj(az.body) && Array.isArray(az.body.value) ? az.body.value[0] : az.body) : undefined;
  const invites = isObj(azBody) ? str(azBody.allowInvitesFrom) : undefined;
  if (!invites) out.skip("guest_invites_restricted", az, "authorization policy (allowInvitesFrom)");
  else {
    const guests = await list(api, `/users?$filter=${enc("userType eq 'Guest'")}&$select=id&$top=999`);
    const count = "error" in guests ? "guest count not readable" : `${guests.items.length} guest account(s) in the directory`;
    const restricted = invites === "none" || invites === "adminsAndGuestInviters";
    out.add("guest_invites_restricted", restricted ? "pass" : "fail",
      `allowInvitesFrom is ${JSON.stringify(invites)}; "none" or "adminsAndGuestInviters" required; ${count}`);
  }

  // Stale accounts (signInActivity needs P1 and AuditLog.Read.All).
  const us = await list(api, "/users?$select=id,accountEnabled,userType,createdDateTime,signInActivity,displayName,mail,userPrincipalName&$top=500");
  if ("error" in us) out.skip("stale_accounts", us.error, "users with signInActivity");
  else {
    const cutoff = now.getTime() - o.staleDays * DAY_MS;
    const live = us.items.filter(isObj).filter((u) => u.accountEnabled !== false);
    // Only a successful sign-in counts. signInActivity (learn.microsoft.com/graph/api/resources/signinactivity,
    // updated 2025-07-05, read 2026-10-26): lastSignInDateTime "records the last time a user attempted an interactive
    // sign-in to the directory—whether the attempt was successful or not", lastNonInteractiveSignInDateTime likewise
    // ("either successfully or unsuccessfully"), and lastSuccessfulSignInDateTime is the one to "use ... if you need to
    // determine when the account was truly accessed". A password spray against an abandoned account kept it "active".
    // With no successful sign-in recorded, the account is judged by its creation date.
    const stale = live.filter((u) => {
      const s = isObj(u.signInActivity) ? u.signInActivity : {};
      const last = Date.parse(String(s.lastSuccessfulSignInDateTime));
      if (Number.isFinite(last)) return last < cutoff;
      const created = Date.parse(String(u.createdDateTime));
      return Number.isFinite(created) && created < cutoff;
    }).map((u) => String(u.id ?? "?"));
    out.add("stale_accounts", stale.length ? "fail" : "pass",
      `${stale.length} of ${live.length} enabled account(s) have not signed in successfully for ${o.staleDays} days (failed attempts do not count)${firstIds(stale)}; none allowed (--entra-stale-days)${us.truncated ? "; list truncated at 200 pages" : ""}`,
      out.resource, listRead(us));
  }

  out.results.push(await entraAccounts(api, out.resource, us, o, now));

  // idle_session_timeout (P08, 2026-11-28): GET /policies/activityBasedTimeoutPolicies, Policy.Read.All
  // (learn.microsoft.com/graph/api/activitybasedtimeoutpolicy-list?view=graph-rest-1.0, read 2026-11-28). The resource page
  // (…/resources/activitybasedtimeoutpolicy, read 2026-11-28): definition is one JSON string, {"ActivityBasedTimeoutPolicy":
  // {"Version":1,"ApplicationPolicies":[{"ApplicationId":"default","WebSessionIdleTimeout":"01:00:00"}]}}; ApplicationId
  // "default" or the Azure portal's; isOrganizationDefault marks the one tenant default. Microsoft 365's "Idle session
  // timeout" (learn.microsoft.com/microsoft-365/admin/manage/idle-session-timeout-web-apps, read 2026-11-28) covers web
  // apps only; whether it writes this same policy is not stated there.
  const ab = await list(api, "/policies/activityBasedTimeoutPolicies");
  if ("error" in ab) out.skip("idle_session_timeout", ab.error, "activity-based timeout policies");
  else {
    const found: number[] = [];
    let unparsed = 0;
    for (const p of ab.items.filter(isObj)) for (const d of arr(p.definition)) {
      let def: unknown;
      try { def = JSON.parse(String(d)); } catch { unparsed++; continue; }
      const aps = isObj(def) && isObj(def.ActivityBasedTimeoutPolicy) ? arr(def.ActivityBasedTimeoutPolicy.ApplicationPolicies).filter(isObj) : [];
      for (const ap of aps) if (ap.ApplicationId === "default") { const m = idleMinutes(ap.WebSessionIdleTimeout); if (m === undefined) unparsed++; else found.push(m); }
    }
    const worst = found.length ? Math.max(...found) : undefined;
    if (worst === undefined && unparsed) out.add("idle_session_timeout", "skipped", `${ab.items.length} activity-based timeout polic(ies), none whose default web-session idle timeout parses`);
    else out.add("idle_session_timeout", worst !== undefined && worst <= (o.idleMinutes ?? DEFAULTS.idleMinutes) ? "pass" : "fail",
      worst === undefined ? `${ab.items.length} activity-based timeout polic(ies), none for ApplicationId "default": web sessions never sign out when idle; at most ${o.idleMinutes ?? DEFAULTS.idleMinutes} min required (--entra-idle-minutes)`
        : `default web-session idle timeout ${Math.round(worst)} min; at most ${o.idleMinutes ?? DEFAULTS.idleMinutes} min required (--entra-idle-minutes)`);
  }

  // Directory audit log.
  const al = await api.get("/auditLogs/directoryAudits?$top=1");
  const first = ok(al) ? values(al.body) : undefined;
  // An empty log is a quiet tenant, not a missing one: "Microsoft Entra data retention" (learn.microsoft.com/entra/
  // identity/monitoring-health/reference-reports-data-retention, updated 2026-03-25, read 2026-10-26) keeps audit logs
  // "Seven days" on Entra ID Free and 30 days on P1 and P2, so a week with no change on Free leaves nothing to read:
  // empty is skipped there (or when licences are unreadable). Thirty days without one entry on P1 or P2 still fails.
  if (!first) out.skip("audit_log_available", al, "directory audit log");
  else if (first.length) out.add("audit_log_available", "pass", `directory audit log readable; latest entry at ${String(isObj(first[0]) ? first[0].activityDateTime : "?")}`);
  else if (premium === true) out.add("audit_log_available", "fail", "directory audit log readable but empty, and Entra ID P1 or P2 keeps 30 days of entries");
  else out.add("audit_log_available", "skipped", `directory audit log readable but empty; ${premium === false ? "Entra ID Free keeps audit entries seven days" : "licences not readable (/subscribedSkus), and Entra ID Free keeps audit entries seven days"}, so a quiet week shows none`);

  return out.results;
}

/** entra.accounts: the users read above (or again without signInActivity), with their tenant-wide directory roles. */
async function entraAccounts(api: RestApi, resource: string, withSignIn: Listed, o: EntraOptions, now: Date): Promise<Result> {
  const check = "entra.accounts", notes: string[] = [];
  let us = withSignIn;
  if ("error" in us) {
    us = await list(api, "/users?$select=id,accountEnabled,userType,displayName,mail,userPrincipalName&$top=999");
    if ("error" in us) return listSkipped(check, resource, `users not readable: ${why(us.error)}`, { status: us.error.status, message: why(us.error) });
    notes.push("last sign-in not readable (signInActivity needs AuditLog.Read.All and Entra ID P1 or P2)");
  }
  const roleOf = new Map<string, string[]>();
  const defs = await list(api, "/roleManagement/directory/roleDefinitions?$select=id,displayName");
  const ras = await list(api, "/roleManagement/directory/roleAssignments?$select=principalId,roleDefinitionId,directoryScopeId");
  if ("error" in defs || "error" in ras) notes.push(`directory roles not readable (${why("error" in ras ? ras.error : (defs as { error: HttpResponse }).error)})`);
  else {
    const name = new Map(defs.items.filter(isObj).map((d) => [String(d.id ?? ""), str(d.displayName) ?? String(d.id ?? "?")]));
    for (const a of ras.items.filter(isObj)) {
      if (a.directoryScopeId !== "/") continue;
      const p = String(a.principalId ?? ""), r = name.get(String(a.roleDefinitionId ?? "")) ?? String(a.roleDefinitionId ?? "?");
      roleOf.set(p, [...(roleOf.get(p) ?? []), r]);
    }
    if (ras.truncated || defs.truncated) notes.push("role assignments cut short");
  }
  const rows: AccountRow[] = us.items.filter(isObj).map((u) => {
    const id = String(u.id ?? ""), roles = [...(roleOf.get(id) ?? []), ...(u.userType === "Guest" ? ["Guest"] : [])];
    const s = isObj(u.signInActivity) ? u.signInActivity : {};
    return { id, email: str(u.mail) ?? str(u.userPrincipalName), name: str(u.displayName), roles, admin: roles.some((r) => /administrator$/i.test(r)),
      status: u.accountEnabled === false ? "disabled" : "active", lastSignIn: str(s.lastSuccessfulSignInDateTime) };
  });
  // Accounts sent without their roles are not a whole list: the review could not see who administers the tenant.
  const rolesWhole = !("error" in defs) && !("error" in ras) && !defs.truncated && !ras.truncated;
  return accountsResult(check, resource, rows, { ...listRead(us), complete: !us.truncated && rolesWhole }, { opts: o.opts ?? {}, now }, notes.join("; "));
}

export const entra: Source = {
  name: "entra",
  options: {
    "entra-max-global-admins": { type: "string", help: `principals allowed to hold Global Administrator (default ${DEFAULTS.maxGlobalAdmins})` },
    "entra-max-permanent-admins": { type: "string", help: `permanent (non-PIM) Global Administrator assignments allowed (default ${DEFAULTS.maxPermanentAdmins})` },
    "entra-idle-minutes": { type: "string", help: `minutes a web session may stay idle before Entra signs it out (default ${DEFAULTS.idleMinutes}, a Sagentix default)` },
    "entra-stale-days": { type: "string", help: `days without sign-in before an enabled account is stale (default ${DEFAULTS.staleDays})` },
    "entra-avd": { type: "boolean", help: "people use Azure Virtual Desktop: judge whether Conditional Access requires MFA for it" },
    "entra-mfa-exempt": { type: "string", multiple: true, help: "object id or user principal name of an account users_mfa_covered does not judge, such as a break-glass account (repeatable or comma-separated); results name it by object id only" },
  },
  emits: ENTRA_CHECKS.map((c) => `entra.${c}`),
  describe: () => "Entra ID tenant in ENTRA_TENANT_ID (Microsoft Graph v1.0)",
  async run(ctx: SourceContext) {
    const tenant = ctx.env[ENTRA_ENV.tenant] ?? "(unknown)";
    const given = ctx.clients.entra as RestApi | null | undefined;
    const built = given !== undefined ? given : entraFromEnv(ctx.env);
    if (!built || typeof built === "string") {
      const out = new Emitter<C>("entra", `entra tenant ${tenant}`);
      out.skipAll(ENTRA_CHECKS, typeof built === "string" ? built : "no Graph client");
      return out.results;
    }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const o: EntraOptions = {
      maxGlobalAdmins: intOpt(ctx.opts["entra-max-global-admins"], DEFAULTS.maxGlobalAdmins),
      maxPermanentAdmins: intOpt(ctx.opts["entra-max-permanent-admins"], DEFAULTS.maxPermanentAdmins),
      staleDays: intOpt(ctx.opts["entra-stale-days"], DEFAULTS.staleDays),
      idleMinutes: intOpt(ctx.opts["entra-idle-minutes"], DEFAULTS.idleMinutes),
      mfaExempt: listOpt(ctx.opts["entra-mfa-exempt"]),
      avd: ctx.opts["entra-avd"] === true,
      opts: ctx.opts,
    };
    return redact(await entraChecks(api, tenant, o, ctx.now), [ctx.env[ENTRA_ENV.secret]]);
  },
};
