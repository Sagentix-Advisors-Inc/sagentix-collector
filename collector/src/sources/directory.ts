// The identity provider's side of the HR leaver check (hris.ts): given the work email of a person who left, is their
// account still active, and when was it disabled or deleted? It reuses the identity sources' own clients and the
// credentials the customer already gave them (okta.ts, entra.ts, google_workspace.ts, jumpcloud.ts), so it adds no
// permission and no check of its own: the identity sources keep their checks, and this answers one question per person.
// GET only. A person is looked up by email; the email goes to the customer's own identity provider and never into a result.
//
// Endpoints, fields and permissions (all read 2026-11-07):
//   Okta     GET /api/v1/users?search=profile.email eq "<email>"                         okta.users.read
//            "Returned users include those with the DEPROVISIONED status" (search); status is one of ACTIVE,
//            DEPROVISIONED, LOCKED_OUT, PASSWORD_EXPIRED, PROVISIONED, RECOVERY, STAGED, SUSPENDED; statusChanged is
//            "The timestamp when the status of the user last changed".
//            https://developer.okta.com/docs/api/openapi/okta-management/management/tags/user/other/listusers
//   Entra    GET /users?$filter=mail eq '<email>' or userPrincipalName eq '<email>'&$select=id,accountEnabled  User.Read.All
//            No user property records when accountEnabled became false, so the time comes from
//            GET /auditLogs/directoryAudits?$filter=activityDisplayName eq 'Disable account' and targetResources/any(t:t/id eq '<id>')
//            (AuditLog.Read.All; targetResources "Supports $filter (eq) for id and displayName"; kept 7 days on Entra ID
//            Free, 30 on P1 or P2). A user not found is looked for among deleted users,
//            GET /directory/deletedItems/microsoft.graph.user?$filter=mail eq '<email>'&$select=id,deletedDateTime (User.Read.All,
//            kept 30 days after deletion).
//            https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0
//            https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0
//            https://learn.microsoft.com/en-us/graph/api/directory-deleteditems-list?view=graph-rest-1.0
//            https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention
//   Google   GET /admin/directory/v1/users/<email>                         admin.directory.user.readonly
//            suspended ("Indicates if user is suspended"), suspensionTime ("User's account suspension time"), archived.
//            A deleted user is not returned; its time comes from the Reports API, GET /admin/reports/v1/activity/users/all/
//            applications/admin?eventName=DELETE_USER&filters=USER_EMAIL==<email> (admin.reports.audit.readonly; id.time;
//            admin log events kept 6 months).
//            https://developers.google.com/workspace/admin/directory/reference/rest/v1/users
//            https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list
//            https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-user-settings
//   JumpCloud GET /api/systemusers?filter=email:$eq:<email>&fields=_id suspended state      users.readonly
//            suspended, state (STAGED, ACTIVATED, SUSPENDED). No field dates a suspension, and Directory Insights, which
//            does, is POST only (https://docs.jumpcloud.com/api/insights/directory/1.0/index.html), so a JumpCloud answer
//            is the state alone. https://docs.jumpcloud.com/api/1.0/index.html
//   Atlassian GET /admin/v2/orgs/{org}/directories/-/users?searchTerm=<email>&limit=100        read:directories:admin
//            "A search term to search the nickname and email fields", so an exact email is picked from the answer; status is
//            active, suspended, not_invited, deactivated or for_deletion. No field dates the change. This GET stops working
//            after 2027-06-30 (its replacement is a POST search). Read 2026-12-14.
//            https://developer.atlassian.com/cloud/admin/organization/rest/api-group-users/
//            Named beside the identity provider (--bamboohr-idp okta,atlassian), it shows whether a leaver still opens Jira
//            or Confluence, which single sign-on alone does not prove: an API token outlives the sign-in.
//   Slack    GET https://slack.com/api/users.lookupByEmail?email=<email>                     users:read.email
//            "Find a user with an email address"; deleted marks a deactivated account; error users_not_found when none.
//            No field dates the deactivation. Read 2026-12-14. https://docs.slack.dev/reference/methods/users.lookupByEmail
//            (2026-12-14, soc2-iso-full P08): a workspace keeps its own accounts, so a leaver can keep Slack after the
//            identity provider removed them unless single sign-on is required.

import type { SourceContext } from "../types.ts";
import { ATLASSIAN_ENV, atlassianFromEnv, cursorNext, usersV2 } from "./atlassian.ts";
import { entraFromEnv } from "./entra.ts";
import { googleFromEnv } from "./google_workspace.ts";
import { jumpcloudFromEnv } from "./jumpcloud.ts";
import { oktaFromEnv } from "./okta.ts";
import { SLACK_ENV, slackFromEnv } from "./slack.ts";
import { arr, enc, getAll, isObj, ok, optStr, realSleep, str, why, withRetry, type HttpResponse, type Obj, type RestApi, type Sleep } from "./readonly_http.ts";

export const IDPS = ["okta", "entra", "google_workspace", "jumpcloud", "atlassian", "slack"] as const;
export type Idp = (typeof IDPS)[number];

/** What the identity provider says about one email. `at` is when the account was disabled or deleted, when known. */
export type Account =
  | { state: "active"; id: string }
  | { state: "disabled" | "deleted"; id?: string; at?: string; how: string }
  | { state: "absent" }
  | { state: "error"; why: string };

export interface Directory { idp: Idp; lookup(email: string): Promise<Account> }

const q = (s: string) => s.replace(/'/g, "''");          // OData string literal
const dq = (s: string) => s.replace(/["\\]/g, "");       // Okta search literal: an email has neither
const first = (b: unknown, key = "value"): Obj | undefined => {
  const xs = Array.isArray(b) ? b : isObj(b) ? arr(b[key]) : [];
  return xs.find(isObj);
};
const err = (r: HttpResponse, what: string): Account => ({ state: "error", why: `${what}: ${why(r)}` });

export function oktaDirectory(api: RestApi): Directory {
  return {
    idp: "okta",
    async lookup(email) {
      const r = await api.get(`/api/v1/users?search=${enc(`profile.email eq "${dq(email)}"`)}&limit=2`);
      if (!ok(r) || !Array.isArray(r.body)) return err(r, "Okta user search");
      const u = first(r.body);
      if (!u) return { state: "absent" };
      const id = String(u.id ?? "?"), status = str(u.status);
      if (status === "DEPROVISIONED" || status === "SUSPENDED") return { state: "disabled", id, at: str(u.statusChanged), how: `Okta status ${status}` };
      return { state: "active", id };
    },
  };
}

export function entraDirectory(api: RestApi): Directory {
  return {
    idp: "entra",
    async lookup(email) {
      const e = q(email);
      const r = await api.get(`/users?$filter=${enc(`mail eq '${e}' or userPrincipalName eq '${e}'`)}&$select=id,accountEnabled`);
      if (!ok(r)) return err(r, "Entra user lookup");
      const u = first(r.body);
      if (u) {
        const id = String(u.id ?? "?");
        if (u.accountEnabled !== false) return { state: "active", id };
        const a = await api.get(`/auditLogs/directoryAudits?$filter=${enc(`activityDisplayName eq 'Disable account' and targetResources/any(t:t/id eq '${q(id)}')`)}&$top=1`);
        const ev = ok(a) ? first(a.body) : undefined;
        return { state: "disabled", id, at: ev ? str(ev.activityDateTime) : undefined, how: "Entra accountEnabled false" };
      }
      const d = await api.get(`/directory/deletedItems/microsoft.graph.user?$filter=${enc(`mail eq '${e}'`)}&$select=id,deletedDateTime`);
      const du = ok(d) ? first(d.body) : undefined;
      if (du) return { state: "deleted", id: String(du.id ?? "?"), at: str(du.deletedDateTime), how: "Entra deleted user" };
      return { state: "absent" };
    },
  };
}

export function googleDirectory(api: RestApi): Directory {
  return {
    idp: "google_workspace",
    async lookup(email) {
      const r = await api.get(`/admin/directory/v1/users/${enc(email)}`);
      if (ok(r) && isObj(r.body)) {
        const id = String(r.body.id ?? "?");
        if (r.body.suspended === true) return { state: "disabled", id, at: str(r.body.suspensionTime), how: "Google suspended" };
        if (r.body.archived === true) return { state: "disabled", id, how: "Google archived" };
        return { state: "active", id };
      }
      if (r.status !== 404) return err(r, "Google user lookup");
      const a = await api.get(`/admin/reports/v1/activity/users/all/applications/admin?eventName=DELETE_USER&filters=${enc(`USER_EMAIL==${email}`)}&maxResults=1`);
      const ev = ok(a) ? first(a.body, "items") : undefined;
      if (ev) return { state: "deleted", at: isObj(ev.id) ? str(ev.id.time) : undefined, how: "Google DELETE_USER event" };
      return { state: "absent" };
    },
  };
}

export function jumpcloudDirectory(api: RestApi): Directory {
  return {
    idp: "jumpcloud",
    async lookup(email) {
      const r = await api.get(`/systemusers?filter=${enc(`email:$eq:${email}`)}&fields=${enc("_id suspended state")}&limit=2`);
      if (!ok(r) || !isObj(r.body)) return err(r, "JumpCloud user lookup");
      const u = first(r.body, "results");
      if (!u) return { state: "absent" };
      const id = String(u._id ?? "?");
      if (u.suspended === true || u.state === "SUSPENDED") return { state: "disabled", id, how: "JumpCloud suspended (no time recorded)" };
      return { state: "active", id };
    },
  };
}

export function atlassianDirectory(api: RestApi, org: string): Directory {
  return {
    idp: "atlassian",
    async lookup(email) {
      // The search is loose (nickname too), and one email may stand on several accounts: every page is read, and access is
      // gone only when none of them is active. A row whose email is hidden could be the person, so it is not "absent".
      const path = usersV2(org);
      const l = await getAll(api, `${path}?searchTerm=${enc(email)}&limit=100`, (b) => (isObj(b) && Array.isArray(b.data) ? b.data : undefined), cursorNext(path), 10);
      if ("error" in l) return err(l.error, "Atlassian user search");
      const want = email.trim().toLowerCase(), rows = l.items.filter(isObj), mail = (x: Obj) => str(x.email)?.trim().toLowerCase();
      const mine = rows.filter((x) => mail(x) === want), active = mine.find((x) => x.status === "active");
      if (active) return { state: "active", id: String(active.accountId ?? "?") };
      if (l.truncated) return { state: "error", why: "Atlassian user search: more accounts match than were read" };
      const untold = mine.filter((x) => !str(x.status)).length, hidden = rows.filter((x) => !mail(x)).length;
      if (untold || hidden) return { state: "error", why: `Atlassian user search: ${untold ? "an account's status" : `the email of ${hidden} matching account(s)`} is not shown` };
      if (!mine.length) return { state: "absent" };
      return { state: "disabled", id: String(mine[0].accountId ?? "?"), how: `Atlassian status ${str(mine[0].status)}` };
    },
  };
}

export function slackDirectory(api: RestApi): Directory {
  return {
    idp: "slack",
    async lookup(email) {
      const r = await api.get(`/users.lookupByEmail?email=${enc(email)}`);
      if (isObj(r.body) && r.body.ok === false && r.body.error === "users_not_found") return { state: "absent" };
      if (!ok(r) || !isObj(r.body) || r.body.ok !== true || !isObj(r.body.user)) return err(r, "Slack user lookup");
      const u = r.body.user, id = String(u.id ?? "?");
      if (typeof u.deleted !== "boolean") return { state: "error", why: "Slack user lookup: whether the account is deactivated is not shown" };
      return u.deleted ? { state: "disabled", id, how: "Slack account deactivated" } : { state: "active", id };
    },
  };
}

// One directory per identity provider for the whole run (2026-11-07): BambooHR and Rippling joined with the same provider
// share it, and a leaver both name is looked up once. Keyed by the run's clients object, which every source of one run
// shares (cli.ts) and each test builds afresh.
const directories = new WeakMap<object, Map<string, Directory | string>>();

/** A directory whose answers are kept per email for the rest of the run; an error is not kept, so the next asker tries again. */
export function memoDirectory(d: Directory): Directory {
  const seen = new Map<string, Promise<Account>>();
  return {
    idp: d.idp,
    lookup(email) {
      const k = email.toLowerCase();
      let p = seen.get(k);
      if (!p) {
        p = d.lookup(email).then((a) => { if (a.state === "error") seen.delete(k); return a; });
        seen.set(k, p);
      }
      return p;
    },
  };
}

/** The directory for an identity provider, built from the client a test injected or that provider's own variables; else why not. */
export function directoryFor(idp: string, ctx: SourceContext): Directory | string {
  const key = `${idp}\n${String(ctx.opts["jumpcloud-region"] ?? "")}\n${String(ctx.opts["jumpcloud-org-id"] ?? "")}\n${String(ctx.opts["atlassian-org"] ?? "")}`;
  let byIdp = directories.get(ctx.clients);
  if (!byIdp) { byIdp = new Map(); directories.set(ctx.clients, byIdp); }
  let d = byIdp.get(key);
  if (d === undefined) {
    d = buildDirectory(idp, ctx);
    if (typeof d !== "string") d = memoDirectory(d);
    byIdp.set(key, d);
  }
  return d;
}

function buildDirectory(idp: string, ctx: SourceContext): Directory | string {
  const sleep = (ctx.clients.sleep as Sleep | undefined) ?? realSleep;
  const pick = (key: string, build: () => RestApi | string): RestApi | string => {
    const given = ctx.clients[key] as RestApi | null | undefined;
    const b = given !== undefined ? given : build();
    if (!b) return `no ${idp} client`;
    return typeof b === "string" ? b : withRetry(b, sleep);
  };
  const o = ctx.opts;
  let api: RestApi | string;
  switch (idp) {
    case "okta": api = pick("okta", () => oktaFromEnv(ctx.env)); return typeof api === "string" ? api : oktaDirectory(api);
    case "entra": api = pick("entra", () => entraFromEnv(ctx.env)); return typeof api === "string" ? api : entraDirectory(api);
    case "google_workspace": api = pick("google", () => googleFromEnv(ctx.env)); return typeof api === "string" ? api : googleDirectory(api);
    case "jumpcloud":
      api = pick("jumpcloud", () => jumpcloudFromEnv(ctx.env, { region: typeof o["jumpcloud-region"] === "string" ? o["jumpcloud-region"] : undefined,
        orgId: typeof o["jumpcloud-org-id"] === "string" ? o["jumpcloud-org-id"] : undefined }));
      return typeof api === "string" ? api : jumpcloudDirectory(api);
    case "atlassian": {
      const org = optStr(o["atlassian-org"]);
      if (!org) return "--atlassian-org is not given";
      api = pick("atlassian", () => atlassianFromEnv(ctx.env));
      return typeof api === "string" ? api : atlassianDirectory(api, org);
    }
    case "slack": api = pick("slack", () => slackFromEnv(ctx.env)); return typeof api === "string" ? api : slackDirectory(api);
    default: return `unknown identity provider "${idp}"; one of ${IDPS.join(", ")}`;
  }
}

/** The secrets the identity providers' clients read, for scrubbing results. */
export const IDP_SECRETS = (env: NodeJS.ProcessEnv) => [env.OKTA_API_TOKEN, env.OKTA_ACCESS_TOKEN, env.ENTRA_CLIENT_SECRET, env.JUMPCLOUD_API_KEY, env[ATLASSIAN_ENV.key], env[SLACK_ENV.token]];
