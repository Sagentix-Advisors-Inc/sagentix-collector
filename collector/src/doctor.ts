// `collector doctor`: a smoke test a customer runs before the first real run (2026-11-07). For each configured source it
// checks the credentials are there and makes ONE cheap read per permission the source needs, then prints pass or fail
// with the fix: the exact scope, role or permission named in that source's own header (its provider-docs citations).
// It collects nothing and sends nothing: no check-in, no push, no run report. File-based sources check their files are
// readable; engines check their executable is on PATH without running it; the host sources check the platform.
//
// Every read below is one the source itself makes (same path, with a page size of 1 where the API takes one), so a
// pass here means the same call will be allowed during a run. GET only, except GCP's :getIamPolicy, a read the GCP
// source makes as a POST.

import { accessSync, constants, statSync } from "node:fs";
import { delimiter, isAbsolute, join } from "node:path";
import type { OptionValue, SourceContext } from "./types.ts";
import { codeForStatus, setPermissionLookup, type Code } from "./diagnostics.ts";
import { templatePath } from "./report.ts";
import { remedyFor } from "./remedy.ts";
import { fetchRest, isObj, realSleep, why, withRetry, type HttpResponse, type RestApi, type Sleep } from "./sources/readonly_http.ts";
import { oktaFromEnv, OKTA_ENV } from "./sources/okta.ts";
import { entraFromEnv, ENTRA_ENV } from "./sources/entra.ts";
import { jumpcloudFromEnv, JUMPCLOUD_ENV } from "./sources/jumpcloud.ts";
import { GOOGLE_ENV, googleFromEnv } from "./sources/google_workspace.ts";
import { OAUTH_ENV } from "./sources/google_oauth.ts";
import { githubFromEnv, GITHUB_TOKEN_ENV } from "./sources/github.ts";
import { vercelFromEnv, VERCEL_TOKEN_ENV } from "./sources/vercel.ts";
import { pagerdutyFromEnv, PAGERDUTY_ENV } from "./sources/pagerduty.ts";
import { stripeFromEnv, STRIPE_ENV } from "./sources/stripe.ts";
import { realResendDns, resendFromEnv, RESEND_DEFAULTS, RESEND_ENV, RESEND_PERMISSIONS_DOC, type ResendDns } from "./sources/resend.ts";
import { fleetFromEnv, FLEET_ENV } from "./sources/fleet.ts";
import { intuneFromEnv, INTUNE_ENV } from "./sources/intune.ts";
import { jamfFromEnv, JAMF_ENV, inventoryPath, VERSIONS as JAMF_VERSIONS } from "./sources/jamf.ts";
import { kandjiFromEnv, KANDJI_ENV } from "./sources/kandji.ts";
import { defenderFromEnv, DEFENDER_ENV } from "./sources/defender_endpoint.ts";
import { ws1FromEnv, WS1_ENV } from "./sources/workspace_one.ts";
import { configmgrFromEnv, CONFIGMGR_ENV } from "./sources/configmgr.ts";
import { googleDevicesFromEnv } from "./sources/google_endpoints.ts";
import { ivantiMdmFromEnv, IVANTI_MDM_ENV, metadataPath } from "./sources/ivanti_mdm.ts";
import { ninjaoneFromEnv, NINJAONE_ENV } from "./sources/ninjaone.ts";
import { endpointCentralFromEnv, EC_ENV, SCAN_PATH } from "./sources/endpoint_central.ts";
import { bamboohrFromEnv, BAMBOOHR_ENV, employeesPath } from "./sources/bamboohr.ts";
import { ripplingFromEnv, RIPPLING_ENV } from "./sources/rippling.ts";
import { gitlabFromEnv, GITLAB_ENV } from "./sources/gitlab.ts";
import { bitbucketFromEnv, BITBUCKET_ENV, ownersPath, reposPath as bitbucketRepos } from "./sources/bitbucket.ts";
import { COMPUTERS, jenkinsFromEnv, JENKINS_ENV, PLUGINS as JENKINS_PLUGINS, ROOT as JENKINS_ROOT } from "./sources/jenkins.ts";
import { atlassianFromEnv, ATLASSIAN_ENV, eventsPath, keysPath, tokensPath, usersV1, usersV2 } from "./sources/atlassian.ts";
import { confluenceFromEnv, CONFLUENCE_ENV, V1 as CONFLUENCE_V1, V2 as CONFLUENCE_V2 } from "./sources/confluence.ts";
import { INCIDENTS, MAINTENANCES, statuspageUrl } from "./sources/statuspage.ts";
import { ADMINS as ZD_ADMINS, CLIENTS as ZD_CLIENTS, SECURITY as ZD_SECURITY, SETTINGS as ZD_SETTINGS, ZENDESK_ENV, ZENDESK_SCOPE, zendeskFromEnv } from "./sources/zendesk.ts";
import { HUBSPOT_ENV, LOGINS as HS_LOGINS, USERS as HS_USERS, hubspotFromEnv } from "./sources/hubspot.ts";
import { DUO_ENV, duoFromEnv } from "./sources/duo.ts";
import { SENTRY_ENV, membersPath as sentryMembers, orgPath as sentryOrg, projectsPath as sentryProjects, sentryBase, sentryFromEnv } from "./sources/sentry.ts";
import { INDEXES as SPLUNK_INDEXES, ROLES as SPLUNK_ROLES, SPLUNK_ENV, splunkFromEnv, splunkUrl } from "./sources/splunk.ts";
import { SLACK_ENV, channelsPath as slackChannels, slackFromEnv, usersPath as slackUsers } from "./sources/slack.ts";
import { employeesPath as gustoEmployeesPath, gustoFromEnv, GUSTO_ENV } from "./sources/gusto.ts";
import { fetchCloudflareApi, TOKEN_ENV as CF_TOKEN_ENV, type CloudflareApi } from "./sources/cloudflare/api.ts";
import { Aws, callerAccount, envCredentials, fetchAwsTransport, queryReq, awsWhy, type AwsTransport } from "./sources/aws/api.ts";
import { API as AZURE_API, ARM, armGet, fetchAzure, tokenFromEnv as azureToken, type AzureTransport } from "./sources/azure/api.ts";
import { Gcp, GCP_KEY_ENV, GCP_TOKEN_ENV, fetchGcpTransport, gcpKeyToken, type GcpTransport } from "./sources/gcp/api.ts";
import { fetchJira, JIRA_ENV, type JiraTransport } from "./sources/jira.ts";

/** `warn`: works, but a narrower credential would do (W4-04); never fails the doctor. */
export type Verdict = "pass" | "fail" | "skip" | "warn";
/** One line of the doctor's answer. `fix` says what to change when it is not a pass; `code` is the run's diagnostic
 *  code for the same answer (src/diagnostics.ts), so the doctor and sos-app name a fault the same way. */
export interface Check { what: string; verdict: Verdict; detail: string; fix?: string; code?: Code;
  /** On a refused permission (403): the one command that grants it (src/remedy.ts), when the provider has a CLI for it. */
  remedy?: string }
export type Probe = (ctx: SourceContext) => Promise<Check[]>;

const isObjDoctor = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const one = (v: OptionValue): string | undefined => (typeof v === "string" ? v : Array.isArray(v) ? v[0] : undefined);
const many = (v: OptionValue): string[] => (Array.isArray(v) ? v : typeof v === "string" ? [v] : []).flatMap((s) => s.split(",")).map((s) => s.trim()).filter(Boolean);
const sleepOf = (ctx: SourceContext) => (ctx.clients.sleep as Sleep | undefined) ?? realSleep;

/** The verdict on one answer to `call`: the fix names `permission` on a 403, `creds` on a 401. `label` names the
 *  permission shortly for the pass line. */
export function judge(label: string, call: string, r: { status: number; message: string }, creds: string, permission: string, remedy?: string): Check {
  const what = call;
  if (r.status >= 200 && r.status < 300) return { what, verdict: "pass", detail: `HTTP ${r.status} (needs ${label})` };
  const detail = r.message, code = codeForStatus(r.status);
  if (r.status === 401) return { what, verdict: "fail", detail, code, fix: `the credential was refused: check ${creds} (expired, revoked, or for another tenant)` };
  if (r.status === 403) return { what, verdict: "fail", detail, code, fix: `grant ${permission}`, ...(remedy ? { remedy } : {}) };
  if (r.status === 404) return { what, verdict: "fail", detail, code, fix: `not found: check the organization, team, project or URL given (or the feature is not on this plan); needs ${permission}` };
  if (r.status === 429) return { what, verdict: "fail", detail, code, fix: "rate limited even after retries: run the doctor again in a few minutes" };
  if (r.status === 0) return { what, verdict: "fail", detail, code, fix: "no answer: check the network path from this runner (proxy, firewall, DNS) and the URL in the credentials" };
  return { what, verdict: "fail", detail, code, fix: `the provider answered HTTP ${r.status}; try again later, then check its status page` };
}

const credsCheck = (ok: boolean, creds: string, why?: string): Check =>
  ok ? { what: "credentials", verdict: "pass", detail: `${creds}: present` }
    : { what: "credentials", verdict: "fail", detail: why ?? `${creds}: not set`, fix: `set ${creds} (in the vault, the CI secrets or the environment)` };

/** Each REST probe's [path, permission] list, for a run's PERMISSION_MISSING hint (permissionFor below). */
const CALLS = new Map<Probe, (ctx: SourceContext) => [string, string][]>();

/** A REST source: the client the source builds (or the one injected), then one GET per [path, permission]. */
function rest(o: { key: string; source?: string; creds: string; build: (ctx: SourceContext) => RestApi | string; calls: (ctx: SourceContext) => [string, string][] }): Probe {
  const probe: Probe = async (ctx) => {
    const given = ctx.clients[o.key] as RestApi | null | undefined;
    const built = given !== undefined ? (given ?? "no client") : o.build(ctx);
    if (typeof built === "string") return [credsCheck(false, o.creds, built)];
    const api = withRetry(built, sleepOf(ctx));
    const out: Check[] = [credsCheck(true, o.creds)];
    for (const [path, permission] of o.calls(ctx)) {
      let r: HttpResponse;
      try { r = await api.get(path); } catch (e) { r = { status: 0, headers: {}, body: { message: String(e) } }; }
      out.push(judge(permission, `GET ${path.split("?")[0]}`, { status: r.status, message: why(r) }, o.creds, permission,
        r.status === 403 ? remedyFor(o.source ?? o.key, { permission, env: ctx.env }) : undefined));
      // A refused credential refuses every call: one line says it.
      if (r.status === 401) break;
    }
    return out;
  };
  CALLS.set(probe, o.calls);
  return probe;
}

/** Each named file is there and readable. `need` lists options of which one must be given. */
function files(need: string[], optional: string[] = []): Probe {
  return async (ctx) => {
    const out: Check[] = [];
    const given = need.filter((k) => many(ctx.opts[k]).length);
    if (!given.length) out.push({ what: "input", verdict: "fail", detail: `no --${need.join(" or --")} given`, fix: `give --${need[0]} <file> (in the config file or on the command line)` });
    for (const k of [...given, ...optional.filter((x) => many(ctx.opts[x]).length)]) {
      for (const p of many(ctx.opts[k])) {
        try {
          accessSync(p, constants.R_OK);
          const st = statSync(p);
          out.push({ what: `--${k}`, verdict: "pass", detail: `${p}: readable, ${st.isDirectory() ? "a folder" : `${st.size} bytes`}, modified ${st.mtime.toISOString().slice(0, 10)}` });
        } catch (e) {
          out.push({ what: `--${k}`, verdict: "fail", detail: `${p}: ${(e as NodeJS.ErrnoException).code ?? String(e)}`, fix: "produce the file before the collector runs (the engine's step in the workflow), or fix the path" });
        }
      }
    }
    return out;
  };
}

/** Whether an executable is on PATH (or at the path given), found without running it. */
export function onPath(bin: string, env: NodeJS.ProcessEnv, platform = process.platform): string | undefined {
  const exts = platform === "win32" ? (env.PATHEXT ?? ".EXE;.CMD;.BAT").split(";") : [""];
  const candidates = isAbsolute(bin) || bin.includes("/") ? [bin] : (env.PATH ?? "").split(delimiter).filter(Boolean).map((d) => join(d, bin));
  for (const c of candidates) for (const x of exts) {
    try { accessSync(c + x, constants.X_OK); if (statSync(c + x).isFile()) return c + x; } catch { /* next */ }
  }
  return undefined;
}

const binCheck = (bin: string, env: NodeJS.ProcessEnv, install: string): Check => {
  const at = onPath(bin, env);
  return at ? { what: "executable", verdict: "pass", detail: `${bin}: ${at}` } : { what: "executable", verdict: "fail", detail: `${bin}: not on PATH`, fix: install };
};

const graphCreds = (pre: { tenant: string; client: string; secret: string; cert: string }) => `${pre.tenant}, ${pre.client} and ${pre.secret} or ${pre.cert} (or their ENTRA_* twins)`;
const ENTRA_CREDS = `${ENTRA_ENV.tenant}, ${ENTRA_ENV.client} and ${ENTRA_ENV.secret} or ${ENTRA_ENV.cert}`;
/** A probe followed by least-privilege lines; the REST paths stay the probe's, for permissionFor. */
function then(probe: Probe, more: (ctx: SourceContext, out: Check[]) => Check[] | Promise<Check[]>): Probe {
  const p: Probe = async (ctx) => { const out = await probe(ctx); return [...out, ...(await more(ctx, out))]; };
  const calls = CALLS.get(probe);
  if (calls) CALLS.set(p, calls);
  return p;
}

/** Google's own advice (cloud.google.com/iam/docs/best-practices-service-accounts, "Avoid using domain-wide delegation",
 *  read 2026-11-26): domain-wide delegation lets a service account impersonate any user, super admins included; use the
 *  OAuth consent flow where it serves. google_workspace can (`collector google-login`); google_endpoints cannot yet. */
export const DWD_DOC = "https://cloud.google.com/iam/docs/best-practices-service-accounts";
function dwdWarning(ctx: SourceContext): Check[] {
  if (!ctx.env[GOOGLE_ENV.keyFile]) return [];
  const both = !!ctx.env[OAUTH_ENV.clientFile];
  return [{ what: "least privilege", verdict: "warn",
    detail: `${GOOGLE_ENV.keyFile} is a service-account JSON key with domain-wide delegation: whoever holds it can act as any user in the domain, super admins included, for its scopes (${DWD_DOC})${both ? `; it is used even though ${OAUTH_ENV.clientFile} is set` : ""}`,
    fix: `this source reads the same with scoped OAuth and no exportable key: run \`collector google-login\`, set ${OAUTH_ENV.clientFile}, then remove ${GOOGLE_ENV.keyFile} and ${GOOGLE_ENV.admin} (keep them only for google_endpoints, which still needs them)` }];
}

/** Resend has no read-only permission: a key that can list API keys is full_access (a sending_access key cannot). */
function resendWarning(ctx: SourceContext, out: Check[]): Check[] {
  if (!out.some((c) => c.what === "GET /api-keys" && c.verdict === "pass")) return [];
  return [{ what: "least privilege", verdict: "warn",
    detail: `${RESEND_ENV.token} is a full_access key: it can create, delete and update any Resend resource, and Resend has no read-only permission (${RESEND_PERMISSIONS_DOC}); the collector only sends GET with it`,
    fix: `for the domain check alone, remove ${RESEND_ENV.token} and give --resend-domain <your sending domains>: the DNS-only way needs no key. Keep the key only for the two API-key checks, named for the collector and with an expiry` }];
}

/** Gusto's token_info names the token's company and scopes (docs.gusto.com/app-integrations/reference/get-v1-token-info.md,
 *  read 2026-11-26): the company must be --gusto-company, and a write scope is more than the collector needs. */
async function gustoScopeCheck(ctx: SourceContext, out: Check[]): Promise<Check[]> {
  if (!out.some((c) => c.what === "GET /v1/token_info" && c.verdict === "pass")) return [];
  const given = ctx.clients.gusto as RestApi | null | undefined;
  const api = given ?? gustoFromEnv(ctx.env, ctx.opts["gusto-demo"] === true);
  if (typeof api === "string") return [];
  const r = await withRetry(api, sleepOf(ctx)).get("/v1/token_info");
  const b = isObj(r.body) ? r.body : {};
  const scopes = (typeof b.scope === "string" ? b.scope : "").split(/\s+/).filter(Boolean);
  const company = isObj(b.resource) && b.resource.type === "Company" && typeof b.resource.uuid === "string" ? b.resource.uuid : undefined;
  const want = one(ctx.opts["gusto-company"]);
  const lines: Check[] = [];
  if (!want) lines.push({ what: "input", verdict: "fail", detail: "no --gusto-company given", fix: `give --gusto-company ${company ?? "<company uuid>"}` });
  else if (company && company.toLowerCase() !== want.toLowerCase()) lines.push({ what: "company", verdict: "fail", detail: `the token is for company ${company}, not ${want}`, fix: "give the uuid the token was granted for, or grant the app access to that company" });
  const write = scopes.filter((s) => /:write$/i.test(s));
  if (write.length) lines.push({ what: "least privilege", verdict: "warn", detail: `the token carries write scopes (${write.join(", ")}); the collector only sends GET`,
    fix: "ask Gusto to limit the app to employees:read and employments:read (scopes are assigned at Gusto's app review)" });
  return lines;
}

const resendApiProbe = (): Probe => rest({ key: "resend", creds: RESEND_ENV.token, build: (c) => resendFromEnv(c.env),
  calls: () => [["/domains?limit=1", "a key with full_access (Resend has no read-only key)"], ["/api-keys?limit=1", "a key with full_access (Resend has no read-only key)"]] });

/** The resend probe: the DNS-only way when no key is set and domains are named, else the API calls and the warning. */
function resendProbe(): Probe {
  const api = then(resendApiProbe(), resendWarning);
  const p: Probe = async (ctx) => {
    const domains = many(ctx.opts["resend-domain"]).map((d) => d.toLowerCase());
    if (ctx.env[RESEND_ENV.token] || !domains.length) return api(ctx);
    const dns = (ctx.clients.resendDns as ResendDns | undefined) ?? realResendDns;
    const rp = (one(ctx.opts["resend-return-path"]) ?? RESEND_DEFAULTS.returnPath).toLowerCase();
    const out: Check[] = [{ what: "credentials", verdict: "pass", detail: `none needed: DNS only for ${domains.length} domain(s); the two API-key checks are skipped without ${RESEND_ENV.token}` }];
    for (const d of domains) {
      const name = `resend._domainkey.${d}`;
      const txt = await dns.txt(name);
      out.push(txt === null
        ? { what: `DNS ${name}`, verdict: "fail", detail: "no answer", fix: "check the network path from this runner to its DNS resolver" }
        : txt.length ? { what: `DNS ${name}`, verdict: "pass", detail: `${txt.length} TXT record(s); the run also reads ${rp}.${d}` }
          : { what: `DNS ${name}`, verdict: "fail", detail: "no TXT record", fix: `add the DKIM record Resend shows for ${d}, or check --resend-domain` });
    }
    return out;
  };
  const calls = CALLS.get(api);
  if (calls) CALLS.set(p, calls);
  return p;
}

const GOOGLE_CREDS = `${GOOGLE_ENV.keyFile} and ${GOOGLE_ENV.admin} (service account with domain-wide delegation), or ${OAUTH_ENV.clientFile} after \`collector google-login\``;
const googleCustomer = (env: NodeJS.ProcessEnv) => env[GOOGLE_ENV.customer] || "my_customer";

/** The one grant each cloud probe checks: these sources read through a query API or one call, not REST paths. */
const GRANT = {
  aws: "the AWS managed policy SecurityAudit (or iam:GetAccountSummary) to the role",
  azure: "the Reader role (and Security Reader) on the subscription to the app",
  gcp: "roles/iam.securityReviewer and roles/viewer on the project to the service account",
} as const;

export const PROBES: Record<string, Probe> = {
  // ── Identity and code ────────────────────────────────────────────────────────────────────────────
  okta: rest({ key: "okta", creds: `${OKTA_ENV.domain} with ${OKTA_ENV.token} (a Read-Only Administrator's token) or ${OKTA_ENV.access}`, build: (c) => oktaFromEnv(c.env),
    calls: () => [["/api/v1/policies?type=PASSWORD", "okta.policies.read"], ["/api/v1/authenticators", "okta.authenticators.read (Identity Engine)"],
      ["/api/v1/iam/assignees/users?limit=1", "okta.roles.read"], ["/api/v1/users?limit=1", "okta.users.read"], ["/api/v1/logs?limit=1", "okta.logs.read"]] }),
  entra: rest({ key: "entra", creds: ENTRA_CREDS, build: (c) => entraFromEnv(c.env),
    calls: () => [["/policies/authorizationPolicy", "the application permission Policy.Read.All"],
      ["/identity/conditionalAccess/policies?$top=1", "the application permission Policy.Read.All (Conditional Access needs Entra ID P1)"],
      ["/roleManagement/directory/roleAssignments?$top=1", "the application permission RoleManagement.Read.Directory"],
      ["/users?$top=1&$select=id", "the application permission User.Read.All"],
      ["/auditLogs/directoryAudits?$top=1", "the application permission AuditLog.Read.All"],
      ["/reports/authenticationMethods/userRegistrationDetails?$top=1", "the application permission AuditLog.Read.All (the report needs Entra ID P1 or P2)"],
      ["/subscribedSkus", "the application permission LicenseAssignment.Read.All"]] }),
  jumpcloud: rest({ key: "jumpcloud", creds: `${JUMPCLOUD_ENV.key} (an administrator with the Read Only role)`,
    build: (c) => jumpcloudFromEnv(c.env, { region: one(c.opts["jumpcloud-region"]), orgId: one(c.opts["jumpcloud-org-id"]) }),
    calls: () => [["/organizations?limit=1", "the API key scope organizations.readonly"], ["/systemusers?limit=1&skip=0", "the API key scope users.readonly"],
      ["/v2/authn/policies?limit=1&skip=0", "the API key scope authn.readonly"], ["/systems?limit=1&skip=0", "the API key scope systems.readonly"]] }),
  google_workspace: then(rest({ key: "google", source: "google_workspace", creds: GOOGLE_CREDS, build: (c) => googleFromEnv(c.env),
    calls: (c) => [[`/admin/directory/v1/users?customer=${encodeURIComponent(googleCustomer(c.env))}&maxResults=1&projection=basic`, "the scope https://www.googleapis.com/auth/admin.directory.user.readonly in domain-wide delegation"],
      ["/admin/reports/v1/activity/users/all/applications/admin?maxResults=1", "the scope https://www.googleapis.com/auth/admin.reports.audit.readonly in domain-wide delegation"]] }), dwdWarning),
  github: rest({ key: "github", creds: `${GITHUB_TOKEN_ENV} (a fine-grained token, read-only)`, build: (c) => githubFromEnv(c.env),
    calls: (c) => {
      const org = one(c.opts["github-org"]);
      if (!org) return [["/rate_limit", "no permission (the token is only checked; give --github-org to check the organization's)"]];
      const o = encodeURIComponent(org);
      return [[`/orgs/${o}`, "membership of the organization"], [`/orgs/${o}/members?role=admin&per_page=1`, "the fine-grained permission Organization: Members (read)"],
        [`/orgs/${o}/actions/permissions`, "the fine-grained permission Organization: Administration (read)"],
        [`/orgs/${o}/repos?type=all&per_page=1`, "the fine-grained permission Repository: Metadata (read), on all repositories"]];
    } }),
  gitlab: rest({ key: "gitlab", creds: `${GITLAB_ENV.token} (a personal or group access token with the single scope read_api)`, build: (c) => gitlabFromEnv(c.env, one(c.opts["gitlab-url"])),
    calls: (c) => {
      const group = one(c.opts["gitlab-group"]);
      if (!group) return [["/groups?per_page=1", "the token scope read_api (the token is only checked; give --gitlab-group to check the group's)"]];
      const g = encodeURIComponent(group);
      return [[`/groups/${g}?with_projects=false`, "the token scope read_api, from a member of the group"],
        [`/groups/${g}/projects?include_subgroups=true&archived=false&per_page=1`, "the token scope read_api, from a member of the group"]];
    } }),
  bitbucket: rest({ key: "bitbucket", creds: `${BITBUCKET_ENV.email} and ${BITBUCKET_ENV.token} (a user API token with read scopes only)`, build: (c) => bitbucketFromEnv(c.env),
    calls: (c) => {
      const ws = one(c.opts["bitbucket-workspace"]);
      if (!ws) return [["/user", "a working token (give --bitbucket-workspace to check the workspace's permissions)"]];
      return [[ownersPath(ws), "the token scope read:workspace:bitbucket"], [bitbucketRepos(ws).replace("pagelen=100", "pagelen=1"), "the token scope read:repository:bitbucket (pull requests also need read:pullrequest:bitbucket)"]];
    } }),
  jenkins: rest({ key: "jenkins", creds: `${JENKINS_ENV.url}, ${JENKINS_ENV.user} and ${JENKINS_ENV.token} (a user with read permissions only)`, build: (c) => jenkinsFromEnv(c.env),
    calls: (c) => [[JENKINS_ROOT, "Overall/Read"], [COMPUTERS, "Overall/Read"], [JENKINS_PLUGINS, "Overall/SystemRead (the Extended Read Permission plugin turns it on)"],
      ...many(c.opts["jenkins-deploy-job"]).slice(0, 1).map((j) => [`${j.split("/").filter(Boolean).map((p) => `/job/${encodeURIComponent(p)}`).join("")}/api/json?tree=fullName`, "Job/Read on the job"] as [string, string])] }),
  confluence: rest({ key: "confluence", creds: `${CONFLUENCE_ENV.base}, ${CONFLUENCE_ENV.email} and ${CONFLUENCE_ENV.token}`, build: (c) => confluenceFromEnv(c.env),
    calls: () => [[`${CONFLUENCE_V2}/spaces?status=current&limit=1`, "the token scope read:space:confluence"], [`${CONFLUENCE_V2}/space-role-mode`, "the token scope read:configuration:confluence"],
      [`${CONFLUENCE_V2}/space-roles?limit=1`, "the token scope read:space.permission:confluence"], [`${CONFLUENCE_V1}/group?accessType=admin&start=0&limit=1`, "the token scopes read:group:confluence and read:user:confluence"]] }),
  atlassian: rest({ key: "atlassian", creds: `${ATLASSIAN_ENV.key} (an organization API key with read scopes)`, build: (c) => atlassianFromEnv(c.env),
    calls: (c) => {
      const org = one(c.opts["atlassian-org"]);
      if (!org) return [["/admin/v1/orgs", "a working key (give --atlassian-org to check the organization's permissions)"]];
      return [[`${usersV2(org)}?limit=1`, "the key scope read:directories:admin"], [usersV1(org), "the key scope read:accounts:admin"],
        // No domain-list line: it answered 404 on a new organization whose key held read:domains:admin (2026-12-14),
        // a FAIL that no permission fixes; domain_verified explains it in the results instead.
        [`${tokensPath(org)}?pageSize=1`, "the key scope read:tokens:admin"], [`${keysPath(org)}?pageSize=5`, "the key scope read:keys:admin"], [`${eventsPath(org)}?limit=1`, "the key scope read:events:admin"]];
    } }),
  // Business SaaS, the second factor and the SIEM (2026-12-14, soc2-iso-full P08).
  zendesk: rest({ key: "zendesk", creds: `${ZENDESK_ENV.client} and ${ZENDESK_ENV.secret} (an admin's OAuth client allowed only "${ZENDESK_SCOPE}")`,
    build: (c) => { const sub = one(c.opts["zendesk-subdomain"]); return sub ? zendeskFromEnv(c.env, sub.toLowerCase()) : "--zendesk-subdomain is not given"; },
    calls: () => [[ZD_SECURITY, "the scope security:read, on an admin's client"], [ZD_SETTINGS, "the scope account_settings:read"],
      [ZD_ADMINS.replace("100", "1"), "the scope users:read"], [ZD_CLIENTS.replace("100", "1"), "the scope read, on an admin's client"]] }),
  hubspot: rest({ key: "hubspot", creds: `${HUBSPOT_ENV.key} (a service key with settings.users.read and account-info.security.read)`, build: (c) => hubspotFromEnv(c.env),
    calls: () => [[HS_USERS.replace("100", "1"), "the scope settings.users.read"], [HS_LOGINS.replace("100", "1"), "the scope account-info.security.read"]] }),
  duo: rest({ key: "duo", creds: `${DUO_ENV.ikey}, ${DUO_ENV.skey} and ${DUO_ENV.host} (an Admin API application with read permissions only)`, build: (c) => duoFromEnv(c.env),
    calls: () => [["/admin/v2/policies?limit=1&offset=0", "the permission Grant resource - Read (and the v5 signature)"], ["/admin/v1/users?limit=1&offset=0", "the permission Grant resource - Read"],
      ["/admin/v1/admins?limit=1&offset=0", "the permission Grant administrators - Read"]] }),
  sentry: rest({ key: "sentry", creds: `${SENTRY_ENV.token} (a service account token with org:read, member:read and project:read)`,
    build: (c) => { const base = sentryBase(c.opts["sentry-url"]); return base ? sentryFromEnv(c.env, base) : "--sentry-url is not given as an https address"; },
    calls: (c) => {
      const org = one(c.opts["sentry-org"]);
      if (!org) return [["/api/0/organizations/", "a working token (give --sentry-org to check the organization's permissions)"]];
      return [[sentryOrg(org), "the scope org:read"], [sentryMembers(org), "the scope member:read"], [sentryProjects(org), "the scope org:read (project:read alone does not list projects)"]];
    } }),
  splunk: rest({ key: "splunk", creds: `${SPLUNK_ENV.token} (a token of a user whose role holds no write capability)`,
    build: (c) => { const base = splunkUrl(c.opts["splunk-url"]); return base ? splunkFromEnv(c.env, base) : "--splunk-url is not given as an https address"; },
    calls: () => [[SPLUNK_ROLES, "port 8089 open to this address (Splunk Cloud: the search-api allow list) and a valid token"], [SPLUNK_INDEXES, "the index list (Splunk Cloud may not offer it on port 8089)"]] }),
  // Slack answers a refusal with 200 and ok false: the probe turns it into the 403 it means.
  slack: rest({ key: "slack", creds: `${SLACK_ENV.token} (a workspace admin's user token with users:read, users:read.email, channels:read and groups:read)`,
    build: (c) => { const a = slackFromEnv(c.env); return typeof a === "string" ? a : { get: async (u) => { const r = await a.get(u); return isObjDoctor(r.body) && r.body.ok === false ? { ...r, status: 403, body: { message: String(r.body.error) } } : r; } }; },
    calls: () => [[slackUsers.replace("200", "1"), "the scopes users:read and users:read.email"], [slackChannels.replace("200", "1"), "the scopes channels:read and groups:read"]] }),
  statuspage: rest({ key: "statuspage", creds: "--statuspage-url (no key: the page's public API)", build: (c) => {
    const base = statuspageUrl(c.opts["statuspage-url"]);
    return base ? fetchRest({ base, headers: async () => ({}) }) : "--statuspage-url is not given as an https address";
  }, calls: () => [[INCIDENTS, "a public status page"], [MAINTENANCES, "a public status page"]] }),
  vercel: rest({ key: "vercel", creds: VERCEL_TOKEN_ENV, build: (c) => vercelFromEnv(c.env),
    calls: (c) => {
      const team = one(c.opts["vercel-team"]);
      const tq = team ? `teamId=${encodeURIComponent(team)}` : "";
      return [...(team ? [[`/v2/teams/${encodeURIComponent(team)}`, "a token scoped to the team, from a member who can read its settings"] as [string, string]] : []),
        [`/v10/projects?limit=1${tq ? `&${tq}` : ""}`, "a token scoped to the team (or account) that owns the projects"]];
    } }),
  pagerduty: rest({ key: "pagerduty", creds: `${PAGERDUTY_ENV.token} (a read-only API key)`, build: (c) => pagerdutyFromEnv(c.env),
    calls: () => [["/services?limit=1", "services.read"], ["/incidents?limit=1", "incidents.read"], ["/escalation_policies?limit=1", "escalation_policies.read"],
      ["/incident_workflows?limit=1", "incident_workflows.read"]] }),
  stripe: rest({ key: "stripe", creds: `${STRIPE_ENV.token} (a restricted key, rk_...)`, build: (c) => stripeFromEnv(c.env),
    calls: () => [["/v1/webhook_endpoints?limit=1", "the restricted key permission Webhook Endpoints: Read"]] }),
  resend: resendProbe(),
  // ── HR ───────────────────────────────────────────────────────────────────────────────────────────
  bamboohr: rest({ key: "bamboohr", creds: `${BAMBOOHR_ENV.key} and --bamboohr-company`, build: (c) => bamboohrFromEnv(c.env, one(c.opts["bamboohr-company"])),
    calls: () => [[employeesPath("active", ["status"]).replace(/page%5Blimit%5D=\d+/, "page%5Blimit%5D=1"), "an API key of a user allowed to see employees' status (BambooHR access level)"]] }),
  rippling: rest({ key: "rippling", creds: RIPPLING_ENV.token, build: (c) => ripplingFromEnv(c.env),
    calls: () => [["/workers/?limit=1", "the token scope to read workers (workers:read)"]] }),
  gusto: then(rest({ key: "gusto", creds: `${GUSTO_ENV.token} (an OAuth access token of the company's own Gusto app; it lasts 2 hours)`, build: (c) => gustoFromEnv(c.env, c.opts["gusto-demo"] === true),
    calls: (c) => {
      const company = one(c.opts["gusto-company"]);
      return [["/v1/token_info", "a Gusto access token for one company"],
        ...(company ? [[gustoEmployeesPath(company, false, 1).replace(/per=\d+/, "per=1"), "the OAuth scope employees:read"] as [string, string]] : [])];
    } }), gustoScopeCheck),
  // ── Devices ──────────────────────────────────────────────────────────────────────────────────────
  fleet: rest({ key: "fleet", creds: `${FLEET_ENV.url} and ${FLEET_ENV.token} (an API-only user with the global Observer role)`, build: (c) => fleetFromEnv(c.env),
    calls: () => [["/hosts?page=0&per_page=1&order_key=id&order_direction=asc&populate_policies=true", "the global Observer role"]] }),
  intune: rest({ key: "intune", creds: graphCreds(INTUNE_ENV), build: (c) => intuneFromEnv(c.env),
    calls: () => [["/deviceManagement/managedDevices?$top=1&$select=id", "the application permission DeviceManagementManagedDevices.Read.All"],
      ["/deviceManagement/deviceCompliancePolicies?$top=1", "the application permission DeviceManagementConfiguration.Read.All"]] }),
  jamf: rest({ key: "jamf", creds: `${JAMF_ENV.url}, ${JAMF_ENV.client} and ${JAMF_ENV.secret} (an API client)`, build: (c) => jamfFromEnv(c.env),
    calls: () => [[inventoryPath(JAMF_VERSIONS[0], 0).replace(/page-size=\d+/, "page-size=1"), "the API role privilege Read Computers"],
      ["/v2/mdm/commands?page=0&page-size=1", "the API role privilege View MDM command information in Jamf Pro API"]] }),
  kandji: rest({ key: "kandji", creds: `${KANDJI_ENV.url} and ${KANDJI_ENV.token}`, build: (c) => kandjiFromEnv(c.env),
    calls: () => [["/v1/devices?platform=Mac&limit=1&offset=0", "the token permission List Devices"],
      ["/v1/prism/application_firewall?device_families=Mac&limit=1&cursor=", "the token permission Prism: Application firewall"]] }),
  defender_endpoint: rest({ key: "defender_endpoint", creds: graphCreds(DEFENDER_ENV), build: (c) => defenderFromEnv(c.env),
    calls: () => [["/api/machines?$top=1", "the WindowsDefenderATP application permission Machine.Read.All"],
      ["/api/vulnerabilities/machinesVulnerabilities?$top=1", "the WindowsDefenderATP application permission Vulnerability.Read.All"],
      ["/api/recommendations?$top=1", "the WindowsDefenderATP application permission SecurityRecommendation.Read.All"]] }),
  workspace_one: async (ctx) => {
    const given = ctx.clients.workspace_one as RestApi | { v3: RestApi } | null | undefined;
    const b = given !== undefined ? (given === null ? "no client" : "get" in given ? given : given.v3) : ((w) => (typeof w === "string" ? w : w.v3))(ws1FromEnv(ctx.env));
    return rest({ key: "\0", creds: `${WS1_ENV.url}, ${WS1_ENV.tokenUrl}, ${WS1_ENV.client} and ${WS1_ENV.secret} (an OAuth client)`, build: () => b,
      calls: () => [["/mdm/devices/search?page=0&page_size=1", "the role permission REST > Devices > REST API Devices Read"]] })(ctx);
  },
  configmgr: rest({ key: "configmgr", creds: `${CONFIGMGR_ENV.provider} (run on a domain-joined Windows host as a Read-only Analyst)`, build: (c) => configmgrFromEnv(c.env),
    calls: () => [["/SMS_CombinedDeviceResources?$top=1", "the Configuration Manager security role Read-only Analyst"]] }),
  google_endpoints: rest({ key: "google_endpoints", creds: `${GOOGLE_ENV.keyFile} and ${GOOGLE_ENV.admin} (service account with domain-wide delegation)`, build: (c) => googleDevicesFromEnv(c.env),
    calls: (c) => [[`/v1/devices?customer=${encodeURIComponent(`customers/${googleCustomer(c.env)}`)}&pageSize=1&view=USER_ASSIGNED_DEVICES`, "the scope https://www.googleapis.com/auth/cloud-identity.devices.readonly in domain-wide delegation"]] }),
  ivanti_mdm: rest({ key: "ivanti_mdm", creds: `${IVANTI_MDM_ENV.url}, ${IVANTI_MDM_ENV.user} and ${IVANTI_MDM_ENV.password} (an admin with the Device Read Only role)`, build: (c) => ivantiMdmFromEnv(c.env),
    calls: () => [[metadataPath, "the admin role Device Read Only (API access enabled for the user)"]] }),
  ninjaone: rest({ key: "ninjaone", creds: `${NINJAONE_ENV.url}, ${NINJAONE_ENV.client} and ${NINJAONE_ENV.secret} (an API Services client app)`, build: (c) => ninjaoneFromEnv(c.env),
    calls: () => [["/v2/devices?pageSize=1", "the client app scope Monitoring"], ["/v2/queries/operating-systems?pageSize=1", "the client app scope Monitoring"]] }),
  endpoint_central: rest({ key: "endpoint_central", creds: `${EC_ENV.url}, ${EC_ENV.client}, ${EC_ENV.secret} and ${EC_ENV.refresh} (a Zoho self client)`, build: (c) => endpointCentralFromEnv(c.env),
    calls: () => [[SCAN_PATH, "the scope DesktopCentralCloud.Inventory.READ and a role with Inventory read access"],
      ["/dcapi/patch/reports/systemHealth?page=1&pageLimit=1", "the scope DesktopCentralCloud.PatchMgmt.READ and a role with Patch Management read access"]] }),
  // ── Clouds and ticketing ─────────────────────────────────────────────────────────────────────────
  cloudflare: async (ctx) => {
    const token = ctx.env[CF_TOKEN_ENV];
    const given = ctx.clients.cloudflare as CloudflareApi | null | undefined;
    const api = given !== undefined ? given : token ? fetchCloudflareApi(token, fetch, undefined, sleepOf(ctx)) : null;
    if (!api) return [credsCheck(false, CF_TOKEN_ENV)];
    const out: Check[] = [credsCheck(true, CF_TOKEN_ENV)];
    const get = async (path: string, permission: string) => {
      let r: { status: number; body: unknown };
      try { r = await api.get(path); } catch (e) { r = { status: 0, body: { errors: [{ message: String(e) }] } }; }
      const errs = isObj(r.body) && Array.isArray(r.body.errors) ? r.body.errors.map((e) => (isObj(e) ? String(e.message ?? "") : "")).filter(Boolean).join("; ") : "";
      out.push(judge(permission, `GET ${path.split("?")[0]}`, { status: r.status, message: `HTTP ${r.status}${errs ? `: ${errs.slice(0, 200)}` : ""}` }, CF_TOKEN_ENV, permission));
    };
    for (const z of many(ctx.opts.zone).slice(0, 1)) await get(`/zones/${encodeURIComponent(z)}`, "the token permission Zone: Zone Read");
    if (!many(ctx.opts.zone).length) await get("/zones?per_page=5&page=1", "the token permission Zone: Zone Read");
    for (const a of many(ctx.opts.account)) await get(`/accounts/${encodeURIComponent(a)}/members?per_page=5&page=1`, "the token permission Account: Account Settings Read");
    return out;
  },
  aws: async (ctx) => {
    const region = many(ctx.opts["aws-regions"])[0] || ctx.env.AWS_REGION || ctx.env.AWS_DEFAULT_REGION || "us-east-1";
    const creds = "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or AWS_ROLE_ARN with AWS_WEB_IDENTITY_TOKEN_FILE";
    let t = ctx.clients.aws as AwsTransport | null | undefined;
    if (t === null) return [credsCheck(false, creds)];
    if (t === undefined) {
      const c = await envCredentials(ctx.env, region);
      if (!c) return [credsCheck(false, creds)];
      if ("error" in c) return [credsCheck(false, creds, c.error)];
      t = fetchAwsTransport(c);
    }
    const api = new Aws(t);
    const out: Check[] = [];
    const who = await callerAccount(api, region);
    if ("error" in who) return [{ what: "credentials", verdict: "fail", detail: `sts:GetCallerIdentity: ${who.error}`, fix: `check ${creds} (expired session or wrong account)` }];
    out.push({ what: "credentials", verdict: "pass", detail: `sts:GetCallerIdentity: account ${who.account}` });
    const r = await api.send(queryReq("iam", "us-east-1", "GetAccountSummary", "2010-05-08"));
    out.push(judge("iam:GetAccountSummary", "iam GetAccountSummary", { status: r.status, message: awsWhy(r) }, creds, GRANT.aws, remedyFor("aws", { permission: GRANT.aws, env: ctx.env })));
    return out;
  },
  azure: async (ctx) => {
    const creds = "AZURE_ACCESS_TOKEN, or AZURE_TENANT_ID and AZURE_CLIENT_ID with AZURE_FEDERATED_TOKEN_FILE or AZURE_CLIENT_SECRET";
    const given = ctx.clients.azure as AzureTransport | null | undefined;
    const t = given !== undefined ? given : ((tok) => (tok ? fetchAzure(tok) : null))(azureToken(ctx.env));
    if (!t) return [credsCheck(false, creds)];
    const out: Check[] = [credsCheck(true, creds)];
    const subs = many(ctx.opts["azure-subscription"]);
    for (const sub of subs.length ? subs : [undefined]) {
      const url = sub ? `${ARM}/subscriptions/${encodeURIComponent(sub)}?api-version=${AZURE_API.subscriptions}` : `${ARM}/subscriptions?api-version=${AZURE_API.subscriptions}`;
      const r = await armGet(t, url);
      out.push(judge("Reader", `GET ${new URL(url).pathname}`, { status: r.status, message: `HTTP ${r.status}` }, creds, GRANT.azure,
        remedyFor("azure", { permission: GRANT.azure, env: ctx.env, subscription: sub })));
    }
    return out;
  },
  gcp: async (ctx) => {
    const creds = `${GCP_TOKEN_ENV}, or ${GCP_KEY_ENV}`;
    const token = ctx.env[GCP_TOKEN_ENV];
    const keyed = token ? undefined : gcpKeyToken(ctx.env);
    const t = ctx.clients.gcp !== undefined ? (ctx.clients.gcp as GcpTransport | null) : token ? fetchGcpTransport(token) : typeof keyed === "function" ? fetchGcpTransport(keyed) : null;
    if (!t) return [credsCheck(false, creds, typeof keyed === "string" ? keyed : undefined)];
    const projects = many(ctx.opts["gcp-project"]);
    const out: Check[] = [credsCheck(true, creds)];
    if (!projects.length) out.push({ what: "input", verdict: "fail", detail: "no --gcp-project given", fix: "give --gcp-project <id>" });
    const api = new Gcp(t);
    for (const p of projects) {
      const r = await api.call("POST", `https://cloudresourcemanager.googleapis.com/v1/projects/${encodeURIComponent(p)}:getIamPolicy`, { options: { requestedPolicyVersion: 3 } });
      out.push(judge("roles/iam.securityReviewer", `POST projects/${p}:getIamPolicy`, { status: r.status, message: `HTTP ${r.status}` }, creds,
        GRANT.gcp, remedyFor("gcp", { permission: GRANT.gcp, env: ctx.env, project: p })));
    }
    return out;
  },
  jira: async (ctx) => {
    const creds = `${JIRA_ENV.base}, ${JIRA_ENV.email} and ${JIRA_ENV.token}`;
    let t = ctx.clients.jira as JiraTransport | null | undefined;
    if (t === null) return [credsCheck(false, creds)];
    if (t === undefined) {
      const base = ctx.env[JIRA_ENV.base], email = ctx.env[JIRA_ENV.email], token = ctx.env[JIRA_ENV.token];
      if (!base || !email || !token) return [credsCheck(false, creds)];
      try { t = fetchJira(base, email, token); } catch (e) { return [credsCheck(false, creds, (e as Error).message)]; }
    }
    const out: Check[] = [credsCheck(true, creds)];
    const jql = Object.entries(ctx.opts).find(([k, v]) => k.startsWith("jira-") && k.endsWith("-jql") && typeof v === "string")?.[1] as string | undefined;
    // Jira's enhanced search refuses a query with no restriction (HTTP 400), so the default names a period (seen live, 2026-12-14).
    const path = `/rest/api/3/search/jql?jql=${encodeURIComponent(jql ?? "created >= -30d order by created DESC")}&maxResults=1&fields=key`;
    const r = await t.get(path);
    out.push(judge("Browse projects", "GET /rest/api/3/search/jql", { status: r.status, message: `HTTP ${r.status}` }, creds, "the project permission Browse projects on the projects the JQL names"));
    return out;
  },
  // ── Files, engines and hosts ─────────────────────────────────────────────────────────────────────
  lms: files(["training-csv"], ["roster-csv"]),
  scubagoggles: files(["scubagoggles-results"]),
  scubagear: files(["scubagear-results"]),
  trivy: files(["trivy-report"]),
  grype: files(["grype-report"]),
  syft: files(["sbom-file"]),
  gitleaks: files(["gitleaks-report"]),
  scorecard: files(["scorecard-result"]),
  logcorrelation: files(["logcorrelation-report"]),
  kubescape: files(["kubescape-report"]),
  checkov: files(["checkov-report"]),
  vulnscan: files(["vulnscan-report"], ["vulnscan-inventory"]),
  prowler: async (ctx) => {
    const providers = many(ctx.opts["prowler-provider"]);
    const out: Check[] = [providers.length ? { what: "input", verdict: "pass", detail: `providers ${providers.join(", ")}` }
      : { what: "input", verdict: "fail", detail: "no --prowler-provider given", fix: "give --prowler-provider aws (or azure, gcp, kubernetes, m365, github, googleworkspace, okta, cloudflare)" }];
    if (one(ctx.opts["prowler-output"])) return [...out, ...await files(["prowler-output"])(ctx)];
    if (ctx.clients.prowler) return [...out, { what: "executable", verdict: "pass", detail: "a test runner stands in for prowler" }];
    return [...out, binCheck(one(ctx.opts["prowler-bin"]) ?? "prowler", ctx.env, "install Prowler (pip install prowler, or the runner image) or pass --prowler-bin; the provider's own credentials are checked by Prowler itself")];
  },
  stig: async (ctx) => {
    if (one(ctx.opts["cinc-report"]) || one(ctx.opts["stig-input-file"])) return files(["cinc-report", "stig-input-file"])(ctx);
    const out: Check[] = [];
    if (!many(ctx.opts["stig-target"]).length) out.push({ what: "input", verdict: "fail", detail: "no --stig-target or --cinc-report given", fix: "give --stig-target ssh://user@host with --stig-profile, or --cinc-report <file>" });
    if (ctx.clients.cinc) out.push({ what: "executable", verdict: "pass", detail: "a test runner stands in for cinc-auditor" });
    else out.push(binCheck(one(ctx.opts["cinc-bin"]) ?? "cinc-auditor", ctx.env, "install Cinc Auditor (or use the runner image), or pass --cinc-bin"));
    return out;
  },
  macos: async (ctx) => [ctx.clients.macos || process.platform === "darwin"
    ? { what: "platform", verdict: "pass", detail: "macOS: this Mac's own settings are read with its own tools" }
    : { what: "platform", verdict: "fail", detail: `this computer runs ${process.platform}`, fix: "run the macos source on the Mac to check (a LaunchAgent from sos-app's setup)" }],
  windows: async (ctx) => [ctx.clients.windows || process.platform === "win32"
    ? { what: "platform", verdict: "pass", detail: "Windows: this PC's own settings are read with PowerShell" }
    : { what: "platform", verdict: "fail", detail: `this computer runs ${process.platform}`, fix: "run the windows source on the PC to check (a scheduled task from sos-app's setup)" }],
  web: async (ctx) => {
    const urls = many(ctx.opts["web-url"]), proofs = new Set(many(ctx.opts["web-proof"]).map((p) => p.split("=")[0].toLowerCase()));
    if (!urls.length && !many(ctx.opts["web-privacy-url"]).length) return [{ what: "input", verdict: "fail", detail: "no --web-url given", fix: "give --web-url https://<host>/ with --web-proof <host>=<token> from sos-app" }];
    return urls.map((u): Check => {
      let host = "";
      try { host = new URL(u).hostname.toLowerCase(); } catch { return { what: "--web-url", verdict: "fail", detail: `${u}: not a URL`, fix: "give an https URL" }; }
      if (proofs.has(host) || ctx.opts["web-skip-proof"] === true) return { what: "--web-url", verdict: "pass", detail: `${host}: proof token given (checked against DNS or the well-known file during the run)` };
      return { what: "--web-url", verdict: "fail", detail: `${host}: no --web-proof`, fix: `give --web-proof ${host}=<the token sos-app issued for this host>` };
    });
  },
};

/** The fix for a source's refused call, for the run's own messages (cli.ts): "check it with collector doctor". */
export const doctorHint = (source: string) => `run \`collector doctor --config <file> --source ${source}\` to see which permission is missing`;

/**
 * The permission the doctor names for a refused call of a run (a 403's hint, src/diagnostics.ts): the REST probe's entry
 * whose path, templated, is the call's. Probes that need the run's options to name their paths answer only for the
 * paths they name without them.
 */
export function permissionFor(source: string, path: string): string | undefined {
  if (Object.hasOwn(GRANT, source)) return GRANT[source as keyof typeof GRANT];
  const calls = CALLS.get(PROBES[source]);
  if (!calls) return undefined;
  let list: [string, string][];
  try { list = calls({ opts: {}, env: {}, clients: {}, now: new Date(0), warn: () => {} }); } catch { return undefined; }
  const want = templatePath(path);
  // A probe's path is relative to the source's base URL, which may carry a version (Graph's /v1.0, Jamf's /api):
  // the call's path matches when it is the probe's, or ends with it at a segment boundary.
  return list.find(([p]) => { const t = templatePath(new URL(p, "https://x.invalid").pathname); return want === t || (t.startsWith("/") && want.endsWith(t)); })?.[1];
}
setPermissionLookup(permissionFor, (source, permission) => remedyFor(source, { permission }));
