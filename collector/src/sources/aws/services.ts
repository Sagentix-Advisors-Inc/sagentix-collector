// AWS checks for the services a software-as-a-service product usually runs on (2026-12-14):
// IAM Identity Center, Amazon Cognito, Amazon ECS, Elastic Load Balancing, Route 53, CloudFormation, Amazon WorkSpaces
// and the CloudWatch alarms over CloudTrail. The databases are in databases.ts. Each result's resource is the ARN, which
// is also how Prowler names it, so sos-app can tell that two checks looked at the same thing (coveredBy).
//
// Every page below was read on 2026-12-14. Calls, and the IAM action each needs (all in the SecurityAudit managed policy,
// version v96, docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html):
//   sso        ListInstances, ListPermissionSets, DescribePermissionSet     sso:…
//              (aws.accounts adds the Identity Center reads listed in accounts.ts, read 2026-12-17)
//   cognito    ListUserPools, DescribeUserPool, ListUserPoolClients,        cognito-idp:…
//              DescribeUserPoolClient
//   ecs        ListClusters, ListServices, DescribeServices, ListTasks,     ecs:…
//              DescribeTasks, DescribeTaskDefinition
//   elb        DescribeLoadBalancers, DescribeListeners, DescribeRules,     elasticloadbalancing:…
//              DescribeLoadBalancerAttributes, DescribeSSLPolicies
//   route53    GET hostedzone, hostedzone/{id}/dnssec, queryloggingconfig   route53:ListHostedZones, route53:GetDNSSEC,
//                                                                           route53:ListQueryLoggingConfigs
//   domains    ListDomains                                                  route53domains:ListDomains
//   cfn        DescribeStacks                                               cloudformation:DescribeStacks
//   workspaces DescribeWorkspaces, DescribeWorkspaceDirectories             workspaces:…
//   ds         DescribeDirectories                                          ds:DescribeDirectories
//   alarms     DescribeTrails, DescribeMetricFilters, DescribeAlarms,       cloudtrail:…, logs:…, cloudwatch:…, sns:…
//              GetTopicAttributes
// Two replies can hold a secret the checks have no use for: DescribeUserPoolClient (ClientSecret) and DescribeDirectories
// (RadiusSettings.SharedSecret). The code below takes named fields only, so neither value leaves the reply. Environment
// variable values in a task definition are tested, and only their names are reported.

import type { Results } from "../shared-cloud.ts";
import { arr, isObj, str } from "../shared-cloud.ts";
import { awsWhy, errorOf, jsonReq, queryReq, restReq, type Aws } from "./api.ts";
import type { AwsCheck } from "./checks.ts";
import { MAX_PAGES, jsonList, objs, queryList, type Obj } from "./read.ts";
import { listSkipped, noArn } from "../../accounts.ts";
import { ACCOUNTS_CHECK, identityCenterAccounts, type ListCtx } from "./accounts.ts";
import { deep, deepText, items, kidText, kids, path, type XNode } from "./xml.ts";

type Out = Results<AwsCheck>;

export const ELB_V = "2015-12-01", CFN_V = "2010-05-15", CW_V = "2010-08-01", SNS_V = "2010-03-31";

// ── IAM Identity Center ─────────────────────────────────────────────────────────────────────────

/** A permission set's session may last at most this many hours: one working day. */
export const DEFAULT_SESSION_MAX_HOURS = 8;

/** Hours in an ISO 8601 duration ("PT8H", "PT1H30M", "P1D"); undefined when it is not one. */
export function isoHours(v: string | undefined): number | undefined {
  const m = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$/.exec(v ?? "");
  if (!m || !/\d/.test(v ?? "")) return undefined;
  return Number(m[1] ?? 0) * 24 + Number(m[2] ?? 0) + Number(m[3] ?? 0) / 60 + Number(m[4] ?? 0) / 3600;
}

// singlesignon/latest/userguide/howtosessionduration.html: a permission set's session is 1 hour by default and 12 at most,
// and "As a security best practice, we recommend that you do not set the session duration length longer than is needed to
// perform the role." API_DescribePermissionSet.html: PermissionSet.SessionDuration, ISO 8601. The organization's instance
// lives in the management account; a member account sees it in ListInstances and is refused its permission sets. Identity
// Center's MFA settings, its identity source and the access portal's session length are in no public read API
// (API_Operations.html), so they stay a screenshot.
export async function identityCenter(aws: Aws, out: Out, account: string, rr: string, region: string, maxHours: number,
  lists?: { ctx: ListCtx; seen: Set<string>; ownerOnly?: boolean }): Promise<void> {
  const inst = await jsonList(aws, "sso", region, "ListInstances", "Instances", {});
  if ("error" in inst) return out.skip("identity_center_session_length", rr, `IAM Identity Center instances not listable: ${inst.error}`);
  for (const i of objs(inst)) {
    const arn = str(i.InstanceArn) ?? "?", owner = str(i.OwnerAccountId), storeId = str(i.IdentityStoreId);
    // aws.accounts (accounts.ts): one list per identity store, from its owner account (with --aws-org-role, only there;
    // a single account run from a delegated administrator lists it too), once however many regions show the instance.
    const own = !owner || owner === account;
    const listHere = !!lists && !!storeId && !lists.seen.has(storeId) && (own || !lists.ownerOnly);
    if (listHere) lists!.seen.add(storeId!);
    const sets = await jsonList(aws, "sso", region, "ListPermissionSets", "PermissionSets", { InstanceArn: arn, MaxResults: 100 });
    if ("error" in sets) {
      if (listHere && own) out.results.push(listSkipped(ACCOUNTS_CHECK, `identity center ${storeId}`, `permission sets not listable: ${noArn(sets.error)}`));
      out.skip("identity_center_session_length", arn, owner && owner !== account
        ? `the instance belongs to account ${owner}; its permission sets are read there or from a delegated administrator (${sets.error})`
        : `permission sets not listable: ${noArn(sets.error)}`);
      continue;
    }
    if (!sets.items.length) out.skip("identity_center_session_length", arn, "the instance has no permission set");
    const names = new Map<string, string>();
    for (const s of sets.items.map(String)) {
      names.set(s, s.split("/").pop() ?? s);
      const d = await aws.json(jsonReq("sso", region, "DescribePermissionSet", { InstanceArn: arn, PermissionSetArn: s }));
      if (!d.ok) { out.skip("identity_center_session_length", s, `permission set not readable: ${awsWhy(d.r)}`); continue; }
      const p = isObj(d.o.PermissionSet) ? d.o.PermissionSet : {};
      if (str(p.Name)) names.set(s, str(p.Name)!);
      // No value is the default of one hour (howtosessionduration.html).
      const raw = str(p.SessionDuration), hours = raw === undefined ? 1 : isoHours(raw);
      if (hours === undefined) { out.skip("identity_center_session_length", s, `SessionDuration ${raw} is not an ISO 8601 duration`); continue; }
      out.add("identity_center_session_length", s, hours <= maxHours ? "pass" : "fail",
        `permission set ${JSON.stringify(p.Name ?? "?")}: session of ${raw ?? "PT1H (default)"}; ${maxHours} hours or less required (--aws-session-max-hours)`);
    }
    if (listHere) {
      const r = await identityCenterAccounts(aws, region, { instanceArn: arn, storeId: storeId!, own }, names, lists!.ctx);
      if (r) out.results.push(r);
    }
  }
}

// ── Amazon Cognito user pools ───────────────────────────────────────────────────────────────────

export const COGNITO_MIN_LENGTH = 14;
const COGNITO_POOL = ["cognito_mfa_required", "cognito_password_policy", "cognito_threat_protection", "cognito_deletion_protection"] as const;

/** A token's lifetime in minutes, from the value, its unit and Cognito's defaults. */
export function tokenMinutes(value: unknown, unit: unknown, defaultUnit: "hours" | "days", defaultValue: number): number {
  const per: Record<string, number> = { seconds: 1 / 60, minutes: 1, hours: 60, days: 1440 };
  const n = typeof value === "number" && value > 0 ? value : undefined;
  return n === undefined ? defaultValue * per[defaultUnit] : n * (per[typeof unit === "string" ? unit : defaultUnit] ?? per[defaultUnit]);
}

// cognito-user-identity-pools/latest/APIReference/: API_ListUserPools.html (MaxResults required, 1 to 60),
// API_UserPoolType.html (MfaConfiguration OFF | ON | OPTIONAL; DeletionProtection ACTIVE | INACTIVE),
// API_PasswordPolicyType.html (MinimumLength 6 to 99; TemporaryPasswordValidityDays, where 0 means the default of 7),
// API_UserPoolAddOnsType.html (AdvancedSecurityMode OFF | AUDIT | ENFORCED), API_SignInPolicyType.html
// (AllowedFirstAuthFactors), API_UserPoolClientType.html (token lifetimes: access and ID tokens one hour and refresh
// tokens 30 days when not set; a refresh value of 0 is the default too).
// MFA: cognito/latest/developerguide/user-pool-settings-mfa.html: "You can't set MFA to required in user pools that support
// one-time passwords" as a first factor, so a pool that offers a factor other than a password is not judged, as in Security
// Hub CSPM's [Cognito.5]. People who sign in through an outside identity provider are never asked for Cognito's MFA.
export async function cognito(aws: Aws, out: Out, account: string, rr: string, region: string): Promise<void> {
  const pools = await jsonList(aws, "cognito-idp", region, "ListUserPools", "UserPools", { MaxResults: 60 });
  if ("error" in pools) return out.skipAll([...COGNITO_POOL, "cognito_client_tokens"], rr, `user pools not listable: ${pools.error}`);
  for (const listed of objs(pools)) {
    const id = str(listed.Id) ?? "?", arn = `arn:aws:cognito-idp:${region}:${account}:userpool/${id}`;
    const d = await aws.json(jsonReq("cognito-idp", region, "DescribeUserPool", { UserPoolId: id }));
    if (!d.ok) out.skipAll(COGNITO_POOL, arn, `user pool not readable: ${awsWhy(d.r)}`);
    else userPool(out, arn, isObj(d.o.UserPool) ? d.o.UserPool : {});
    await poolClients(aws, out, arn, id, region);
  }
}

function userPool(out: Out, arn: string, p: Obj): void {
  const policies = isObj(p.Policies) ? p.Policies : {};
  const factors = (isObj(policies.SignInPolicy) ? arr(policies.SignInPolicy.AllowedFirstAuthFactors).map(String) : []).filter((f) => f === "EMAIL_OTP" || f === "SMS_OTP");
  const mfa = str(p.MfaConfiguration) ?? "OFF";
  if (mfa !== "ON" && factors.length) out.skip("cognito_mfa_required", arn, `MfaConfiguration is ${mfa}, and the pool also signs people in with ${factors.join(", ")}; Cognito cannot require MFA in a pool with those first factors`);
  else out.add("cognito_mfa_required", arn, mfa === "ON" ? "pass" : "fail", `MfaConfiguration is ${mfa}; ON (required for every password sign-in) required`);

  const pw = isObj(policies.PasswordPolicy) ? policies.PasswordPolicy : {};
  const len = typeof pw.MinimumLength === "number" ? pw.MinimumLength : undefined;
  const temp = typeof pw.TemporaryPasswordValidityDays === "number" && pw.TemporaryPasswordValidityDays > 0 ? pw.TemporaryPasswordValidityDays : 7;
  if (len === undefined) out.skip("cognito_password_policy", arn, "DescribeUserPool returned no password policy");
  else out.add("cognito_password_policy", arn, len >= COGNITO_MIN_LENGTH && temp <= 7 ? "pass" : "fail",
    `MinimumLength ${len}, temporary passwords valid ${temp} day(s); ${COGNITO_MIN_LENGTH} characters or more and 7 days or less required`);

  const mode = (isObj(p.UserPoolAddOns) ? str(p.UserPoolAddOns.AdvancedSecurityMode) : undefined) ?? "OFF";
  out.add("cognito_threat_protection", arn, mode === "ENFORCED" ? "pass" : "fail",
    `AdvancedSecurityMode is ${mode} (feature plan ${str(p.UserPoolTier) ?? "not reported"}); ENFORCED (full function) required, which needs the Plus plan`);

  const del = str(p.DeletionProtection) ?? "INACTIVE";
  out.add("cognito_deletion_protection", arn, del === "ACTIVE" ? "pass" : "fail", `DeletionProtection is ${del}; ACTIVE required`);
}

async function poolClients(aws: Aws, out: Out, pool: string, poolId: string, region: string): Promise<void> {
  const cs = await jsonList(aws, "cognito-idp", region, "ListUserPoolClients", "UserPoolClients", { UserPoolId: poolId, MaxResults: 60 });
  if ("error" in cs) return out.skip("cognito_client_tokens", pool, `app clients not listable: ${cs.error}`);
  for (const listed of objs(cs)) {
    const id = str(listed.ClientId) ?? "?", arn = `${pool}/client/${id}`;
    const d = await aws.json(jsonReq("cognito-idp", region, "DescribeUserPoolClient", { UserPoolId: poolId, ClientId: id }));
    if (!d.ok) { out.skip("cognito_client_tokens", arn, `app client not readable: ${awsWhy(d.r)}`); continue; }
    const c = isObj(d.o.UserPoolClient) ? d.o.UserPoolClient : {}, u = isObj(c.TokenValidityUnits) ? c.TokenValidityUnits : {};
    const access = tokenMinutes(c.AccessTokenValidity, u.AccessToken, "hours", 1), idt = tokenMinutes(c.IdTokenValidity, u.IdToken, "hours", 1);
    const refresh = tokenMinutes(c.RefreshTokenValidity, u.RefreshToken, "days", 30) / 1440, revoke = c.EnableTokenRevocation === true;
    out.add("cognito_client_tokens", arn, access <= 60 && idt <= 60 && refresh <= 30 && revoke ? "pass" : "fail",
      `access token ${Math.round(access)} min, ID token ${Math.round(idt)} min, refresh token ${Math.round(refresh * 10) / 10} day(s), token revocation ${revoke ? "on" : "off"}; 60 min, 60 min and 30 days or less (Cognito's defaults), with revocation on, required`);
  }
}

// ── Amazon ECS ──────────────────────────────────────────────────────────────────────────────────

const ECS_TASKDEF = ["ecs_not_privileged", "ecs_non_root_user", "ecs_readonly_root_fs", "ecs_host_isolation", "ecs_no_plaintext_secrets", "ecs_logging"] as const;
/** The names Security Hub CSPM's [ECS.8] looks for, and names that end as a secret does. */
const SECRET_NAME = /^(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|ECS_ENGINE_AUTH_DATA)$|(^|_)(PASSWORD|PASSWD|SECRET|SECRET_KEY|PRIVATE_KEY|API_?KEY|ACCESS_TOKEN|AUTH_TOKEN)$/i;
/** AWS's own three, which are never a pointer to something else (an AWS secret key may well start with "/"). */
const AWS_NAME = /^(AWS_|ECS_)/i;
/** A value that points at a secret instead of holding one: an ARN, or a file under a folder secrets are mounted in. */
const REFERENCE = /^(arn:aws|\$\{|\/(run|etc|var|mnt|opt|tmp|secrets?|app)\/)/;

/** The names of a container's environment variables that hold a secret in plain text. Never the values. */
export function plaintextSecrets(environment: unknown[]): string[] {
  return environment.filter(isObj).filter((e) => SECRET_NAME.test(str(e.name) ?? "") && typeof e.value === "string" && e.value.length > 0 && (AWS_NAME.test(String(e.name)) || !REFERENCE.test(e.value))).map((e) => String(e.name));
}

/** The container's user names root, or names nobody. "0", "0:0", "root" and "root:root" are root. */
export const rootUser = (user: string | undefined) => !user || /^(root|0)(:|$)/.test(user.trim());

const chunk = <T,>(xs: T[], n: number): T[][] => Array.from({ length: Math.ceil(xs.length / n) }, (_, i) => xs.slice(i * n, i * n + n));

// AmazonECS/latest/APIReference/: API_ListClusters.html, API_ListServices.html and API_ListTasks.html (maxResults 1 to 100,
// nextToken), API_DescribeServices.html ("up to 10 services"), API_DescribeTasks.html (up to 100), API_ContainerDefinition.html
// (privileged, user, readonlyRootFilesystem, environment, secrets, logConfiguration), API_TaskDefinition.html (pidMode, ipcMode,
// networkMode). Judged as Security Hub CSPM judges them (securityhub/latest/userguide/ecs-controls.html): [ECS.2], [ECS.3],
// [ECS.4], [ECS.5], [ECS.8], [ECS.9], [ECS.17] and [ECS.20], which fails a Linux container with no user or a root one.
// Only the task definitions in use are judged: a service names them, or a running task does.
export async function ecs(aws: Aws, out: Out, rr: string, region: string): Promise<void> {
  const clusters = await jsonList(aws, "ecs", region, "ListClusters", "clusterArns", { maxResults: 100 }, { send: "nextToken" });
  if ("error" in clusters) return out.skipAll([...ECS_TASKDEF, "ecs_no_public_ip"], rr, `ECS clusters not listable: ${clusters.error}`);
  const defs = new Set<string>();
  for (const cluster of clusters.items.map(String)) {
    const services = await jsonList(aws, "ecs", region, "ListServices", "serviceArns", { cluster, maxResults: 100 }, { send: "nextToken" });
    if ("error" in services) out.skipAll([...ECS_TASKDEF, "ecs_no_public_ip"], cluster, `services not listable: ${services.error}`);
    else for (const some of chunk(services.items.map(String), 10)) {
      const d = await aws.json(jsonReq("ecs", region, "DescribeServices", { cluster, services: some }));
      if (!d.ok) { out.skipAll([...ECS_TASKDEF, "ecs_no_public_ip"], cluster, `services not readable: ${awsWhy(d.r)}`); continue; }
      for (const s of arr(d.o.services).filter(isObj)) {
        if (str(s.taskDefinition)) defs.add(String(s.taskDefinition));
        // A service run by an outside deployment controller keeps its settings in its task sets (API_TaskSet.html).
        const sets = arr(s.taskSets).filter(isObj);
        for (const t of sets) if (str(t.taskDefinition)) defs.add(String(t.taskDefinition));
        const open = [s, ...sets].some((x) => isObj(x.networkConfiguration) && isObj(x.networkConfiguration.awsvpcConfiguration) && x.networkConfiguration.awsvpcConfiguration.assignPublicIp === "ENABLED");
        out.add("ecs_no_public_ip", str(s.serviceArn) ?? "?", open ? "fail" : "pass", `assignPublicIp is ${open ? "ENABLED" : "DISABLED"}${sets.length ? `, over ${sets.length} task set(s)` : ""}; DISABLED required`);
      }
    }
    const tasks = await jsonList(aws, "ecs", region, "ListTasks", "taskArns", { cluster, maxResults: 100 }, { send: "nextToken" });
    const unseen = (why: string) => out.skipAll(ECS_TASKDEF, `${cluster} (running tasks)`, `running tasks not readable: ${why}; only the services' task definitions were judged`);
    if ("error" in tasks) { unseen(tasks.error); continue; }
    let refused: string | undefined;
    for (const some of chunk(tasks.items.map(String), 100)) {
      const d = await aws.json(jsonReq("ecs", region, "DescribeTasks", { cluster, tasks: some }));
      if (!d.ok) { refused ??= awsWhy(d.r); continue; }
      for (const t of arr(d.o.tasks).filter(isObj)) if (str(t.taskDefinitionArn)) defs.add(String(t.taskDefinitionArn));
    }
    if (refused) unseen(refused);
  }
  for (const arn of [...defs].sort()) {
    const d = await aws.json(jsonReq("ecs", region, "DescribeTaskDefinition", { taskDefinition: arn }));
    if (!d.ok) { out.skipAll(ECS_TASKDEF, arn, `task definition not readable: ${awsWhy(d.r)}`); continue; }
    taskDefinition(out, arn, isObj(d.o.taskDefinition) ? d.o.taskDefinition : {});
  }
}

function taskDefinition(out: Out, arn: string, t: Obj): void {
  const cs = arr(t.containerDefinitions).filter(isObj), name = (c: Obj) => str(c.name) ?? "?";
  const windows = isObj(t.runtimePlatform) && /^WINDOWS/.test(str(t.runtimePlatform.operatingSystemFamily) ?? "");
  const judge = (check: AwsCheck, bad: string[], what: string, needed: string) =>
    out.add(check, arn, bad.length ? "fail" : "pass", bad.length ? `${what}: ${bad.join(", ")}; ${needed}` : `${cs.length} container(s); ${needed}`);
  judge("ecs_not_privileged", cs.filter((c) => c.privileged === true).map(name), "privileged container(s)", "no privileged container required");
  if (windows) out.skipAll(["ecs_non_root_user", "ecs_readonly_root_fs"], arn, "a Windows task: these settings are for Linux containers");
  else {
    judge("ecs_non_root_user", cs.filter((c) => rootUser(str(c.user))).map((c) => `${name(c)} (user ${str(c.user) ?? "not set"})`), "container(s) as root, or with no user named",
      "a user other than root named for each container required");
    judge("ecs_readonly_root_fs", cs.filter((c) => c.readonlyRootFilesystem !== true).map(name), "container(s) with a writable root file system", "readonlyRootFilesystem true required");
  }
  const shared = [["pidMode", t.pidMode], ["ipcMode", t.ipcMode], ["networkMode", t.networkMode]].filter(([, v]) => v === "host").map(([k]) => `${String(k)} host`);
  judge("ecs_host_isolation", shared, "shared with the host", "no host process, inter-process or network namespace required");
  judge("ecs_no_plaintext_secrets", cs.flatMap((c) => plaintextSecrets(arr(c.environment)).map((n) => `${name(c)} ${n}`)), "environment variable(s) that look like a secret in plain text (names only)",
    "secrets passed through \"secrets\" (Secrets Manager or Parameter Store) required");
  judge("ecs_logging", cs.filter((c) => !(isObj(c.logConfiguration) && str(c.logConfiguration.logDriver))).map(name), "container(s) with no log driver", "a logConfiguration for each container required");
}

// ── Elastic Load Balancing ──────────────────────────────────────────────────────────────────────

const ELB_ALL = ["elb_https_redirect", "elb_tls_policy", "elb_access_logs", "elb_deletion_protection"] as const;
const OLD_TLS = new Set(["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]);

/** An action list that answers plain HTTP without passing it to a target: a redirect to HTTPS, or a fixed response. */
export function refusesHttp(actions: XNode[]): boolean {
  return actions.length > 0 && actions.every((a) => {
    const type = kidText(a, "Type");
    return type === "fixed-response" || (type === "redirect" && kidText(path(a, "RedirectConfig"), "Protocol") === "HTTPS");
  });
}

// elasticloadbalancing/latest/APIReference/ (Version 2015-12-01): API_DescribeLoadBalancers.html, API_DescribeListeners.html
// and API_DescribeRules.html (PageSize 1 to 400, Marker, NextMarker), API_RedirectActionConfig.html (Protocol HTTP, HTTPS or
// #{protocol}), API_DescribeSSLPolicies.html (SslProtocols of each policy) and API_LoadBalancerAttribute.html
// (access_logs.s3.enabled and deletion_protection.enabled, both false by default). The TLS check reads the protocols a
// policy allows instead of a list of policy names, so a policy AWS publishes tomorrow is judged right. Classic load
// balancers have another API and are left to Prowler.
export async function loadBalancers(aws: Aws, out: Out, rr: string, region: string): Promise<void> {
  const nextMarker = { send: "Marker", get: "NextMarker" }, page = { PageSize: "400" };
  const list = (action: string, key: string, params: Record<string, string> = {}) =>
    queryList(aws, "elasticloadbalancing", region, action, ELB_V, key, "member", { ...page, ...params }, nextMarker);
  const lbs = await list("DescribeLoadBalancers", "LoadBalancers");
  if ("error" in lbs) return out.skipAll(ELB_ALL, rr, `load balancers not listable: ${lbs.error}`);
  let policies: Map<string, string[]> | string | undefined;
  const protocolsOf = async () => {
    if (policies !== undefined) return policies;
    const r = await list("DescribeSSLPolicies", "SslPolicies");
    policies = "error" in r ? r.error : new Map(r.items.map((p) => [kidText(p, "Name") ?? "", items(path(p, "SslProtocols")).map((x) => x.text)]));
    return policies;
  };
  for (const lb of lbs.items) {
    const arn = kidText(lb, "LoadBalancerArn") ?? "?", type = kidText(lb, "Type") ?? "application";
    const at = await aws.xml(queryReq("elasticloadbalancing", region, "DescribeLoadBalancerAttributes", ELB_V, { LoadBalancerArn: arn }));
    if (!at.ok) out.skipAll(["elb_access_logs", "elb_deletion_protection"], arn, `attributes not readable: ${awsWhy(at.r)}`);
    else {
      const a = new Map(items(deep(at.x, "Attributes")).map((x) => [kidText(x, "Key") ?? "", kidText(x, "Value") ?? ""]));
      const del = a.get("deletion_protection.enabled") ?? "false", logs = a.get("access_logs.s3.enabled") ?? "false";
      out.add("elb_deletion_protection", arn, del === "true" ? "pass" : "fail", `deletion_protection.enabled is ${del}; true required`);
      // A network load balancer logs only its TLS listeners, so only application load balancers are judged.
      if (type === "application") out.add("elb_access_logs", arn, logs === "true" ? "pass" : "fail", `access_logs.s3.enabled is ${logs}; true required`);
    }
    if (type === "gateway") continue;
    const ls = await list("DescribeListeners", "Listeners", { LoadBalancerArn: arn });
    if ("error" in ls) { out.skipAll(["elb_https_redirect", "elb_tls_policy"], arn, `listeners not listable: ${ls.error}`); continue; }
    const open: string[] = [], weak: string[] = [], tls: string[] = [];
    let http = 0, rulesUnread: string | undefined, tlsUnread: string | undefined;
    for (const l of ls.items) {
      const proto = kidText(l, "Protocol"), port = kidText(l, "Port") ?? "?";
      if (proto === "HTTP") {
        http++;
        const rules = await list("DescribeRules", "Rules", { ListenerArn: kidText(l, "ListenerArn") ?? "" });
        if ("error" in rules) rulesUnread ??= `rules of the listener on port ${port} not readable: ${rules.error}`;
        else if (!rules.items.every((r) => refusesHttp(items(path(r, "Actions"))))) open.push(port);
      } else if (proto === "HTTPS" || proto === "TLS") {
        const name = kidText(l, "SslPolicy") ?? "?", known = await protocolsOf();
        if (typeof known === "string") { tlsUnread ??= `TLS policies not readable: ${known}`; continue; }
        const ps = known.get(name);
        if (!ps?.length) { tlsUnread ??= `the protocols of TLS policy ${name} are not listed`; continue; }
        const old = ps.filter((p) => OLD_TLS.has(p));
        tls.push(`port ${port} ${name}`);
        if (old.length) weak.push(`port ${port} ${name} allows ${old.join(" and ")}`);
      }
    }
    if (type === "application") {
      if (open.length) out.add("elb_https_redirect", arn, "fail", `HTTP listener(s) on port ${open.join(", ")} pass requests on in plain text; every rule must redirect to HTTPS or give a fixed response`);
      else if (rulesUnread) out.skip("elb_https_redirect", arn, rulesUnread);
      else out.add("elb_https_redirect", arn, "pass", http ? `${http} HTTP listener(s), every rule redirects to HTTPS or gives a fixed response` : "no HTTP listener");
    }
    if (weak.length) out.add("elb_tls_policy", arn, "fail", `${weak.join("; ")}; TLS 1.2 or later only required`);
    else if (tlsUnread) out.skip("elb_tls_policy", arn, tlsUnread);
    else if (tls.length) out.add("elb_tls_policy", arn, "pass", `${tls.slice(0, 10).join("; ")}; TLS 1.2 or later only`);
    else out.skip("elb_tls_policy", arn, "no HTTPS or TLS listener");
  }
}

// ── Route 53 ────────────────────────────────────────────────────────────────────────────────────

const R53 = "/2013-04-01";

async function route53List(aws: Aws, p: string, list: string, tag: string, send: string, get: string): Promise<{ items: XNode[] } | { error: string }> {
  const all: XNode[] = [];
  let next: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const r = await aws.xml(restReq("route53", "us-east-1", "route53.amazonaws.com", `${R53}/${p}`, next ? { [send]: next } : {}));
    if (!r.ok) return { error: awsWhy(r.r) };
    all.push(...kids(deep(r.x, list), tag));
    next = deepText(r.x, get) || undefined;
    if (!next) break;
  }
  return { items: all };
}

// Route53/latest/APIReference/: API_ListHostedZones.html (Config/PrivateZone; 100 a page, NextMarker), API_GetDNSSEC.html and
// API_DNSSECStatus.html (ServeSignature SIGNING | NOT_SIGNING | DELETING | ACTION_NEEDED | INTERNAL_FAILURE),
// API_ListQueryLoggingConfigs.html (HostedZoneId of each zone that logs), API_domains_ListDomains.html (AutoRenew and
// TransferLock of each domain; GetDomainDetail, which also returns the contacts' personal data, is not called).
// Query logging: securityhub/latest/userguide/route53-controls.html [Route53.2], public zones only. Transfer lock:
// Route53/latest/DeveloperGuide/domain-lock.html, "The domain registries for all generic TLDs and many geographic TLDs
// support locking", so a domain with a two-letter ending that is not locked is reported as skipped, for a person to check.
export async function route53(aws: Aws, out: Out, acct: string): Promise<void> {
  const zones = await route53List(aws, "hostedzone", "HostedZones", "HostedZone", "marker", "NextMarker");
  if ("error" in zones) out.skipAll(["route53_dnssec", "route53_query_logging"], acct, `hosted zones not listable: ${zones.error}`);
  else {
    const open = zones.items.filter((z) => kidText(path(z, "Config"), "PrivateZone") !== "true");
    const logs = open.length ? await route53List(aws, "queryloggingconfig", "QueryLoggingConfigs", "QueryLoggingConfig", "nexttoken", "NextToken") : { items: [] };
    const logged = "error" in logs ? undefined : new Set(logs.items.map((q) => kidText(q, "HostedZoneId") ?? ""));
    for (const z of open) {
      const id = (kidText(z, "Id") ?? "").replace(/^\/hostedzone\//, ""), arn = `arn:aws:route53:::hostedzone/${id}`, name = kidText(z, "Name") ?? "?";
      const d = await aws.xml(restReq("route53", "us-east-1", "route53.amazonaws.com", `${R53}/hostedzone/${id}/dnssec`));
      const status = d.ok ? deepText(d.x, "ServeSignature") ?? "NOT_SIGNING" : undefined;
      if (!d.ok) out.skip("route53_dnssec", arn, `DNSSEC status of ${name} not readable: ${awsWhy(d.r)}`);
      else out.add("route53_dnssec", arn, status === "SIGNING" ? "pass" : "fail", `${name}: ServeSignature is ${status}; SIGNING required`);
      if (!logged) out.skip("route53_query_logging", arn, `query logging not readable: ${"error" in logs ? logs.error : ""}`);
      else out.add("route53_query_logging", arn, logged.has(id) ? "pass" : "fail", `${name}: ${logged.has(id) ? "DNS queries go to a CloudWatch Logs group" : "no query logging configuration"}; query logging required`);
    }
  }
  const ds = await jsonList(aws, "route53domains", "us-east-1", "ListDomains", "Domains", { MaxItems: 100 }, { send: "Marker", get: "NextPageMarker" });
  if ("error" in ds) return out.skipAll(["route53_domain_lock", "route53_domain_renewal"], acct, `registered domains not listable: ${ds.error}`);
  for (const d of objs(ds)) {
    const name = str(d.DomainName) ?? "?", arn = `arn:aws:route53:::domain/${name}`, country = /\.[a-z]{2}$/i.test(name);
    if (d.TransferLock === true) out.add("route53_domain_lock", arn, "pass", "TransferLock is true");
    else if (country) out.skip("route53_domain_lock", arn, "TransferLock is off, and not every country's registry supports it: look for \"Transfer lock\" on the domain's page in the Route 53 console");
    else out.add("route53_domain_lock", arn, "fail", "TransferLock is off; the lock on required");
    out.add("route53_domain_renewal", arn, d.AutoRenew === true ? "pass" : "fail", `AutoRenew is ${d.AutoRenew === true}; true required`);
  }
}

// ── CloudFormation ──────────────────────────────────────────────────────────────────────────────

/** A stack's last drift check may be this old. */
export const DEFAULT_DRIFT_MAX_DAYS = 90;
const GONE = /^(DELETE_|REVIEW_IN_PROGRESS)/;

// AWSCloudFormation/latest/APIReference/: API_DescribeStacks.html (Version 2010-05-15, NextToken) and API_Stack.html
// (EnableTerminationProtection, RootId, DriftInformation); API_StackDriftInformation.html (DRIFTED | IN_SYNC | UNKNOWN |
// NOT_CHECKED, LastCheckTimestamp). UserGuide/using-cfn-protect-stacks.html: termination protection is off by default and is
// set on the root stack, so a nested stack is not judged for it. The collector never starts a drift detection
// (DetectStackDrift is not a read); it reads what the last one found. The stacks' parameters and outputs are in the reply
// and are not looked at.
export async function cloudFormation(aws: Aws, out: Out, rr: string, region: string, now: Date, maxDays: number): Promise<void> {
  const st = await queryList(aws, "cloudformation", region, "DescribeStacks", CFN_V, "Stacks", "member", {}, { send: "NextToken", get: "NextToken" });
  if ("error" in st) return out.skipAll(["cfn_termination_protection", "cfn_no_drift"], rr, `stacks not listable: ${st.error}`);
  for (const s of st.items) {
    if (GONE.test(kidText(s, "StackStatus") ?? "")) continue;
    const arn = kidText(s, "StackId") ?? "?", on = kidText(s, "EnableTerminationProtection") === "true";
    if (!kidText(s, "RootId") && !kidText(s, "ParentId"))
      out.add("cfn_termination_protection", arn, on ? "pass" : "fail", `EnableTerminationProtection is ${on}; true required`);
    const d = path(s, "DriftInformation"), state = kidText(d, "StackDriftStatus") ?? "NOT_CHECKED", at = kidText(d, "LastCheckTimestamp");
    const age = at && Number.isFinite(Date.parse(at)) ? Math.floor((now.getTime() - Date.parse(at)) / 86_400_000) : undefined;
    const fine = state === "IN_SYNC" && age !== undefined && age <= maxDays;
    out.add("cfn_no_drift", arn, fine ? "pass" : "fail",
      `StackDriftStatus is ${state}, last checked ${age === undefined ? "never" : `${age} day(s) ago`}; IN_SYNC, checked within ${maxDays} days (--aws-drift-max-days), required`);
  }
}

// ── Amazon WorkSpaces ───────────────────────────────────────────────────────────────────────────

const WS_DIRECTORY = ["workspaces_ip_restricted", "workspaces_second_factor", "workspaces_maintenance"] as const;

// workspaces/latest/api/: API_DescribeWorkspaces.html and API_DescribeWorkspaceDirectories.html (Limit 1 to 25, NextToken),
// API_Workspace.html (RootVolumeEncryptionEnabled, UserVolumeEncryptionEnabled; the UserName in the reply is dropped),
// API_WorkspaceDirectory.html (ipGroupIds, DirectoryType, WorkspaceCreationProperties), API_SamlProperties.html (Status
// DISABLED | ENABLED | ENABLED_WITH_DIRECTORY_LOGIN_FALLBACK, where a client without SAML 2.0 still signs in with the
// directory password). adminguide/amazon-workspaces-ip-access-control-groups.html: with no group associated, the default one
// "allows users to access their WorkSpaces from anywhere". Second factor: adminguide/amazon-workspaces-saml.html (the identity
// provider asks for it) or RADIUS on the directory, directoryservice/latest/devguide/API_DirectoryDescription.html
// (RadiusStatus Creating | Completed | Failed). Maintenance: adminguide/workspace-maintenance.html.
export async function workSpaces(aws: Aws, out: Out, account: string, rr: string, region: string): Promise<void> {
  const ws = await jsonList(aws, "workspaces", region, "DescribeWorkspaces", "Workspaces", { Limit: 25 });
  if ("error" in ws) out.skip("workspaces_encrypted", rr, `WorkSpaces not listable: ${ws.error}`);
  else for (const w of objs(ws)) {
    if (/^TERMINAT/.test(str(w.State) ?? "")) continue;
    const root = w.RootVolumeEncryptionEnabled === true, user = w.UserVolumeEncryptionEnabled === true;
    out.add("workspaces_encrypted", `arn:aws:workspaces:${region}:${account}:workspace/${str(w.WorkspaceId) ?? "?"}`, root && user ? "pass" : "fail",
      `root volume encrypted ${root}, user volume encrypted ${user}; both required`);
  }
  const dirs = await jsonList(aws, "workspaces", region, "DescribeWorkspaceDirectories", "Directories", { Limit: 25 });
  if ("error" in dirs) return out.skipAll(WS_DIRECTORY, rr, `WorkSpaces directories not listable: ${dirs.error}`);
  const live = objs(dirs).filter((d) => str(d.State) === "REGISTERED");
  if (!live.length) return;
  const ds = await jsonList(aws, "ds", region, "DescribeDirectories", "DirectoryDescriptions", {});
  const radius = "error" in ds ? ds.error : new Map(objs(ds).map((d) => [str(d.DirectoryId) ?? "", str(d.RadiusStatus)]));
  for (const d of live) {
    const id = str(d.DirectoryId) ?? "?", arn = `arn:aws:workspaces:${region}:${account}:directory/${id}`;
    const groups = arr(d.ipGroupIds).length;
    out.add("workspaces_ip_restricted", arn, groups ? "pass" : "fail", `${groups} IP access control group(s) associated; at least one required (with none, WorkSpaces accepts every address)`);
    const made = isObj(d.WorkspaceCreationProperties) ? d.WorkspaceCreationProperties : {};
    out.add("workspaces_maintenance", arn, made.EnableMaintenanceMode === true ? "pass" : "fail", `EnableMaintenanceMode is ${made.EnableMaintenanceMode === true}; true required, so that stopped WorkSpaces are patched each month`);
    const saml = (isObj(d.SamlProperties) ? str(d.SamlProperties.Status) : undefined) ?? "DISABLED", type = str(d.DirectoryType) ?? "?";
    const rad = typeof radius === "string" ? undefined : radius.get(id);
    const how = type === "AWS_IAM_IDENTITY_CENTER" ? "sign-in through IAM Identity Center" : saml === "ENABLED" ? "SAML 2.0 sign-in through an identity provider" : rad === "Completed" ? "RADIUS multi-factor authentication" : undefined;
    const seen = `directory type ${type}, SAML ${saml}, RADIUS ${typeof radius === "string" ? "not readable" : rad ?? "not set"}`;
    if (!how && typeof radius === "string") out.skip("workspaces_second_factor", arn, `${seen}: ${radius}`);
    else out.add("workspaces_second_factor", arn, how ? "pass" : "fail", `${seen}${how ? `; ${how}` : "; SAML 2.0 (ENABLED, with no fallback) or RADIUS required, so that the directory password alone is not enough"}`);
  }
}

// ── CloudWatch alarms over CloudTrail ───────────────────────────────────────────────────────────

/** The IAM policy events of Security Hub CSPM's [CloudWatch.4]. */
const IAM_EVENTS = ["DeleteGroupPolicy", "DeleteRolePolicy", "DeleteUserPolicy", "PutGroupPolicy", "PutRolePolicy", "PutUserPolicy", "CreatePolicy", "DeletePolicy",
  "CreatePolicyVersion", "DeletePolicyVersion", "AttachRolePolicy", "DetachRolePolicy", "AttachUserPolicy", "DetachUserPolicy", "AttachGroupPolicy", "DetachGroupPolicy"];
const names = (pattern: string, event: string) => new RegExp(`\\$\\.eventName\\s*=\\s*"?${event}(?![A-Za-z])`).test(pattern);
/** True when the pattern looks at nothing but these fields: one more condition (an address, a user) would narrow the alarm. */
const only = (pattern: string, ...fields: string[]) => [...pattern.matchAll(/\$\.([A-Za-z.]+)/g)].every((m) => fields.includes(m[1]));

/** What each alarm check looks for in a metric filter's pattern. The wording may differ from AWS's; the events may not. */
export const WATCHED: Record<"alarm_root_use" | "alarm_iam_changes" | "alarm_signin_failures", { what: string; matches: (pattern: string) => boolean }> = {
  alarm_root_use: { what: "use of the root user", matches: (p) => /\$\.userIdentity\.type\s*=\s*"?Root"?/.test(p) && only(p, "userIdentity.type", "userIdentity.invokedBy", "eventType") && !/\$\.eventType\s*=/.test(p) },
  alarm_iam_changes: { what: "IAM policy changes", matches: (p) => IAM_EVENTS.every((e) => names(p, e)) && only(p, "eventName", "eventSource") },
  alarm_signin_failures: { what: "failed console sign-ins", matches: (p) => /\$\.eventName\s*=\s*"?ConsoleLogin"?/.test(p) && /\$\.errorMessage\s*=\s*"Failed authentication"/.test(p) && only(p, "eventName", "eventSource", "errorMessage") },
};
const WATCH = Object.keys(WATCHED) as (keyof typeof WATCHED)[];

interface Alarm { name: string; metrics: Set<string>; actions: string[] }

/** Every (namespace, metric) pair an alarm reads, metric math included. */
function metricsOf(a: XNode): Set<string> {
  const out = new Set<string>();
  const walk = (n: XNode) => { const m = kidText(n, "MetricName"), s = kidText(n, "Namespace"); if (m && s) out.add(`${s}|${m}`); for (const k of n.kids) walk(k); };
  walk(a);
  return out;
}

// securityhub/latest/userguide/cloudwatch-controls.html [CloudWatch.1], [CloudWatch.4] and [CloudWatch.6]: a CloudTrail trail
// sends its events to a CloudWatch Logs group, a metric filter on that group matches the events, an alarm watches the
// filter's metric, and its action reaches somebody (an SNS topic with a confirmed subscription). Security Hub demands the
// exact filter text; here the filter must name the same events, whatever its spacing. awscloudtrail/latest/APIReference/
// API_Trail.html (CloudWatchLogsLogGroupArn), AmazonCloudWatchLogs/latest/APIReference/API_DescribeMetricFilters.html,
// AmazonCloudWatch/latest/APIReference/API_DescribeAlarms.html (ActionsEnabled, AlarmActions) and sns/latest/api/
// API_GetTopicAttributes.html (SubscriptionsConfirmed). An organization's trail belongs to another account, so its alarms are
// judged there. Alerts raised from CloudTrail by another tool (EventBridge, GuardDuty, a security information and event
// management system) are not seen.
export async function trailAlarms(aws: Aws, out: Out, acct: string, account: string, home: string): Promise<void> {
  const t = await aws.json(jsonReq("cloudtrail", home, "DescribeTrails", { includeShadowTrails: true }));
  if (!t.ok) return out.skipAll(WATCH, acct, `trails not readable: ${awsWhy(t.r)}`);
  const trails = arr(t.o.trailList).filter(isObj), owner = (x: Obj) => str(x.TrailARN)?.split(":")[4];
  const mine = trails.filter((x) => owner(x) === account);
  if (!mine.length && trails.length) return out.skipAll(WATCH, acct, "the trail belongs to another account of the organization; its alarms are judged there");
  const groups = new Set<string>(), short: string[] = [];
  let unread: string | undefined;
  for (const x of mine) {
    const name = JSON.stringify(x.Name ?? "?"), group = str(x.CloudWatchLogsLogGroupArn);
    if (!group) { short.push(`trail ${name} sends nothing to CloudWatch Logs`); continue; }
    if (x.IsMultiRegionTrail !== true) { short.push(`trail ${name} covers one region`); continue; }
    const all = await recordsEverything(aws, x, home);
    if (all === true) groups.add(group); else if ("unread" in all) unread ??= all.unread; else short.push(`trail ${name} ${all.why}`);
  }
  if (!groups.size) {
    if (unread) return out.skipAll(WATCH, acct, unread);
    return WATCH.forEach((c) => out.add(c, acct, "fail", `${mine.length ? short.slice(0, 5).join("; ") : "no CloudTrail trail"}; no alarm can watch ${WATCHED[c].what} without a multi-region trail that is logging every management event to CloudWatch Logs`));
  }
  const found: Record<string, string[]> = {}, near: Record<string, string[]> = {};
  const alarmsIn = new Map<string, Alarm[] | string>(), topics = new Map<string, Reach>();
  for (const g of groups) {
    const [, , , region, , , name] = g.split(":");
    const fs = await jsonList(aws, "logs", region, "DescribeMetricFilters", "metricFilters", { logGroupName: name }, { send: "nextToken" });
    if ("error" in fs) { unread ??= `metric filters of ${name} not readable: ${fs.error}`; continue; }
    if (!alarmsIn.has(region)) {
      const a = await queryList(aws, "monitoring", region, "DescribeAlarms", CW_V, "MetricAlarms", "member", { MaxRecords: "100" }, { send: "NextToken", get: "NextToken" });
      alarmsIn.set(region, "error" in a ? a.error : a.items.map((x) => ({ name: kidText(x, "AlarmName") ?? "?", metrics: metricsOf(x),
        actions: kidText(x, "ActionsEnabled") === "true" ? items(path(x, "AlarmActions")).map((k) => k.text) : [] })));
    }
    const alarms = alarmsIn.get(region)!;
    if (typeof alarms === "string") { unread ??= `alarms not readable: ${alarms}`; continue; }
    for (const c of WATCH) for (const f of objs(fs).filter((x) => WATCHED[c].matches(str(x.filterPattern) ?? ""))) {
      const metrics = arr(f.metricTransformations).filter(isObj).map((m) => `${str(m.metricNamespace)}|${str(m.metricName)}`);
      const mine = alarms.filter((a) => metrics.some((m) => a.metrics.has(m)));
      if (!mine.length) (near[c] ??= []).push(`filter ${JSON.stringify(f.filterName)} has no alarm`);
      for (const a of mine) {
        const reached = await reaches(aws, a.actions, topics);
        if (reached === true) (found[c] ??= []).push(a.name);
        else if (reached.startsWith("?")) unread ??= `alarm ${JSON.stringify(a.name)}: ${reached.slice(1)}`;
        else (near[c] ??= []).push(`alarm ${JSON.stringify(a.name)}: ${reached}`);
      }
    }
  }
  for (const c of WATCH) {
    if (found[c]?.length) out.add(c, acct, "pass", `alarm ${[...new Set(found[c])].slice(0, 5).map((n) => JSON.stringify(n)).join(", ")} watches ${WATCHED[c].what}`);
    else if (unread) out.skip(c, acct, unread);
    else out.add(c, acct, "fail", `${near[c]?.length ? near[c].slice(0, 5).join("; ") : `no metric filter on the trail's log group matches ${WATCHED[c].what}`}; a filter, an alarm and an action that reaches somebody required`);
  }
}

type Reach = true | string;

// The actions an alarm may take: AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html. A topic, an OpsItem or an
// incident response plan tells a person; stopping an instance or scaling a group does not; nobody can tell for a function.
/** True when an alarm's action reaches somebody, why not, or, starting with "?", why that could not be read. */
async function reaches(aws: Aws, actions: string[], topics: Map<string, Reach>): Promise<Reach> {
  let unknown: string | undefined, quiet: string | undefined;
  for (const a of actions) {
    if (/^arn:aws[a-z-]*:ssm:[^:]*:[^:]*:opsitem:/.test(a) || /^arn:aws[a-z-]*:ssm-incidents:/.test(a)) return true;
    if (/^arn:aws[a-z-]*:(lambda|aiops):/.test(a)) { unknown ??= "?its action runs a function, and whether that tells anybody cannot be read"; continue; }
    if (!/^arn:aws[a-z-]*:sns:/.test(a)) { quiet ??= "its action tells nobody"; continue; }
    if (!topics.has(a)) {
      const r = await aws.xml(queryReq("sns", a.split(":")[3], "GetTopicAttributes", SNS_V, { TopicArn: a }));
      if (r.ok) {
        const e = kids(deep(r.x, "Attributes"), "entry").find((x) => kidText(x, "key") === "SubscriptionsConfirmed");
        topics.set(a, Number(kidText(e, "value") ?? 0) > 0 ? true : "its topic has no confirmed subscription");
      } else topics.set(a, /^NotFound/.test(errorOf(r.r).code) ? "its topic no longer exists" : `?its topic is not readable: ${awsWhy(r.r)}`);
    }
    const t = topics.get(a)!;
    if (t === true) return true;
    if (t.startsWith("?")) unknown ??= t; else quiet ??= t;
  }
  return unknown ?? quiet ?? "no active action";
}

// awscloudtrail/latest/APIReference/API_GetTrailStatus.html (IsLogging), API_GetEventSelectors.html, API_EventSelector.html
// (ReadWriteType All, IncludeManagementEvents) and API_AdvancedFieldSelector.html (eventCategory Management; a readOnly
// field keeps one half of the events). A trail with no selector of its own records every management event.
async function recordsEverything(aws: Aws, t: Obj, home: string): Promise<true | { why: string } | { unread: string }> {
  const region = str(t.HomeRegion) ?? home, TrailName = str(t.TrailARN) ?? "";
  const s = await aws.json(jsonReq("cloudtrail", region, "GetTrailStatus", { Name: TrailName }));
  if (!s.ok) return { unread: `trail status not readable: ${awsWhy(s.r)}` };
  if (s.o.IsLogging !== true) return { why: "is not logging" };
  if (t.HasCustomEventSelectors !== true) return true;
  const e = await aws.json(jsonReq("cloudtrail", region, "GetEventSelectors", { TrailName }));
  if (!e.ok) return { unread: `event selectors not readable: ${awsWhy(e.r)}` };
  const basic = arr(e.o.EventSelectors).filter(isObj).some((x) => x.IncludeManagementEvents === true && (str(x.ReadWriteType) ?? "All") === "All");
  const advanced = arr(e.o.AdvancedEventSelectors).filter(isObj).some((x) => {
    const f = arr(x.FieldSelectors).filter(isObj);
    return f.some((y) => y.Field === "eventCategory" && arr(y.Equals).includes("Management")) && !f.some((y) => y.Field === "readOnly" || (y.Field === "eventSource" && (arr(y.Equals).length || arr(y.StartsWith).length)));
  });
  return basic || advanced ? true : { why: "does not record every management event" };
}
