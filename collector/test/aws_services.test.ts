// The AWS checks of 2026-12-14: the cases beyond one pass and one fail (aws.test.ts), several accounts, environments,
// and the ECS task role's credentials. Fixtures: fixtures/cloud/aws_services.ts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { aws } from "../src/sources/aws.ts";
import { ECS_CREDENTIALS_HOST, envCredentials, type AwsRequest, type AwsTransport } from "../src/sources/aws/api.ts";
import { AWS_CHECKS } from "../src/sources/aws/checks.ts";
import { tlsParameter } from "../src/sources/aws/databases.ts";
import { arnOf, environmentOf, parseEnvironments } from "../src/sources/aws/environments.ts";
import { WATCHED, isoHours, plaintextSecrets, rootUser, tokenMinutes } from "../src/sources/aws/services.ts";
import type { OptionValue, Result } from "../src/types.ts";
import { NOW, inDays } from "./helpers.ts";
import { ACCT, RDS_GOOD, fakeAws, json, jsonErr, rdsXml, xml, xmlErr, type Route } from "./fixtures/cloud/aws.ts";
import * as F from "./fixtures/cloud/aws_services.ts";

const run = (t: AwsTransport, opts: Record<string, OptionValue> = {}, warn: (s: string) => void = () => {}): Promise<Result[]> => aws.run({ opts, env: {}, clients: { aws: t }, now: NOW, warn });
const of = (rs: Result[], check: string) => rs.filter((r) => r.check === `aws.${check}`);
const one = async (check: string, over: Record<string, Route>, opts: Record<string, OptionValue> = {}) => of(await run(fakeAws(over), opts), check)[0];

test("identity center: the default session is one hour; a member account's refusal names the owner; the limit is an option", async () => {
  assert.deepEqual([isoHours("PT1H"), isoHours("PT1H30M"), isoHours("P1D"), isoHours("PT43200S"), isoHours("8"), isoHours("P"), isoHours("PT"), isoHours(undefined)], [1, 1.5, 24, 12, undefined, undefined, undefined, undefined]);
  assert.equal((await one("identity_center_session_length", { "sso DescribePermissionSet": F.permissionSet() })).result, "pass");
  assert.equal((await one("identity_center_session_length", { "sso DescribePermissionSet": F.permissionSet("eight") })).result, "skipped");
  assert.equal((await one("identity_center_session_length", { "sso DescribePermissionSet": F.permissionSet("PT12H") }, { "aws-session-max-hours": "12" })).result, "pass");
  const member = await one("identity_center_session_length", { "sso ListInstances": json({ Instances: [{ InstanceArn: F.IDC, OwnerAccountId: "999900001111", Status: "ACTIVE" }] }), "sso ListPermissionSets": jsonErr(400, "AccessDeniedException", "no") });
  assert.equal(member.result, "skipped");
  assert.match(member.detail, /belongs to account 999900001111/);
  const none = await one("identity_center_session_length", { "sso ListInstances": json({ Instances: [] }) });
  assert.match(none.detail, /no IAM Identity Center instance in us-east-1/);
});

test("cognito: a pool with a passwordless first factor is not judged for MFA; unset token values take Cognito's defaults", async () => {
  const otp = await one("cognito_mfa_required", { "cognito-idp DescribeUserPool": F.userPool({ MfaConfiguration: "OPTIONAL", Policies: { PasswordPolicy: { MinimumLength: 14 }, SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD", "EMAIL_OTP"] } } }) });
  assert.equal(otp.result, "skipped");
  assert.match(otp.detail, /EMAIL_OTP/);
  assert.deepEqual([tokenMinutes(undefined, undefined, "hours", 1), tokenMinutes(0, "days", "days", 30), tokenMinutes(5, "minutes", "hours", 1), tokenMinutes(2, undefined, "hours", 1)], [60, 43200, 5, 120]);
  const unset = await one("cognito_client_tokens", { "cognito-idp DescribeUserPoolClient": F.poolClient({ AccessTokenValidity: undefined, IdTokenValidity: undefined, RefreshTokenValidity: 0, TokenValidityUnits: undefined }) });
  assert.equal(unset.result, "pass", unset.detail);
  assert.equal((await one("cognito_client_tokens", { "cognito-idp DescribeUserPoolClient": F.poolClient({ EnableTokenRevocation: false }) })).result, "fail");
  assert.equal((await one("cognito_password_policy", { "cognito-idp DescribeUserPool": F.userPool({ Policies: { PasswordPolicy: { MinimumLength: 14, TemporaryPasswordValidityDays: 0 } } }) })).result, "pass", "0 is the default of 7 days");
});

test("a client secret, a RADIUS secret, an environment variable's value and a WorkSpaces user name never reach a result", async () => {
  const rs = await run(fakeAws({ "ecs DescribeTaskDefinition": F.taskDef({ environment: [{ name: "DB_PASSWORD", value: F.ENV_SECRET }] }) }));
  const text = JSON.stringify(rs);
  for (const v of [F.CLIENT_SECRET, F.RADIUS_SECRET, F.ENV_SECRET, "jane.doe", "svc.join"]) assert.ok(!text.includes(v), v);
  const r = of(rs, "ecs_no_plaintext_secrets")[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /app DB_PASSWORD/);
});

test("ecs: names that hold a secret, users that are root, Windows tasks, and a task run outside a service", async () => {
  const env = (name: string, value: unknown) => [{ name, value }];
  for (const n of ["AWS_SECRET_ACCESS_KEY", "DB_PASSWORD", "STRIPE_API_KEY", "GITHUB_ACCESS_TOKEN", "PRIVATE_KEY"]) assert.deepEqual(plaintextSecrets(env(n, "x1")), [n], n);
  for (const [n, v] of [["DB_PASSWORD", ""], ["DB_PASSWORD", "arn:aws:secretsmanager:x"], ["DB_PASSWORD_FILE", "/run/x"], ["TOKEN_EXPIRY", "60"], ["SECRET_NAME", "db"], ["PASSWORD", "/run/secrets/db"]] as const) assert.deepEqual(plaintextSecrets(env(n, v)), [], `${n}=${v}`);
  assert.deepEqual([undefined, "", "root", "0", "0:0", "root:root", "10001", "app", "rooty"].map(rootUser), [true, true, true, true, true, true, false, false, false]);
  const win = await run(fakeAws({ "ecs DescribeTaskDefinition": F.taskDef({ user: undefined }, { runtimePlatform: { operatingSystemFamily: "WINDOWS_SERVER_2022_CORE" } }) }));
  assert.equal(of(win, "ecs_non_root_user")[0].result, "skipped");
  assert.equal(of(win, "ecs_not_privileged")[0].result, "pass");
  const calls: AwsRequest[] = [];
  const lone = await run(fakeAws({ "ecs ListServices": json({ serviceArns: [] }), "ecs ListTasks": json({ taskArns: ["t1"] }), "ecs DescribeTasks": json({ tasks: [{ taskArn: "t1", taskDefinitionArn: F.TASKDEF }] }) }, calls));
  assert.equal(of(lone, "ecs_logging")[0].resource, F.TASKDEF);
  assert.match(of(lone, "ecs_no_public_ip")[0].detail, /no ECS service/);
  const refused = await run(fakeAws({ "ecs ListTasks": jsonErr(400, "AccessDeniedException") }));
  assert.ok(of(refused, "ecs_not_privileged").some((r) => r.result === "skipped" && /running tasks/.test(r.resource)), "a refused task list is said, not hidden");
  assert.equal((await one("ecs_host_isolation", { "ecs DescribeTaskDefinition": F.taskDef({}, { networkMode: "host" }) })).result, "fail");
});

test("load balancers: every rule counts, a network load balancer has no redirect to judge, an unknown TLS policy is skipped", async () => {
  const mixed = await one("elb_https_redirect", { "elasticloadbalancing DescribeRules": F.rules(F.REDIRECT, F.FORWARD) });
  assert.equal(mixed.result, "fail");
  assert.match(mixed.detail, /port 80/);
  assert.equal((await one("elb_https_redirect", { "elasticloadbalancing DescribeRules": F.rules("<member><Type>fixed-response</Type></member>") })).result, "pass");
  assert.equal((await one("elb_https_redirect", { "elasticloadbalancing DescribeRules": F.rules(F.REDIRECT.replace(">HTTPS<", ">#{protocol}<")) })).result, "fail", "a redirect that stays on HTTP is no redirect to HTTPS");
  assert.equal((await one("elb_https_redirect", { "elasticloadbalancing DescribeRules": xmlErr(403, "AccessDenied") })).result, "skipped");
  const nlb = await run(fakeAws({ "elasticloadbalancing DescribeLoadBalancers": F.lbs("network") }));
  assert.equal(of(nlb, "elb_tls_policy")[0].result, "pass");
  assert.ok(of(nlb, "elb_https_redirect").every((r) => r.result === "skipped") && of(nlb, "elb_access_logs").every((r) => r.result === "skipped"));
  const gw = await run(fakeAws({ "elasticloadbalancing DescribeLoadBalancers": F.lbs("gateway") }));
  assert.equal(of(gw, "elb_deletion_protection")[0].result, "pass");
  assert.equal(of(gw, "elb_tls_policy")[0].result, "skipped");
  assert.equal((await one("elb_tls_policy", { "elasticloadbalancing DescribeListeners": F.listeners("ELBSecurityPolicy-Tomorrow") })).result, "skipped");
  assert.equal((await one("elb_tls_policy", { "elasticloadbalancing DescribeSSLPolicies": xmlErr(403, "AccessDenied") })).result, "skipped");
  assert.equal((await one("elb_tls_policy", { "elasticloadbalancing DescribeListeners": F.reply("DescribeListeners", "<Listeners/>") })).result, "skipped");
  assert.match((await one("elb_https_redirect", { "elasticloadbalancing DescribeListeners": xmlErr(403, "AccessDenied") })).detail, /listeners not listable/);
});

test("route 53: private zones are left out, zones page with NextMarker, a country domain without a lock is for a person to check", async () => {
  const rs = await run(fakeAws());
  assert.deepEqual(of(rs, "route53_dnssec").map((r) => r.resource), ["arn:aws:route53:::hostedzone/Z1"]);
  const zone = (id: string, next = "") => xml(`<ListHostedZonesResponse><HostedZones><HostedZone><Id>/hostedzone/${id}</Id><Name>${id}.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></HostedZones>${next}</ListHostedZonesResponse>`);
  const paged = await run(fakeAws({ "route53 GET /2013-04-01/hostedzone": (r) => (r.query.marker ? zone("Z1") : zone("Z9", "<NextMarker>Z1</NextMarker>")) }));
  assert.deepEqual(of(paged, "route53_query_logging").map((r) => [r.resource.slice(-2), r.result]), [["Z9", "fail"], ["Z1", "pass"]]);
  assert.equal((await one("route53_domain_lock", { "route53domains ListDomains": F.domains({ DomainName: "example.io", AutoRenew: true, TransferLock: false }) })).result, "skipped");
  assert.equal((await one("route53_query_logging", { "route53 GET /2013-04-01/queryloggingconfig": xmlErr(403, "AccessDenied") })).result, "skipped");
});

test("cloudformation: never checked and checked long ago both fail; a nested stack is judged for drift only; a deleted one for nothing", async () => {
  assert.match((await one("cfn_no_drift", { "cloudformation DescribeStacks": F.stack(true, "NOT_CHECKED") })).detail, /last checked never/);
  assert.equal((await one("cfn_no_drift", { "cloudformation DescribeStacks": F.stack(true, "IN_SYNC", inDays(-120)) })).result, "fail");
  assert.equal((await one("cfn_no_drift", { "cloudformation DescribeStacks": F.stack(true, "IN_SYNC", inDays(-120)) }, { "aws-drift-max-days": "365" })).result, "pass");
  const nested = await run(fakeAws({ "cloudformation DescribeStacks": F.stack(false, "IN_SYNC", inDays(-1), "<ParentId>p</ParentId><RootId>r</RootId>") }));
  assert.equal(of(nested, "cfn_termination_protection")[0].result, "skipped");
  assert.equal(of(nested, "cfn_no_drift")[0].result, "pass");
});

test("workspaces: SAML with a password fallback is not enough; Identity Center and RADIUS are; an unreadable directory is skipped", async () => {
  const saml = (Status: string) => ({ "workspaces DescribeWorkspaceDirectories": F.wsDirectory({ SamlProperties: { Status } }), "ds DescribeDirectories": F.directory() });
  assert.equal((await one("workspaces_second_factor", saml("ENABLED"))).result, "pass");
  assert.equal((await one("workspaces_second_factor", saml("ENABLED_WITH_DIRECTORY_LOGIN_FALLBACK"))).result, "fail");
  assert.equal((await one("workspaces_second_factor", { "workspaces DescribeWorkspaceDirectories": F.wsDirectory({ DirectoryType: "AWS_IAM_IDENTITY_CENTER" }), "ds DescribeDirectories": F.directory() })).result, "pass");
  assert.equal((await one("workspaces_second_factor", { "ds DescribeDirectories": F.directory("Failed") })).result, "fail");
  assert.equal((await one("workspaces_second_factor", { "ds DescribeDirectories": jsonErr(400, "AccessDeniedException") })).result, "skipped");
  const gone = await run(fakeAws({ "workspaces DescribeWorkspaceDirectories": F.wsDirectory({ State: "DEREGISTERED" }), "workspaces DescribeWorkspaces": json({ Workspaces: [{ WorkspaceId: "w", State: "TERMINATED" }] }) }));
  assert.ok([..."workspaces_encrypted workspaces_ip_restricted".split(" ")].every((c) => of(gone, c)[0].result === "skipped"));
});

test("rds: a password RDS manages passes without IAM; replicas, clusters, other engines and engine defaults", async () => {
  const db = (from: string, to: string) => ({ "rds DescribeDBInstances": rdsXml(true, false, 7, RDS_GOOD.replace(from, to)) });
  const noIam = "<IAMDatabaseAuthenticationEnabled>false</IAMDatabaseAuthenticationEnabled>", iam = "<IAMDatabaseAuthenticationEnabled>true</IAMDatabaseAuthenticationEnabled>";
  assert.equal((await one("rds_password_managed", db(iam, `${noIam}<MasterUserSecret><SecretArn>a</SecretArn><SecretStatus>active</SecretStatus></MasterUserSecret>`))).result, "pass");
  assert.equal((await one("rds_password_managed", db(iam, `${noIam}<MasterUserSecret><SecretStatus>impaired</SecretStatus></MasterUserSecret>`))).result, "fail");
  assert.equal((await one("rds_password_managed", db(iam, `${noIam}<ReadReplicaSourceDBInstanceIdentifier>db0</ReadReplicaSourceDBInstanceIdentifier>`))).result, "skipped");
  const pg = (v: string) => ({ ...db("<Engine>mysql</Engine><EngineVersion>8.4.6</EngineVersion>", `<Engine>postgres</Engine><EngineVersion>${v}</EngineVersion>`), "rds DescribeDBParameters": F.parameter("rds.force_ssl") });
  assert.equal((await one("rds_tls_required", pg("14.9"))).result, "fail", "off by default up to 14");
  assert.equal((await one("rds_tls_required", pg("17.2"))).result, "pass", "on by default from 15");
  assert.equal((await one("rds_tls_required", { "rds DescribeDBParameters": xmlErr(403, "AccessDenied") })).result, "skipped");
  assert.deepEqual([tlsParameter("oracle-ee"), tlsParameter("aurora-postgresql")?.name, tlsParameter("aurora-mysql")?.name, tlsParameter("sqlserver-se")?.name], [undefined, "rds.force_ssl", "require_secure_transport", "rds.force_ssl"]);
  const docdb = await run(fakeAws(db("<Engine>mysql</Engine>", "<Engine>docdb</Engine>")));
  assert.equal(of(docdb, "rds_minor_upgrades")[0].result, "skipped");
  const cluster = F.reply("DescribeDBClusters", `<DBClusters><DBCluster><DBClusterIdentifier>c1</DBClusterIdentifier><DBClusterArn>arn:aws:rds:us-east-1:${ACCT}:cluster:c1</DBClusterArn><Engine>aurora-mysql</Engine><EngineVersion>8.0.mysql_aurora.3.08</EngineVersion><DeletionProtection>false</DeletionProtection><IAMDatabaseAuthenticationEnabled>true</IAMDatabaseAuthenticationEnabled><DBClusterParameterGroup>pg</DBClusterParameterGroup></DBCluster></DBClusters>`);
  const aurora = await run(fakeAws({ ...db("<Engine>mysql</Engine>", "<Engine>aurora-mysql</Engine><DBClusterIdentifier>c1</DBClusterIdentifier>"), "rds DescribeDBClusters": cluster,
    "rds DescribeDBClusterParameters": F.reply("DescribeDBClusterParameters", "<Parameters><Parameter><ParameterName>require_secure_transport</ParameterName><ParameterValue>ON</ParameterValue></Parameter></Parameters>") }));
  assert.deepEqual(of(aurora, "rds_deletion_protection").map((r) => [r.resource.split(":").slice(-2).join(":"), r.result]), [["cluster:c1", "fail"]]);
  assert.equal(of(aurora, "rds_tls_required")[0].result, "pass");
  assert.equal(of(aurora, "rds_multi_az")[0].result, "skipped");
});

test("trail alarms: the wording of a filter may differ, its events may not; metric math counts; another account's trail is judged there", async () => {
  const m = WATCHED;
  assert.ok(m.alarm_root_use.matches('{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent" }'));
  assert.ok(!m.alarm_root_use.matches('{ $.userIdentity.type = "Root" && $.eventName = "ConsoleLogin" }'), "sign-ins alone are not every use");
  assert.ok(!m.alarm_iam_changes.matches("{($.eventName=DeleteGroupPolicy)||($.eventName=CreatePolicyVersion)}"));
  assert.ok(!m.alarm_signin_failures.matches('{ $.eventName = "ConsoleLogin" }'));
  assert.equal((await one("alarm_root_use", { "monitoring DescribeAlarms": F.alarms(undefined, { math: true }) })).result, "pass");
  const trail = (o: Record<string, unknown>) => ({ "cloudtrail DescribeTrails": json({ trailList: [{ Name: "org", TrailARN: `arn:aws:cloudtrail:us-east-1:${ACCT}:trail/org`, HomeRegion: "us-east-1", IsMultiRegionTrail: true, ...o }] }) });
  assert.match((await one("alarm_root_use", trail({}))).detail, /sends nothing to CloudWatch Logs/);
  const orgs = await one("alarm_root_use", trail({ TrailARN: "arn:aws:cloudtrail:us-east-1:999900001111:trail/org" }));
  assert.equal(orgs.result, "skipped");
  assert.match((await one("alarm_root_use", { "logs DescribeMetricFilters": F.metricFilters({ Other: "{ $.eventName = X }" }) })).detail, /no metric filter/);
  assert.equal((await one("alarm_root_use", { "logs DescribeMetricFilters": jsonErr(400, "AccessDeniedException") })).result, "skipped");
  assert.equal((await one("alarm_root_use", { "monitoring DescribeAlarms": xmlErr(403, "AccessDenied") })).result, "skipped");
  assert.match((await one("alarm_signin_failures", { "sns GetTopicAttributes": F.topic(0) })).detail, /no confirmed subscription/);
});

// ── Environments ────────────────────────────────────────────────────────────────────────────────

test("environments: words, options and resource names", () => {
  assert.deepEqual(["Production", "prod", "UAT", "pre-prod", "preproduction", "dev", "load-test", "pentest", "blue", "", undefined].map(environmentOf),
    ["production", "production", "staging", "staging", "staging", "test", "test", "test", "other", undefined, undefined]);
  const p = parseEnvironments(["111122223333=production", " 444455556666 = qa ", "12=prod", "nope"]);
  assert.deepEqual([[...p.accounts], p.bad], [[["111122223333", "production"], ["444455556666", "test"]], ["12=prod", "nope"]]);
  assert.match(aws.validate!({ "aws-environments": ["prod"] })!, /12-digit account id/);
  assert.match(aws.validate!({ "aws-org-role": "arn:aws:iam::1:role/x" })!, /without its ARN/);
  assert.equal(aws.validate!({ "aws-environments": ["111122223333=prod"], "aws-org-role": "sagentix-collector-readonly" }), undefined);
  assert.deepEqual(["vpc us-east-1/vpc-1", "rds instance us-east-1/db1", "s3 bucket logs", "security group us-east-1/sg-1", "kms key arn:aws:kms:us-east-1:1:key/k", "aws account 1"].map((r) => arnOf(r, "1")),
    ["arn:aws:ec2:us-east-1:1:vpc/vpc-1", "arn:aws:rds:us-east-1:1:db:db1", "arn:aws:s3:::logs", "arn:aws:ec2:us-east-1:1:security-group/sg-1", "arn:aws:kms:us-east-1:1:key/k", "aws account 1"]);
});

test("each result carries its resource's environment, else its account's; nothing named gives none", async () => {
  const rs = await run(fakeAws(), { "aws-environments": [`${ACCT}=staging`] });
  assert.equal(of(rs, "rds_encrypted")[0].environment, "production", "the database's own tag wins");
  assert.equal(of(rs, "root_mfa")[0].environment, "staging");
  const client = of(await run(fakeAws({ "tagging GetResources": F.tagged({ [F.POOL]: "test" }) }), { "aws-environments": [`${ACCT}=production`] }), "cognito_client_tokens")[0];
  assert.equal(client.environment, "test", "an app client takes its pool's environment");
  const bare = await run(fakeAws({ "tagging GetResources": F.tagged({}) }));
  assert.ok(bare.every((r) => !("environment" in r)));
  assert.equal(of(bare, "prod_own_account")[0].result, "skipped");
  const denied = await one("prod_own_account", { "tagging GetResources": jsonErr(400, "AccessDeniedException", "tag:GetResources") });
  assert.match(denied.detail, /resource tags not readable/);
  const calls: AwsRequest[] = [];
  await run(fakeAws({}, calls), { "aws-environment-tag": "stage" });
  assert.deepEqual(JSON.parse(calls.find((c) => c.action === "GetResources")!.body).TagFilters, [{ Key: "stage" }]);
});

test("a second Availability Zone is asked of production, and of an account nobody named, not of a test database", async () => {
  const single = { "rds DescribeDBInstances": rdsXml(true, false, 7, RDS_GOOD.replace("<MultiAZ>true", "<MultiAZ>false")) };
  assert.equal((await one("rds_multi_az", { ...single, "tagging GetResources": F.tagged({ [`arn:aws:rds:us-east-1:${ACCT}:db:db1`]: "dev" }) })).result, "skipped");
  const unnamed = await one("rds_multi_az", { ...single, "tagging GetResources": F.tagged({}) });
  assert.equal(unnamed.result, "fail");
  assert.match(unnamed.detail, /--aws-environments/);
});

test("production data: a snapshot shared with a test account fails, with an unnamed one is skipped, with production passes", async () => {
  const share = (to: string[], envs: string[]) => one("prod_snapshots_stay", { "rds DescribeDBSnapshotAttributes": F.restorableBy(...to) }, { "aws-environments": [`${ACCT}=production`, ...envs] });
  const bad = await share(["444455556666"], ["444455556666=test"]);
  assert.equal(bad.result, "fail");
  assert.match(bad.detail, /s1 to 444455556666 \(test\)/);
  const unknown = await share(["444455556666"], []);
  assert.equal(unknown.result, "skipped");
  assert.match(unknown.detail, /444455556666/);
  assert.equal((await share(["444455556666"], ["444455556666=production"])).result, "pass");
  assert.match((await one("prod_snapshots_stay", { "rds DescribeDBSnapshots": F.snapshots() })).detail, /no manual snapshot/);
  const many = Array.from({ length: 201 }, (_, i) => `s${i}`);
  const long = await one("prod_snapshots_stay", { "rds DescribeDBSnapshots": F.snapshots(...many) });
  assert.equal(long.result, "skipped", "an unfinished read is never a pass");
  assert.match(long.detail, /200 of 201/);
});

test("production in its own account: a mix fails either way round; separate accounts pass", async () => {
  const own = (tags: Record<string, string>, envs: string[]) => one("prod_own_account", { "tagging GetResources": F.tagged(tags) }, { "aws-environments": envs });
  assert.equal((await own({ a: "staging" }, [`${ACCT}=production`])).result, "fail");
  assert.equal((await own({ a: "prod" }, [`${ACCT}=test`])).result, "fail");
  assert.equal((await own({}, [`${ACCT}=production`, "444455556666=test"])).result, "pass");
  assert.equal((await own({}, [`${ACCT}=production`])).result, "skipped", "naming one account shows no separation");
});

// ── Several accounts ────────────────────────────────────────────────────────────────────────────

const stsCreds = (id: string) => xml(`<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>AKIA${id}</AccessKeyId><SecretAccessKey>secret-of-${id}</SecretAccessKey><SessionToken>token-of-${id}</SessionToken></Credentials></AssumeRoleResult></AssumeRoleResponse>`);
function organization(over: Record<string, Route> = {}) {
  const calls: AwsRequest[] = [], assumed: string[] = [];
  const t = fakeAws({
    "organizations ListAccounts": (r) => (JSON.parse(r.body).NextToken ? json({ Accounts: [{ Id: "222233334444", Email: "x@example.com", Name: "Test", State: "ACTIVE" }] })
      : json({ NextToken: "n2", Accounts: [{ Id: ACCT, State: "ACTIVE", Name: "Zeta Holding" }, { Id: "999900001111", State: "SUSPENDED" }, { Id: "555566667777", Status: "ACTIVE" }] })),
    "organizations ListTagsForResource": (r) => json({ Tags: JSON.parse(r.body).ResourceId === "222233334444" ? [{ Key: "environment", Value: "Test" }] : [] }),
    "sts AssumeRole": (r) => { const id = r.query.RoleArn.split(":")[4]; assumed.push(`${r.query.RoleArn} ${r.query.ExternalId ?? ""}`.trim()); return id === "555566667777" ? xmlErr(403, "AccessDenied") : stsCreds(id); },
    ...over,
  }, calls);
  t.as = (c) => ({ ...fakeAws({ "iam GetAccountSummary": xmlErr(403, "AccessDenied", `denied ${c.secretAccessKey}`) }, calls), as: t.as });
  return { t, calls, assumed };
}

test("--aws-org-role reads every active account through its role, and one refusal does not stop the others", async () => {
  const { t, assumed } = organization();
  const warned: string[] = [];
  const rs = await run(t, { "aws-org-role": "sagentix-collector-readonly", "aws-external-id": "ext-1", "aws-environments": [`${ACCT}=production`] }, (s) => warned.push(s));
  assert.deepEqual(assumed.sort(), ["arn:aws:iam::222233334444:role/sagentix-collector-readonly ext-1", "arn:aws:iam::555566667777:role/sagentix-collector-readonly ext-1"], "no role is assumed in the credentials' own account, nor in a suspended one");
  assert.match(warned.join(), /1 account\(s\) of the organization are not active/);
  const mfa = of(rs, "root_mfa");
  assert.deepEqual(mfa.map((r) => [r.resource.slice(-12), r.result, r.environment]), [[ACCT, "pass", "production"], ["222233334444", "skipped", "test"], ["555566667777", "skipped", undefined]]);
  assert.match(mfa[2].detail, /AssumeRole .* failed: HTTP 403/);
  assert.ok(!JSON.stringify(rs).includes("secret-of-222233334444"), "each account's session is scrubbed");
  assert.ok(!/x@example\.com|Zeta Holding/.test(JSON.stringify(rs)), "no account name or e-mail address");
  for (const c of AWS_CHECKS) assert.ok(of(rs, c).some((r) => r.resource.includes("555566667777")), c);
});

test("--aws-org-role without the right to list accounts says where to run it", async () => {
  const { t } = organization({ "organizations ListAccounts": jsonErr(400, "AccessDeniedException", "no") });
  const rs = await run(t, { "aws-org-role": "r" });
  assert.equal(rs.length, AWS_CHECKS.length);
  assert.ok(rs.every((r) => r.result === "skipped" && /management account or a delegated administrator/.test(r.detail)));
  assert.match(aws.describe({ "aws-org-role": "r" }), /AWS Organization's accounts through role r/);
});

// ── The ECS task role ───────────────────────────────────────────────────────────────────────────

test("credentials come from the ECS task role, from the fixed address only", async () => {
  const seen: string[] = [];
  const answer = (body: string, status = 200) => (async (u: string) => { seen.push(u); return new Response(body, { status }); }) as unknown as typeof fetch;
  const env = { AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/1234-abcd" };
  assert.deepEqual(await envCredentials(env, "us-east-1", answer(JSON.stringify({ AccessKeyId: "ASIA1", SecretAccessKey: "s", Token: "t", Expiration: "2026-12-15T00:00:00Z" }))), { accessKeyId: "ASIA1", secretAccessKey: "s", sessionToken: "t" });
  assert.deepEqual(seen, [`${ECS_CREDENTIALS_HOST}/v2/credentials/1234-abcd`]);
  for (const bad of ["@evil.example/x", "//evil.example", "http://evil.example/", "/x?y=1"]) {
    const r = await envCredentials({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: bad }, "us-east-1", answer("{}"));
    if (bad.startsWith("//")) assert.ok(seen.at(-1)!.startsWith(`${ECS_CREDENTIALS_HOST}/`), "still the fixed host"); else assert.match((r as { error: string }).error, /not a path/, bad);
  }
  assert.match(((await envCredentials(env, "us-east-1", answer("no", 500))) as { error: string }).error, /HTTP 500/);
  assert.match(((await envCredentials(env, "us-east-1", (async () => { throw new TypeError("x"); }) as unknown as typeof fetch)) as { error: string }).error, /did not answer/);
  const key = await envCredentials({ ...env, AWS_ACCESS_KEY_ID: "A", AWS_SECRET_ACCESS_KEY: "B" }, "us-east-1", answer("{}"));
  assert.equal((key as { accessKeyId: string }).accessKeyId, "A", "a key given by name comes first");
});

// ── Found by review, 2026-12-14: each of these once passed, or failed for the wrong reason ──────────

test("load balancers: a refused rule list and a refused TLS policy are each said for their own check", async () => {
  const L = (p: string, port: number, extra = "") => `<member><ListenerArn>l/${port}</ListenerArn><Protocol>${p}</Protocol><Port>${port}</Port>${extra}</member>`;
  const good = "<SslPolicy>ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09</SslPolicy>";
  const both = await run(fakeAws({ "elasticloadbalancing DescribeListeners": F.reply("DescribeListeners", `<Listeners>${L("HTTPS", 443, good)}${L("HTTP", 80)}</Listeners>`),
    "elasticloadbalancing DescribeSSLPolicies": xmlErr(403, "AccessDenied"), "elasticloadbalancing DescribeRules": xmlErr(403, "AccessDenied") }));
  assert.deepEqual([of(both, "elb_https_redirect")[0].result, of(both, "elb_tls_policy")[0].result], ["skipped", "skipped"]);
  const half = await one("elb_tls_policy", { "elasticloadbalancing DescribeListeners": F.reply("DescribeListeners", `<Listeners>${L("HTTPS", 443, good)}${L("HTTPS", 8443, "<SslPolicy>New</SslPolicy>")}</Listeners>`) });
  assert.equal(half.result, "skipped", "one listener whose policy is unknown keeps the load balancer from passing");
});

test("production account: unreadable tags never pass; every spelling of the tag is asked for; an unknown word is not a mix", async () => {
  const envs = { "aws-environments": [`${ACCT}=production`, "444455556666=staging"] };
  assert.equal((await one("prod_own_account", { "tagging GetResources": jsonErr(400, "AccessDeniedException") }, envs)).result, "skipped");
  const lower = (r: AwsRequest) => (JSON.parse(r.body).TagFilters[0].Key === "environment" ? json({ ResourceTagMappingList: [{ ResourceARN: "a", Tags: [{ Key: "environment", Value: "staging" }] }] }) : F.tagged({}));
  assert.equal((await one("prod_own_account", { "tagging GetResources": lower }, envs)).result, "fail");
  assert.equal((await one("prod_own_account", { "tagging GetResources": F.tagged({ a: "prod-ca" }) }, envs)).result, "skipped");
  const single = { "rds DescribeDBInstances": rdsXml(true, false, 7, RDS_GOOD.replace("<MultiAZ>true", "<MultiAZ>false")), "tagging GetResources": F.tagged({ [`arn:aws:rds:us-east-1:${ACCT}:db:db1`]: "prod-ca" }) };
  assert.equal((await one("rds_multi_az", single)).result, "fail", "a word nobody knows does not excuse a missing standby");
  const backup = await one("prod_snapshots_stay", { "rds DescribeDBSnapshotAttributes": F.restorableBy("444455556666") }, { "aws-environments": [`${ACCT}=production`, "444455556666=backup"] });
  assert.equal(backup.result, "skipped");
});

test("alarms: a deleted topic, an action that tells nobody, and a trail that does not record everything never pass", async () => {
  const act = (arn: string) => ({ "monitoring DescribeAlarms": { ...F.alarms(), body: F.alarms().body.replaceAll(F.TOPIC, arn) } });
  assert.match((await one("alarm_root_use", { "sns GetTopicAttributes": xmlErr(404, "NotFound") })).detail, /no longer exists/);
  assert.equal((await one("alarm_root_use", { "sns GetTopicAttributes": xmlErr(403, "AuthorizationError") })).result, "skipped");
  assert.equal((await one("alarm_root_use", act("arn:aws:automate:us-east-1:ec2:stop"))).result, "fail");
  assert.equal((await one("alarm_root_use", act("arn:aws:lambda:us-east-1:1:function:f"))).result, "skipped");
  assert.equal((await one("alarm_root_use", act("arn:aws:ssm:us-east-1:1:opsitem:1"))).result, "pass");
  const trail = (o: Record<string, unknown>, more: Record<string, Route> = {}) => one("alarm_root_use", { "cloudtrail DescribeTrails": json({ trailList: [{ Name: "t", TrailARN: `arn:aws:cloudtrail:us-east-1:${ACCT}:trail/t`, HomeRegion: "us-east-1", IsMultiRegionTrail: true,
    CloudWatchLogsLogGroupArn: `arn:aws:logs:us-east-1:${ACCT}:log-group:trail:*`, ...o }] }), ...more });
  assert.equal((await trail({})).result, "pass");
  assert.match((await trail({ IsMultiRegionTrail: false })).detail, /covers one region/);
  assert.match((await trail({}, { "cloudtrail GetTrailStatus": json({ IsLogging: false }) })).detail, /is not logging/);
  assert.equal((await trail({}, { "cloudtrail GetTrailStatus": jsonErr(400, "AccessDeniedException") })).result, "skipped");
  const sel = (o: Record<string, unknown>) => trail({ HasCustomEventSelectors: true }, { "cloudtrail GetEventSelectors": json(o) });
  const adv = (...f: unknown[]) => ({ AdvancedEventSelectors: [{ FieldSelectors: [{ Field: "eventCategory", Equals: ["Management"] }, ...f] }] });
  assert.equal((await sel({ EventSelectors: [{ ReadWriteType: "WriteOnly", IncludeManagementEvents: true }] })).result, "fail");
  assert.equal((await sel({ EventSelectors: [{ ReadWriteType: "All", IncludeManagementEvents: true }] })).result, "pass");
  assert.equal((await sel(adv({ Field: "readOnly", Equals: ["false"] }))).result, "fail");
  assert.equal((await sel(adv({ Field: "eventSource", NotEquals: ["kms.amazonaws.com"] }))).result, "pass");
  assert.equal((await trail({ HasCustomEventSelectors: true }, { "cloudtrail GetEventSelectors": jsonErr(400, "AccessDeniedException") })).result, "skipped");
  assert.ok(!WATCHED.alarm_root_use.matches('{ $.userIdentity.type = "Root" && $.sourceIPAddress = "203.0.113.9" }'));
  const flat = `{ ${F.PATTERNS.IamChanges.match(/eventName=(\w+)/g)!.map((x) => `$.${x.replace("=", " = ")}`).join(" || ")} }`;
  assert.ok(WATCHED.alarm_iam_changes.matches(flat), "no parentheses round each event");
});

test("rds tls: a group that waits for a reboot is not in force; defaults follow the engine; an undocumented default is skipped", async () => {
  const db = (engine: string, v: string, extra = "") => ({ "rds DescribeDBInstances": rdsXml(true, false, 7, RDS_GOOD.replace("<Engine>mysql</Engine><EngineVersion>8.4.6</EngineVersion>", `<Engine>${engine}</Engine><EngineVersion>${v}</EngineVersion>`).replace("</DBParameterGroupName>", `</DBParameterGroupName>${extra}`)) });
  const waiting = await one("rds_tls_required", db("mysql", "8.4.6", "<ParameterApplyStatus>pending-reboot</ParameterApplyStatus>"));
  assert.equal(waiting.result, "fail");
  assert.match(waiting.detail, /pending-reboot/);
  const unset = async (engine: string, v: string, name = "require_secure_transport") => (await one("rds_tls_required", { ...db(engine, v), "rds DescribeDBParameters": F.parameter(name) })).result;
  assert.deepEqual([await unset("mariadb", "11.4.5"), await unset("mariadb", "11.8.2"), await unset("mysql", "9.7.0"), await unset("sqlserver-se", "16.00.4", "rds.force_ssl")], ["fail", "pass", "pass", "fail"]);
  assert.deepEqual([tlsParameter("aurora-mysql")?.onFrom, tlsParameter("aurora-postgresql")?.onFrom], [8.4, undefined]);
  const refused = await run(fakeAws({ "rds DescribeDBClusters": xmlErr(403, "AccessDenied") }));
  for (const c of ["rds_deletion_protection", "rds_password_managed", "rds_tls_required"]) assert.ok(of(refused, c).some((r) => r.result === "skipped" && /clusters/.test(r.resource)), c);
});

test("ecs: a refused DescribeTasks is said for every check; a task set's public address counts; an AWS key that starts with / is still a key", async () => {
  const rs = await run(fakeAws({ "ecs ListTasks": json({ taskArns: ["t"] }), "ecs DescribeTasks": jsonErr(400, "AccessDeniedException") }));
  for (const c of ["ecs_not_privileged", "ecs_non_root_user", "ecs_logging"]) assert.ok(of(rs, c).some((r) => r.result === "skipped" && /running tasks/.test(r.resource)), c);
  const svc = json({ services: [{ serviceArn: "s", taskSets: [{ taskDefinition: F.TASKDEF, networkConfiguration: { awsvpcConfiguration: { assignPublicIp: "ENABLED" } } }] }] });
  assert.equal((await one("ecs_no_public_ip", { "ecs DescribeServices": svc })).result, "fail");
  assert.deepEqual(plaintextSecrets([{ name: "AWS_SECRET_ACCESS_KEY", value: "/bPxRfiCYEXAMPLE/KEY" }, { name: "API_KEY", value: "/Zk3x9" }, { name: "DB_PASSWORD", value: "/run/secrets/db" }]), ["AWS_SECRET_ACCESS_KEY", "API_KEY"]);
});

test("cognito: a pool with passkeys beside passwords can require MFA, so it is judged", async () => {
  const r = await one("cognito_mfa_required", { "cognito-idp DescribeUserPool": F.userPool({ MfaConfiguration: "OFF", Policies: { PasswordPolicy: { MinimumLength: 14 }, SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD", "WEB_AUTHN"] } } }) });
  assert.equal(r.result, "fail");
});

test("two accounts with a database of the same name keep both results", async () => {
  const { t } = organization();
  const as = t.as!; t.as = (c) => { const x = as(c); const send = x.send.bind(x); return { ...x, send: async (r) => (r.action === "DescribeDBInstances" ? rdsXml(false, true, 0) : send(r)) }; };
  const enc = of(await run(t, { "aws-org-role": "r" }), "rds_encrypted").filter((r) => r.result !== "skipped");
  assert.deepEqual(enc.map((r) => [r.resource, r.result]), [["rds instance us-east-1/db1", "pass"], ["rds instance us-east-1/db1 (account 222233334444)", "fail"]]);
});
