// AWS checks for one account, over the regions given. Every call is a read (see api.ts).
//
// Calls, and the IAM action each needs (all in the SecurityAudit managed policy):
//   sts   GetCallerIdentity                                   none
//   iam   GetAccountSummary                                   iam:GetAccountSummary
//   iam   GenerateCredentialReport, GetCredentialReport       iam:GenerateCredentialReport, iam:GetCredentialReport
//   iam   ListUsers                                           iam:ListUsers
//   iam   GetAccountPasswordPolicy                            iam:GetAccountPasswordPolicy
//   cloudtrail DescribeTrails, GetTrailStatus                 cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus
//   guardduty  GET /detector, GET /detector/{id}              guardduty:ListDetectors, guardduty:GetDetector
//   securityhub GET /accounts (DescribeHub, Security Hub CSPM) securityhub:DescribeHub
//   securityhub GET /hubv2 (DescribeSecurityHubV2, AWS Security Hub) securityhub:DescribeSecurityHubV2
//   config DescribeConfigurationRecorderStatus                config:DescribeConfigurationRecorderStatus
//   s3control GET /v20180820/configuration/publicAccessBlock  s3:GetAccountPublicAccessBlock
//   s3    ListBuckets, GetBucketEncryption                    s3:ListAllMyBuckets, s3:GetEncryptionConfiguration
//   s3    GetPublicAccessBlock, GetBucketPolicyStatus,        s3:GetBucketPublicAccessBlock, s3:GetBucketPolicyStatus,
//         GetBucketAcl                                        s3:GetBucketAcl (SecurityAudit grants s3:GetBucket*)
//   s3    GetObjectLockConfiguration, GetBucketVersioning     s3:GetBucketObjectLockConfiguration, s3:GetBucketVersioning (P13)
//   ec2   GetEbsEncryptionByDefault, DescribeSecurityGroups,  ec2:GetEbsEncryptionByDefault, ec2:DescribeSecurityGroups,
//         DescribeVpcs, DescribeFlowLogs, DescribeInstances   ec2:DescribeVpcs, ec2:DescribeFlowLogs, ec2:DescribeInstances
//   ssm   ListResourceComplianceSummaries                     ssm:ListResourceComplianceSummaries
//   rds   DescribeDBInstances                                 rds:DescribeDBInstances
//   kms   ListKeys, DescribeKey, GetKeyRotationStatus         kms:ListKeys, kms:DescribeKey, kms:GetKeyRotationStatus
//   backup GET /backup/plans/ (ListBackupPlans)               backup:ListBackupPlans
//   backup GET /backup-jobs/ (ListBackupJobs)                 backup:ListBackupJobs
//   backup GET /restore-jobs/ (ListRestoreJobs)               backup:ListRestoreJobs
//   access-analyzer GET /analyzer (ListAnalyzers)             access-analyzer:ListAnalyzers
// The checks added on 2026-12-14 are in services.ts and databases.ts, each file with its own list of calls.
// aws.accounts (2026-12-17) is in accounts.ts: it reuses the credential report and adds the Identity Center reads it lists.

import type { Result } from "../../types.ts";
import { ADMIN_PORTS, Results, ageDays, arr, isObj, j, rangeHits, str } from "../shared-cloud.ts";
import { Aws, awsWhy, errorOf, jsonReq, queryReq, restReq, type AwsRequest } from "./api.ts";
import { iamAccounts, type ListCtx } from "./accounts.ts";
import { RDS_MORE, productionAccount, productionSnapshots, rdsMore } from "./databases.ts";
import { DEFAULT_ENVIRONMENT_TAG, Environments, taggedResources } from "./environments.ts";
import { DEFAULT_DRIFT_MAX_DAYS, DEFAULT_SESSION_MAX_HOURS, cloudFormation, cognito, ecs, identityCenter, loadBalancers, route53, trailAlarms, workSpaces } from "./services.ts";
import { deep, deepText, items, kidText, kids, path, type XNode } from "./xml.ts";

export const AWS_CHECKS = [
  "root_mfa", "root_no_access_keys", "iam_users_mfa", "access_keys_rotated", "password_policy",
  "cloudtrail_multi_region", "cloudtrail_kms_encrypted", "guardduty_enabled", "securityhub_enabled",
  "config_recorder_on", "s3_account_public_access_block", "s3_bucket_encryption", "ebs_encryption_default",
  "rds_encrypted", "rds_not_public", "rds_automated_backups", "sg_no_open_admin_ports", "kms_rotation",
  "backup_plans_exist", "vpc_flow_logs", "access_analyzer_enabled",
  "iam_users_inactive", "s3_bucket_not_public", "guardduty_malware_protection", "ssm_patch_compliance",
  "backup_jobs_succeeded", "restore_tested", "s3_object_lock_in_use",
  // 2026-12-14 (services.ts, databases.ts)
  "identity_center_session_length",
  "cognito_mfa_required", "cognito_password_policy", "cognito_threat_protection", "cognito_deletion_protection", "cognito_client_tokens",
  "ecs_not_privileged", "ecs_non_root_user", "ecs_readonly_root_fs", "ecs_host_isolation", "ecs_no_plaintext_secrets", "ecs_logging", "ecs_no_public_ip",
  "elb_https_redirect", "elb_tls_policy", "elb_access_logs", "elb_deletion_protection",
  "route53_dnssec", "route53_query_logging", "route53_domain_lock", "route53_domain_renewal",
  "cfn_termination_protection", "cfn_no_drift",
  "workspaces_encrypted", "workspaces_ip_restricted", "workspaces_second_factor", "workspaces_maintenance",
  "rds_deletion_protection", "rds_minor_upgrades", "rds_password_managed", "rds_tls_required", "rds_multi_az",
  "alarm_root_use", "alarm_iam_changes", "alarm_signin_failures",
  "prod_own_account", "prod_snapshots_stay",
  // 2026-12-17 (accounts.ts): the account lists for the access review
  "accounts",
] as const;
export type AwsCheck = (typeof AWS_CHECKS)[number];

export const DEFAULT_KEY_MAX_AGE_DAYS = 90;
/** As entra.ts staleDays: 90 days without a sign-in or a key use. */
export const DEFAULT_INACTIVE_DAYS = 90;
export const MIN_PASSWORD_LENGTH = 14;

/** Days of AWS Backup jobs read: a week of daily jobs. */
export const DEFAULT_BACKUP_WINDOW_DAYS = 7;
/** A restore test is expected at least once a year (NIST SP 800-53 Rev. 5 CP-4 and CP-9(1) leave the frequency to the organization). */
export const DEFAULT_RESTORE_TEST_DAYS = 365;

export interface AwsOptions { regions: string[]; keyMaxAgeDays: number; inactiveDays: number; now: Date; backupWindowDays: number; restoreTestDays: number;
  /** 2026-12-14: what the account and the others are used for, the tag that says it, and two limits. */
  environments?: Environments; environmentTag?: string; sessionMaxHours?: number; driftMaxDays?: number;
  /** 2026-12-17: the run's options and time, for aws.accounts (--no-account-lists); no lists without it. */
  listCtx?: ListCtx; identityStoresSeen?: Set<string>; orgRun?: boolean }

/** What an account without the service reads as, for a check with nothing to judge: skipped, never a pass. */
const NOTHING: Partial<Record<AwsCheck, string>> = {
  identity_center_session_length: "no IAM Identity Center instance", cognito_client_tokens: "no Cognito app client",
  ecs_no_public_ip: "no ECS service", elb_tls_policy: "no load balancer", elb_deletion_protection: "no load balancer",
  elb_https_redirect: "no application load balancer", elb_access_logs: "no application load balancer",
  route53_dnssec: "no public hosted zone", route53_query_logging: "no public hosted zone",
  route53_domain_lock: "no domain registered with Route 53", route53_domain_renewal: "no domain registered with Route 53",
  cfn_termination_protection: "no CloudFormation stack", cfn_no_drift: "no CloudFormation stack", workspaces_encrypted: "no WorkSpace",
  rds_tls_required: "no RDS DB instance whose engine has a parameter that requires TLS", rds_multi_az: "no RDS DB instance outside a cluster",
};
const nothing = (c: AwsCheck): string => NOTHING[c] ?? (c.startsWith("cognito_") ? "no Cognito user pool" : c.startsWith("ecs_") ? "no task definition in use in ECS"
  : c.startsWith("workspaces_") ? "no WorkSpaces directory" : c.startsWith("rds_") ? "no RDS DB instance" : "nothing to judge");
/** The checks of one account as a whole: Route 53 has no region. */
const GLOBAL: ReadonlySet<string> = new Set(["route53_dnssec", "route53_query_logging", "route53_domain_lock", "route53_domain_renewal"]);

const IAM_V = "2010-05-08", EC2_V = "2016-11-15", RDS_V = "2014-10-31";
const MAX_PAGES = 50;

type Out = Results<AwsCheck>;

export async function accountChecks(aws: Aws, account: string, o: AwsOptions): Promise<Result[]> {
  const out = new Results<AwsCheck>("aws");
  const acct = `aws account ${account}`;
  const home = o.regions[0];
  await rootChecks(aws, out, acct);
  const rep = await userChecks(aws, out, acct, o);
  if (o.listCtx) out.results.push(iamAccounts(rep, acct, o.listCtx));
  await passwordPolicy(aws, out, acct);
  await cloudtrail(aws, out, acct, home);
  const accountBlock = await s3AccountBlock(aws, out, acct, account, home);
  await s3Buckets(aws, out, acct, accountBlock);
  await trailAlarms(aws, out, acct, account, home);
  await route53(aws, out, acct);
  const env = o.environments ?? new Environments(account, new Map());
  let rdsSeen = 0, kmsSeen = 0;
  for (const region of o.regions) {
    const rr = `${acct} region ${region}`;
    env.learn(await taggedResources(aws, region, o.environmentTag ?? DEFAULT_ENVIRONMENT_TAG));
    await guardduty(aws, out, rr, region);
    await securityhub(aws, out, rr, region);
    await configRecorder(aws, out, rr, region);
    await ebsDefault(aws, out, rr, region);
    rdsSeen += await rds(aws, out, rr, region, env);
    await securityGroups(aws, out, rr, region);
    kmsSeen += await kms(aws, out, rr, region);
    await backupPlans(aws, out, rr, region);
    await backupJobs(aws, out, rr, region, o);
    await restoreJobs(aws, out, rr, region, o);
    await flowLogs(aws, out, rr, region);
    await accessAnalyzer(aws, out, rr, region);
    await patchCompliance(aws, out, rr, region);
    await identityCenter(aws, out, account, rr, region, o.sessionMaxHours ?? DEFAULT_SESSION_MAX_HOURS,
      o.listCtx ? { ctx: o.listCtx, seen: o.identityStoresSeen ?? (o.identityStoresSeen = new Set()), ownerOnly: o.orgRun } : undefined);
    await cognito(aws, out, account, rr, region);
    await ecs(aws, out, rr, region);
    await loadBalancers(aws, out, rr, region);
    await cloudFormation(aws, out, rr, region, o.now, o.driftMaxDays ?? DEFAULT_DRIFT_MAX_DAYS);
    await workSpaces(aws, out, account, rr, region);
    await productionSnapshots(aws, out, rr, region, env);
  }
  productionAccount(out, acct, env);
  if (rdsSeen === 0) for (const c of ["rds_encrypted", "rds_not_public", "rds_automated_backups"] as const) {
    if (!out.results.some((r) => r.check === `aws.${c}`)) out.skip(c, acct, `no RDS DB instance in ${o.regions.join(", ")}`);
  }
  if (kmsSeen === 0 && !out.results.some((r) => r.check === "aws.kms_rotation")) out.skip("kms_rotation", acct, `no enabled symmetric customer-managed KMS key in ${o.regions.join(", ")}`);
  const judged = new Set(out.results.map((r) => r.check));
  for (const c of AWS_CHECKS) if (!judged.has(`aws.${c}`)) out.skip(c, acct, GLOBAL.has(c) ? nothing(c) : `${nothing(c)} in ${o.regions.join(", ")}`);
  return env.stamp(out.results);
}

// ── IAM ─────────────────────────────────────────────────────────────────────────────────────────

async function rootChecks(aws: Aws, out: Out, acct: string) {
  const r = await aws.xml(queryReq("iam", "us-east-1", "GetAccountSummary", IAM_V));
  if (!r.ok) {
    out.skip("root_mfa", acct, `account summary not readable: ${awsWhy(r.r)}`);
    out.skip("root_no_access_keys", acct, `account summary not readable: ${awsWhy(r.r)}`);
    return;
  }
  const map = new Map(items(deep(r.x, "SummaryMap")).concat(kids(deep(r.x, "SummaryMap"), "entry")).map((e) => [kidText(e, "key") ?? "", kidText(e, "value") ?? ""]));
  const mfa = map.get("AccountMFAEnabled"), keys = map.get("AccountAccessKeysPresent");
  // A root user with no credentials at all has nothing to protect with MFA. AWS "Centralize root access for member
  // accounts" (docs.aws.amazon.com/IAM/latest/UserGuide/id_root-enable-root-access.html, read 2026-10-26): "You can
  // remove the root user password, access keys, signing certificates, and deactivate multi-factor authentication
  // (MFA)", and AWS Security Hub [IAM.9] (securityhub/latest/userguide/iam-controls.html, read 2026-10-26) passes when
  // "Root user credentials aren't present in the account". Absent means AccountPasswordPresent,
  // AccountAccessKeysPresent and AccountSigningCertificatesPresent all reported as 0; a key not reported is not absence.
  const none = ["AccountPasswordPresent", "AccountAccessKeysPresent", "AccountSigningCertificatesPresent"].every((k) => map.get(k) === "0");
  if (mfa === undefined) out.skip("root_mfa", acct, "GetAccountSummary returned no AccountMFAEnabled");
  else if (mfa !== "1" && none) out.add("root_mfa", acct, "pass", `AccountMFAEnabled is ${mfa}, but the root user has no password, access key or signing certificate (AccountPasswordPresent, AccountAccessKeysPresent and AccountSigningCertificatesPresent are 0), so it cannot sign in`);
  else out.add("root_mfa", acct, mfa === "1" ? "pass" : "fail", `AccountMFAEnabled is ${mfa}; 1 required, unless the root user has no credentials`);
  if (keys === undefined) out.skip("root_no_access_keys", acct, "GetAccountSummary returned no AccountAccessKeysPresent");
  else out.add("root_no_access_keys", acct, keys === "0" ? "pass" : "fail", `AccountAccessKeysPresent is ${keys}; 0 required`);
}

/** Splits one CSV line; quoted fields allowed (IAM does not quote, but user names may hold commas). */
export function csvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "", q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; }
    else if (c === '"') q = true;
    else if (c === ",") { out.push(cur); cur = ""; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

export async function credentialReport(aws: Aws): Promise<{ rows: Record<string, string>[] } | { error: string }> {
  const get = () => aws.xml(queryReq("iam", "us-east-1", "GetCredentialReport", IAM_V));
  let r = await get();
  for (let i = 0; !r.ok && i < 6 && /ReportNotPresent|ReportExpired|ReportInProgress/.test(errorOf(r.r).code); i++) {
    if (i === 0 || errorOf(r.r).code !== "ReportInProgress") {
      const g = await aws.xml(queryReq("iam", "us-east-1", "GenerateCredentialReport", IAM_V));
      if (!g.ok) return { error: `credential report cannot be generated: ${awsWhy(g.r)}` };
    }
    await (aws.t.sleep ?? ((ms: number) => new Promise<void>((res) => setTimeout(res, ms))))(2000);
    r = await get();
  }
  if (!r.ok) return { error: `credential report not readable: ${awsWhy(r.r)}` };
  const b64 = deepText(r.x, "Content");
  if (!b64) return { error: "GetCredentialReport returned no Content" };
  const lines = Buffer.from(b64, "base64").toString("utf8").split(/\r?\n/).filter(Boolean);
  const head = csvLine(lines[0] ?? "");
  return { rows: lines.slice(1).map((l) => { const v = csvLine(l); return Object.fromEntries(head.map((h, i) => [h, v[i] ?? ""])); }) };
}

/** IAM user name → UserId (AIDA…). Results name users by id, never by name: names are often people's names. */
async function userIds(aws: Aws): Promise<Map<string, string> | { error: string }> {
  const ids = new Map<string, string>();
  let marker: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.xml(queryReq("iam", "us-east-1", "ListUsers", IAM_V, { MaxItems: "1000", ...(marker ? { Marker: marker } : {}) }));
    if (!r.ok) return { error: `IAM users not listable: ${awsWhy(r.r)}` };
    const res = deep(r.x, "ListUsersResult");
    for (const u of items(path(res, "Users"))) ids.set(kidText(u, "UserName") ?? "", kidText(u, "UserId") ?? "");
    marker = kidText(res, "IsTruncated") === "true" ? kidText(res, "Marker") : undefined;
    if (!marker) break;
  }
  return ids;
}

/** The IAM user checks; returns the credential report, which aws.accounts reuses (accounts.ts). */
async function userChecks(aws: Aws, out: Out, acct: string, o: AwsOptions): Promise<Awaited<ReturnType<typeof credentialReport>>> {
  const rep = await credentialReport(aws);
  const checks: AwsCheck[] = ["iam_users_mfa", "access_keys_rotated", "iam_users_inactive"];
  if ("error" in rep) { out.skipAll(checks, acct, rep.error); return rep; }
  const ids = await userIds(aws);
  if ("error" in ids) { out.skipAll(checks, acct, ids.error); return rep; }
  const users = rep.rows.filter((r) => r.user !== "<root_account>");
  const idOf = (name: string) => `iam user ${ids.get(name) || "(id not listed)"}`;
  const console = users.filter((u) => u.password_enabled === "true");
  if (!console.length) out.skip("iam_users_mfa", acct, `${users.length} IAM user(s), none with console access`);
  for (const u of console) out.add("iam_users_mfa", idOf(u.user), u.mfa_active === "true" ? "pass" : "fail", `console password enabled; mfa_active is ${u.mfa_active}; true required`);

  let withKeys = 0;
  for (const u of users) {
    const ages: number[] = [];
    for (const n of ["1", "2"]) {
      if (u[`access_key_${n}_active`] !== "true") continue;
      const a = ageDays(u[`access_key_${n}_last_rotated`], o.now);
      ages.push(a === undefined ? Infinity : Math.floor(a));
    }
    if (!ages.length) continue;
    withKeys++;
    const old = ages.filter((a) => a > o.keyMaxAgeDays);
    out.add("access_keys_rotated", idOf(u.user), old.length ? "fail" : "pass",
      `${ages.length} active access key(s), last rotated ${ages.map((a) => (Number.isFinite(a) ? `${a} days` : "at an unknown date")).join(" and ")} ago; ${o.keyMaxAgeDays} days or less required (--aws-key-max-age-days)`);
  }
  if (!withKeys) out.skip("access_keys_rotated", acct, `${users.length} IAM user(s), none with an active access key`);
  inactiveUsers(out, acct, users, idOf, o);
  return rep;
}

/** A credential report date, or undefined for N/A, no_information, not_supported and anything that does not parse. */
const reportDate = (v: string | undefined): number | undefined => {
  const t = v && /^\d{4}-/.test(v) ? Date.parse(v) : NaN;
  return Number.isFinite(t) ? t : undefined;
};

// IAM User Guide, "Generate credential reports for your AWS account" (docs.aws.amazon.com/IAM/latest/UserGuide/
// id_credentials_getting-report.html, read 2026-10-26): password_last_used is "no_information" when "The user's
// password has never been used", and access_key_N_last_used_date is "N/A" when the key was never used. A credential
// never used counts from user_creation_time (or, for a key, its access_key_N_last_rotated). A user whose console
// password and active keys have all gone unused for --aws-inactive-days fails: the account should be disabled.
function inactiveUsers(out: Out, acct: string, users: Record<string, string>[], idOf: (n: string) => string, o: AwsOptions) {
  const cutoff = o.now.getTime() - o.inactiveDays * 86_400_000;
  let judged = 0;
  for (const u of users) {
    const creds: { what: string; last?: number }[] = [];
    const created = reportDate(u.user_creation_time);
    if (u.password_enabled === "true") creds.push({ what: "console password", last: reportDate(u.password_last_used) ?? created });
    for (const n of ["1", "2"]) {
      if (u[`access_key_${n}_active`] !== "true") continue;
      creds.push({ what: `access key ${n}`, last: reportDate(u[`access_key_${n}_last_used_date`]) ?? reportDate(u[`access_key_${n}_last_rotated`]) ?? created });
    }
    if (!creds.length) continue;
    judged++;
    const latest = Math.max(...creds.map((c) => c.last ?? -Infinity));
    const days = Number.isFinite(latest) ? Math.floor((o.now.getTime() - latest) / 86_400_000) : undefined;
    out.add("iam_users_inactive", idOf(u.user), latest >= cutoff ? "pass" : "fail",
      `${creds.map((c) => c.what).join(" and ")} active; last used ${days === undefined ? "at an unknown date" : `${days} day(s) ago`} (a credential never used counts from its creation); ${o.inactiveDays} days or less required (--aws-inactive-days)`);
  }
  if (!judged) out.skip("iam_users_inactive", acct, `${users.length} IAM user(s), none with a console password or an active access key`);
}

async function passwordPolicy(aws: Aws, out: Out, acct: string) {
  const r = await aws.xml(queryReq("iam", "us-east-1", "GetAccountPasswordPolicy", IAM_V));
  if (!r.ok) {
    if (errorOf(r.r).code === "NoSuchEntity") return out.add("password_policy", acct, "fail", "no account password policy is set; minimum length 14 and reuse prevention required");
    return out.skip("password_policy", acct, `password policy not readable: ${awsWhy(r.r)}`);
  }
  const p = deep(r.x, "PasswordPolicy");
  const len = Number(kidText(p, "MinimumPasswordLength") ?? 0), reuse = Number(kidText(p, "PasswordReusePrevention") ?? 0);
  out.add("password_policy", acct, len >= MIN_PASSWORD_LENGTH && reuse >= 1 ? "pass" : "fail",
    `MinimumPasswordLength ${len}, PasswordReusePrevention ${reuse || "not set"}; length ${MIN_PASSWORD_LENGTH} or more and reuse prevention required`);
}

// ── Logging and detection ───────────────────────────────────────────────────────────────────────

async function cloudtrail(aws: Aws, out: Out, acct: string, home: string) {
  const r = await aws.json(jsonReq("cloudtrail", home, "DescribeTrails", { includeShadowTrails: true }));
  if (!r.ok) { out.skipAll(["cloudtrail_multi_region", "cloudtrail_kms_encrypted"], acct, `trails not readable: ${awsWhy(r.r)}`); return; }
  const trails = new Map<string, Record<string, unknown>>();
  for (const t of arr(r.o.trailList).filter(isObj)) trails.set(String(t.TrailARN ?? t.Name), t);
  if (!trails.size) {
    out.add("cloudtrail_multi_region", acct, "fail", "no CloudTrail trail; a multi-region trail that is logging, with log file validation, required");
    out.skip("cloudtrail_kms_encrypted", acct, "no CloudTrail trail");
    return;
  }
  const good: string[] = [], seen: string[] = [];
  for (const [arn, t] of trails) {
    if (t.IsMultiRegionTrail !== true) { seen.push(`${j(t.Name)} single-region`); continue; }
    const s = await aws.json(jsonReq("cloudtrail", str(t.HomeRegion) ?? home, "GetTrailStatus", { Name: arn }));
    const logging = s.ok ? s.o.IsLogging === true : undefined;
    seen.push(`${j(t.Name)} multi-region, logging ${logging ?? "unknown"}, validation ${t.LogFileValidationEnabled === true}`);
    if (logging && t.LogFileValidationEnabled === true) good.push(String(t.Name));
  }
  out.add("cloudtrail_multi_region", acct, good.length ? "pass" : "fail",
    `${trails.size} trail(s): ${seen.join("; ")}; one multi-region trail that is logging, with log file validation, required`);
  for (const [arn, t] of trails) {
    const kmsKey = str(t.KmsKeyId);
    out.add("cloudtrail_kms_encrypted", `cloudtrail trail ${arn}`, kmsKey ? "pass" : "fail",
      kmsKey ? `log files encrypted with KMS key ${kmsKey}` : "KmsKeyId not set: log files use the bucket's default encryption (SSE-S3), not a KMS key; SSE-KMS required");
  }
}

// GuardDuty Malware Protection for EC2 scans the EBS volumes of an instance GuardDuty finds behaving suspiciously.
// GuardDuty API Reference, GetDetector and DetectorFeatureConfigurationResult (docs.aws.amazon.com/guardduty/latest/
// APIReference/API_GetDetector.html and API_DetectorFeatureConfigurationResult.html, read 2026-10-26): features[] has
// name (EBS_MALWARE_PROTECTION among the valid values) and status ENABLED | DISABLED; the older
// dataSources.malwareProtection.scanEc2InstanceWithFindings.ebsVolumes.status is read when features is absent.
export function ebsMalwareStatus(d: Record<string, unknown>): string | undefined {
  const f = arr(d.features).filter(isObj).find((x) => x.name === "EBS_MALWARE_PROTECTION");
  if (f) return str(f.status);
  const ds = isObj(d.dataSources) && isObj(d.dataSources.malwareProtection) ? d.dataSources.malwareProtection : undefined;
  const scan = ds && isObj(ds.scanEc2InstanceWithFindings) && isObj(ds.scanEc2InstanceWithFindings.ebsVolumes) ? ds.scanEc2InstanceWithFindings.ebsVolumes : undefined;
  return scan ? str(scan.status) : undefined;
}

async function guardduty(aws: Aws, out: Out, rr: string, region: string) {
  const host = `guardduty.${region}.amazonaws.com`;
  const ids: string[] = [];
  let next: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.json(restReq("guardduty", region, host, "/detector", { maxResults: "50", ...(next ? { nextToken: next } : {}) }));
    if (!r.ok) { out.skipAll(["guardduty_enabled", "guardduty_malware_protection"], rr, `detectors not readable: ${awsWhy(r.r)}`); return; }
    ids.push(...arr(r.o.detectorIds).map(String));
    next = str(r.o.nextToken) || undefined;
    if (!next) break;
  }
  if (!ids.length) {
    out.add("guardduty_enabled", rr, "fail", "no GuardDuty detector in the region; an enabled detector required");
    out.add("guardduty_malware_protection", rr, "fail", "no GuardDuty detector in the region, so no Malware Protection for EC2; an enabled detector with EBS_MALWARE_PROTECTION ENABLED required");
    return;
  }
  const states: string[] = [], malware: string[] = [];
  let malwareOn = false, unread: string | undefined;
  for (const id of ids) {
    const d = await aws.json(restReq("guardduty", region, host, `/detector/${id}`));
    if (!d.ok) { states.push(`unreadable (${awsWhy(d.r)})`); unread ??= awsWhy(d.r); continue; }
    states.push(String(d.o.status));
    const m = ebsMalwareStatus(d.o);
    malware.push(`detector ${id} ${String(d.o.status)}, EBS_MALWARE_PROTECTION ${m ?? "not reported"}`);
    if (d.o.status === "ENABLED" && m === "ENABLED") malwareOn = true;
  }
  out.add("guardduty_enabled", rr, states.includes("ENABLED") ? "pass" : "fail", `detector status ${states.join(", ")}; ENABLED required`);
  if (!malwareOn && unread && !malware.length) out.skip("guardduty_malware_protection", rr, `detector not readable: ${unread}`);
  else out.add("guardduty_malware_protection", rr, malwareOn ? "pass" : "fail",
    `${malware.join("; ")}; an ENABLED detector with EBS_MALWARE_PROTECTION ENABLED required (Malware Protection for S3 is a separate plan and not judged)`);
}

// AWS sells two products behind the one `securityhub` endpoint and IAM prefix (AWS docs, read 2026-10-20:
// docs.aws.amazon.com/securityhub/latest/userguide/what-are-securityhub-services.html). Security Hub CSPM
// (the former Security Hub) runs the standards and control checks; DescribeHub, GET /accounts, answers for
// it. The newer "AWS Security Hub" correlates findings into exposures; DescribeSecurityHubV2, GET /hubv2,
// answers for it. This check is about posture checks, so CSPM decides the result. AWS: "if you enable
// Security Hub without enabling Security Hub CSPM, Security Hub cannot use Security Hub CSPM findings".
// The detail always says which product was read and whether the other one is on, so a client running
// only the newer Security Hub sees why the posture check fails instead of a bare "not enabled".
async function securityhubV2(aws: Aws, region: string): Promise<{ on: boolean; text: string }> {
  const r = await aws.json(restReq("securityhub", region, `securityhub.${region}.amazonaws.com`, "/hubv2"));
  if (r.ok) {
    const arn = str(r.o.HubV2Arn);
    return arn ? { on: true, text: `AWS Security Hub is on (DescribeSecurityHubV2: ${arn})` } : { on: false, text: "AWS Security Hub: DescribeSecurityHubV2 returned no HubV2Arn" };
  }
  const code = errorOf(r.r).code;
  // [Unverified] AWS lists ResourceNotFoundException for DescribeSecurityHubV2 without saying it means "not enabled".
  if (code === "ResourceNotFoundException") return { on: false, text: "AWS Security Hub is not enabled (DescribeSecurityHubV2: ResourceNotFoundException)" };
  return { on: false, text: `AWS Security Hub not readable (DescribeSecurityHubV2: ${awsWhy(r.r)})` };
}

async function securityhub(aws: Aws, out: Out, rr: string, region: string) {
  const r = await aws.json(restReq("securityhub", region, `securityhub.${region}.amazonaws.com`, "/accounts"));
  const v2 = await securityhubV2(aws, region);
  if (r.ok) return out.add("securityhub_enabled", rr, str(r.o.HubArn) ? "pass" : "fail", str(r.o.HubArn)
    ? `Security Hub CSPM enabled (DescribeHub: ${r.o.HubArn}), subscribed ${String(r.o.SubscribedAt ?? "?")}; ${v2.text}`
    : `Security Hub CSPM: DescribeHub returned no HubArn; ${v2.text}`);
  const code = errorOf(r.r).code;
  // DescribeHub answers InvalidAccessException when the account is not subscribed to Security Hub CSPM.
  if (code === "InvalidAccessException" || code === "ResourceNotFoundException") {
    return out.add("securityhub_enabled", rr, "fail", v2.on
      ? `Security Hub CSPM is not enabled in the region (DescribeHub: ${code}); ${v2.text}, but without CSPM it has no standards or control checks to use, so turn on Security Hub CSPM too`
      : `Security Hub CSPM is not enabled in the region (DescribeHub: ${code}); ${v2.text}`);
  }
  out.skip("securityhub_enabled", rr, `Security Hub CSPM not readable (DescribeHub: ${awsWhy(r.r)}); ${v2.text}`);
}

async function configRecorder(aws: Aws, out: Out, rr: string, region: string) {
  const r = await aws.json(jsonReq("config", region, "DescribeConfigurationRecorderStatus", {}));
  if (!r.ok) return out.skip("config_recorder_on", rr, `recorder status not readable: ${awsWhy(r.r)}`);
  const st = arr(r.o.ConfigurationRecordersStatus).filter(isObj);
  const on = st.filter((s) => s.recording === true);
  out.add("config_recorder_on", rr, on.length ? "pass" : "fail",
    st.length ? `${st.length} recorder(s): ${st.map((s) => `${j(s.name)} recording ${s.recording === true}`).join(", ")}; one recording required` : "no AWS Config recorder; one recording required");
}

async function flowLogs(aws: Aws, out: Out, rr: string, region: string) {
  const vpcs = await ec2List(aws, region, "DescribeVpcs", "vpcSet");
  if ("error" in vpcs) return out.skip("vpc_flow_logs", rr, `VPCs not listable: ${vpcs.error}`);
  if (!vpcs.items.length) return out.skip("vpc_flow_logs", rr, "no VPC in the region");
  const fl = await ec2List(aws, region, "DescribeFlowLogs", "flowLogSet");
  if ("error" in fl) return out.skip("vpc_flow_logs", rr, `flow logs not listable: ${fl.error}`);
  const active = new Map<string, number>();
  for (const f of fl.items) if (kidText(f, "flowLogStatus") === "ACTIVE") active.set(kidText(f, "resourceId") ?? "", (active.get(kidText(f, "resourceId") ?? "") ?? 0) + 1);
  for (const v of vpcs.items) {
    const id = kidText(v, "vpcId") ?? "?", n = active.get(id) ?? 0;
    out.add("vpc_flow_logs", `vpc ${region}/${id}`, n ? "pass" : "fail", `${n} active flow log(s) on the VPC; at least one required`);
  }
}

async function accessAnalyzer(aws: Aws, out: Out, rr: string, region: string) {
  const host = `access-analyzer.${region}.amazonaws.com`;
  const all: Record<string, unknown>[] = [];
  let next: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.json(restReq("access-analyzer", region, host, "/analyzer", { maxResults: "100", ...(next ? { nextToken: next } : {}) }));
    if (!r.ok) return out.skip("access_analyzer_enabled", rr, `analyzers not readable: ${awsWhy(r.r)}`);
    all.push(...arr(r.o.analyzers).filter(isObj));
    next = str(r.o.nextToken) || undefined;
    if (!next) break;
  }
  // Only ACCOUNT and ORGANIZATION analyzers report external access; the *_UNUSED_ACCESS and *_INTERNAL_ACCESS types
  // analyze something else (AWS IAM Access Analyzer API Reference, AnalyzerSummary "type", read 2026-10-31).
  const active = all.filter((a) => a.status === "ACTIVE");
  const external = active.filter((a) => a.type === "ACCOUNT" || a.type === "ORGANIZATION");
  out.add("access_analyzer_enabled", rr, external.length ? "pass" : "fail",
    `${all.length} analyzer(s), ${active.length} ACTIVE${active.length ? ` (types ${[...new Set(active.map((a) => String(a.type)))].join(", ")})` : ""}; one active external-access analyzer (ACCOUNT or ORGANIZATION) required`);
}

// ── Storage and encryption ──────────────────────────────────────────────────────────────────────

const PAB = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"] as const;
/** The Block Public Access settings that are true; undefined when they could not be read. */
type Block = Set<string> | undefined;
const blockOf = (x: XNode): Set<string> => { const c = deep(x, "PublicAccessBlockConfiguration") ?? x; return new Set(PAB.filter((n) => kidText(c, n) === "true")); };

async function s3AccountBlock(aws: Aws, out: Out, acct: string, account: string, region: string): Promise<Block> {
  const r = await aws.xml(restReq("s3", region, `${account}.s3-control.${region}.amazonaws.com`, "/v20180820/configuration/publicAccessBlock", {}, { "x-amz-account-id": account }));
  if (!r.ok) {
    if (errorOf(r.r).code === "NoSuchPublicAccessBlockConfiguration") {
      out.add("s3_account_public_access_block", acct, "fail", "no account-level S3 Block Public Access configuration; all four settings true required");
      return new Set();
    }
    out.skip("s3_account_public_access_block", acct, `account public access block not readable: ${awsWhy(r.r)}`);
    return undefined;
  }
  const c = deep(r.x, "PublicAccessBlockConfiguration") ?? r.x;
  const vals = PAB.map((n) => `${n} ${kidText(c, n) ?? "unset"}`);
  out.add("s3_account_public_access_block", acct, PAB.every((n) => kidText(c, n) === "true") ? "pass" : "fail", `${vals.join(", ")}; all true required`);
  return blockOf(r.x);
}

const PUBLIC_GROUPS = new Set(["http://acs.amazonaws.com/groups/global/AllUsers", "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"]);

// Whether a bucket is open to the public, as S3 itself judges it. Amazon S3 User Guide, "Blocking public access to
// your Amazon S3 storage" (docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html, read
// 2026-10-26): S3 "applies the most restrictive combination of the access point, bucket, and account settings";
// RestrictPublicBuckets limits a bucket with a public policy to AWS service principals and the owner's account; an ACL
// is public "if it grants any permissions to members of the predefined AllUsers or AuthenticatedUsers groups"; and
// GetBucketAcl returns "the effective permissions", so IgnorePublicAcls is already applied to what it returns.
// Policy: GetBucketPolicyStatus PolicyStatus/IsPublic (API_GetBucketPolicyStatus.html, read 2026-10-26). A bucket
// with no policy answers NoSuchBucketPolicy ("The specified bucket does not have a bucket policy", S3 API Reference,
// Error responses, read 2026-10-26). Object ACLs and access points are not read.
async function bucketPublic(aws: Aws, out: Out, b: { name: string; region: string }, account: Block): Promise<void> {
  const res = `s3 bucket ${b.name}`;
  const host = `s3.${b.region}.amazonaws.com`, p = `/${b.name}`;
  let block = new Set(account ?? []);
  if (!(block.has("RestrictPublicBuckets") && block.has("IgnorePublicAcls"))) {
    const r = await aws.xml(restReq("s3", b.region, host, p, { publicAccessBlock: "" }));
    if (r.ok) block = new Set([...block, ...blockOf(r.x)]);
    else if (errorOf(r.r).code !== "NoSuchPublicAccessBlockConfiguration") return out.skip("s3_bucket_not_public", res, `bucket Block Public Access not readable: ${awsWhy(r.r)}`);
  }
  const restrict = block.has("RestrictPublicBuckets"), ignore = block.has("IgnorePublicAcls");
  const head = `RestrictPublicBuckets ${restrict}, IgnorePublicAcls ${ignore} (account and bucket settings combined)`;
  if (restrict && ignore) return out.add("s3_bucket_not_public", res, "pass", `${head}: S3 refuses public access through the bucket policy and ignores public ACLs`);
  let policyPublic = false;
  if (!restrict) {
    const ps = await aws.xml(restReq("s3", b.region, host, p, { policyStatus: "" }));
    if (ps.ok) policyPublic = deepText(ps.x, "IsPublic") === "true";
    else if (errorOf(ps.r).code !== "NoSuchBucketPolicy") return out.skip("s3_bucket_not_public", res, `bucket policy status not readable: ${awsWhy(ps.r)}`);
  }
  const acl = await aws.xml(restReq("s3", b.region, host, p, { acl: "" }));
  if (!acl.ok) return out.skip("s3_bucket_not_public", res, `bucket ACL not readable: ${awsWhy(acl.r)}`);
  const grants = kids(deep(acl.x, "AccessControlList"), "Grant").filter((g) => PUBLIC_GROUPS.has(deepText(g, "URI") ?? ""))
    .map((g) => `${(deepText(g, "URI") ?? "").split("/").pop()} ${deepText(g, "Permission") ?? "?"}`);
  const open = policyPublic || grants.length > 0;
  out.add("s3_bucket_not_public", res, open ? "fail" : "pass",
    `${head}; bucket policy public: ${restrict ? "restricted, not read" : policyPublic}; ACL grants to AllUsers or AuthenticatedUsers: ${grants.length ? grants.join(", ") : "none"}; no public policy or ACL grant required`);
}

async function s3Buckets(aws: Aws, out: Out, acct: string, account: Block) {
  const buckets: { name: string; region: string }[] = [];
  let token: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.xml(restReq("s3", "us-east-1", "s3.us-east-1.amazonaws.com", "/", { "max-buckets": "1000", ...(token ? { "continuation-token": token } : {}) }));
    if (!r.ok) { out.skipAll(["s3_bucket_encryption", "s3_bucket_not_public", "s3_object_lock_in_use"], acct, `buckets not listable: ${awsWhy(r.r)}`); return; }
    const res = deep(r.x, "ListAllMyBucketsResult") ?? r.x;
    for (const b of kids(path(res, "Buckets"), "Bucket")) buckets.push({ name: kidText(b, "Name") ?? "?", region: kidText(b, "BucketRegion") || "us-east-1" });
    token = kidText(res, "ContinuationToken") || undefined;
    if (!token) break;
  }
  if (!buckets.length) { out.skipAll(["s3_bucket_encryption", "s3_bucket_not_public", "s3_object_lock_in_use"], acct, "the account has no S3 bucket"); return; }
  for (const b of buckets) {
    await bucketPublic(aws, out, b, account);
    const res = `s3 bucket ${b.name}`;
    const r = await aws.xml(restReq("s3", b.region, `s3.${b.region}.amazonaws.com`, `/${b.name}`, { encryption: "" }));
    if (!r.ok) {
      if (errorOf(r.r).code === "ServerSideEncryptionConfigurationNotFoundError") { out.add("s3_bucket_encryption", res, "fail", "no default encryption configuration on the bucket"); continue; }
      out.skip("s3_bucket_encryption", res, `bucket encryption not readable: ${awsWhy(r.r)}`);
      continue;
    }
    const algs = kids(deep(r.x, "ServerSideEncryptionConfiguration") ?? r.x, "Rule").map((rule) => deepText(rule, "SSEAlgorithm")).filter((x): x is string => !!x);
    out.add("s3_bucket_encryption", res, algs.length ? "pass" : "fail", algs.length ? `default encryption ${algs.join(", ")}` : "no SSEAlgorithm in the bucket's encryption rules");
  }
  await objectLock(aws, out, acct, buckets);
}

// s3_object_lock_in_use (P13, 2026-11-30): at least one bucket is versioned and holds new objects under an Object Lock
// default retention, the write-once copy for backups and audit archives. GetBucketVersioning (docs.aws.amazon.com/AmazonS3/
// latest/API/API_GetBucketVersioning.html, read 2026-11-30): GET /?versioning, Status Enabled | Suspended, an empty
// VersioningConfiguration when never enabled. GetObjectLockConfiguration (…/API_GetObjectLockConfiguration.html, read
// 2026-11-30): GET /?object-lock, ObjectLockEnabled "Enabled" and Rule/DefaultRetention with Mode and Days or Years; a
// bucket without one answers ObjectLockConfigurationNotFoundError. Both are s3:GetBucket* actions, granted by
// SecurityAudit (policy version v95, docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html, read
// 2026-11-30). Account-level, as cloudflare.r2_retention_lock: which bucket is locked is the organization's choice.
async function objectLock(aws: Aws, out: Out, acct: string, buckets: { name: string; region: string }[]) {
  const locked: string[] = [];
  let read = 0, firstErr: string | undefined;
  for (const b of buckets) {
    const host = `s3.${b.region}.amazonaws.com`, p = `/${b.name}`;
    const ol = await aws.xml(restReq("s3", b.region, host, p, { "object-lock": "" }));
    if (!ol.ok) {
      if (errorOf(ol.r).code === "ObjectLockConfigurationNotFoundError") { read++; continue; }
      firstErr ??= awsWhy(ol.r);
      continue;
    }
    read++;
    const c = deep(ol.x, "ObjectLockConfiguration") ?? ol.x;
    const ret = deep(c, "DefaultRetention");
    if (kidText(c, "ObjectLockEnabled") !== "Enabled" || !ret) continue;
    const v = await aws.xml(restReq("s3", b.region, host, p, { versioning: "" }));
    const status = v.ok ? deepText(v.x, "Status") ?? "never enabled" : `not readable (${awsWhy(v.r)})`;
    if (status !== "Enabled") continue;
    const span = kidText(ret, "Days") ? `${kidText(ret, "Days")} days` : `${kidText(ret, "Years") ?? "?"} years`;
    locked.push(`${b.name}: ${kidText(ret, "Mode") ?? "?"} ${span}`);
  }
  if (!read && firstErr) return out.skip("s3_object_lock_in_use", acct, `Object Lock configuration not readable: ${firstErr}`);
  out.add("s3_object_lock_in_use", acct, locked.length ? "pass" : "fail",
    `${locked.length} of ${read} bucket(s) versioned with an Object Lock default retention${locked.length ? ` (${locked.slice(0, 5).join("; ")})` : ""}${read < buckets.length ? `; ${buckets.length - read} not readable` : ""}; at least one (the backup or audit-archive bucket) required`);
}

async function ebsDefault(aws: Aws, out: Out, rr: string, region: string) {
  const r = await aws.xml(queryReq("ec2", region, "GetEbsEncryptionByDefault", EC2_V));
  if (!r.ok) return out.skip("ebs_encryption_default", rr, `EBS default encryption not readable: ${awsWhy(r.r)}`);
  const v = deepText(r.x, "ebsEncryptionByDefault");
  out.add("ebs_encryption_default", rr, v === "true" ? "pass" : "fail", `ebsEncryptionByDefault is ${v ?? "absent"}; true required`);
}

async function rds(aws: Aws, out: Out, rr: string, region: string, env: Environments): Promise<number> {
  const all: XNode[] = [];
  let marker: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.xml(queryReq("rds", region, "DescribeDBInstances", RDS_V, { MaxRecords: "100", ...(marker ? { Marker: marker } : {}) }));
    if (!r.ok) {
      out.skipAll(["rds_encrypted", "rds_not_public", "rds_automated_backups", ...RDS_MORE], rr, `DB instances not readable: ${awsWhy(r.r)}`);
      return 0;
    }
    const res = deep(r.x, "DescribeDBInstancesResult");
    all.push(...kids(path(res, "DBInstances"), "DBInstance"));
    marker = kidText(res, "Marker") || undefined;
    if (!marker) break;
  }
  for (const d of all) {
    const res = `rds instance ${region}/${kidText(d, "DBInstanceIdentifier") ?? "?"}`;
    const enc = kidText(d, "StorageEncrypted"), pub = kidText(d, "PubliclyAccessible"), keep = Number(kidText(d, "BackupRetentionPeriod") ?? 0);
    out.add("rds_encrypted", res, enc === "true" ? "pass" : "fail", `StorageEncrypted is ${enc ?? "absent"}; true required`);
    out.add("rds_not_public", res, pub === "false" ? "pass" : "fail", `PubliclyAccessible is ${pub ?? "absent"}; false required`);
    out.add("rds_automated_backups", res, keep > 0 ? "pass" : "fail", `BackupRetentionPeriod is ${keep} day(s); 1 or more required`);
  }
  await rdsMore(aws, out, rr, region, all, env);
  return all.length;
}

async function kms(aws: Aws, out: Out, rr: string, region: string): Promise<number> {
  const keys: Record<string, unknown>[] = [];
  let marker: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.json(jsonReq("kms", region, "ListKeys", { Limit: 1000, ...(marker ? { Marker: marker } : {}) }));
    if (!r.ok) { out.skip("kms_rotation", rr, `KMS keys not listable: ${awsWhy(r.r)}`); return 0; }
    keys.push(...arr(r.o.Keys).filter(isObj));
    marker = r.o.Truncated === true ? str(r.o.NextMarker) : undefined;
    if (!marker) break;
  }
  let n = 0;
  for (const k of keys) {
    const id = String(k.KeyId), res = `kms key ${str(k.KeyArn) ?? `${region}/${id}`}`;
    const d = await aws.json(jsonReq("kms", region, "DescribeKey", { KeyId: id }));
    if (!d.ok) { out.skip("kms_rotation", res, `key not readable: ${awsWhy(d.r)}`); continue; }
    const m = isObj(d.o.KeyMetadata) ? d.o.KeyMetadata : {};
    const spec = str(m.KeySpec) ?? str(m.CustomerMasterKeySpec);
    // Automatic rotation exists only for enabled, symmetric, customer-managed keys with AWS_KMS key material.
    if (m.KeyManager !== "CUSTOMER" || spec !== "SYMMETRIC_DEFAULT" || m.KeyState !== "Enabled" || m.Origin !== "AWS_KMS") continue;
    n++;
    const s = await aws.json(jsonReq("kms", region, "GetKeyRotationStatus", { KeyId: id }));
    if (!s.ok) { out.skip("kms_rotation", res, `rotation status not readable: ${awsWhy(s.r)}`); continue; }
    const on = s.o.KeyRotationEnabled === true;
    out.add("kms_rotation", res, on ? "pass" : "fail", `KeyRotationEnabled is ${on}${s.o.RotationPeriodInDays ? `, period ${s.o.RotationPeriodInDays} days` : ""}; true required`);
  }
  return n;
}

async function backupPlans(aws: Aws, out: Out, rr: string, region: string) {
  const plans: Record<string, unknown>[] = [];
  let next: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.json(restReq("backup", region, `backup.${region}.amazonaws.com`, "/backup/plans/", { maxResults: "100", ...(next ? { nextToken: next } : {}) }));
    if (!r.ok) return out.skip("backup_plans_exist", rr, `backup plans not readable: ${awsWhy(r.r)}`);
    plans.push(...arr(r.o.BackupPlansList).filter(isObj));
    next = str(r.o.NextToken) || undefined;
    if (!next) break;
  }
  out.add("backup_plans_exist", rr, plans.length ? "pass" : "fail",
    `${plans.length} AWS Backup plan(s)${plans.length ? ` (${plans.slice(0, 10).map((x) => j(x.BackupPlanName)).join(", ")})` : ""}; at least one required`);
}

/** Every item of an AWS Backup list call (REST, NextToken), or why it could not be read. */
async function backupList(aws: Aws, region: string, path: string, key: string, query: Record<string, string>): Promise<{ items: Record<string, unknown>[] } | { error: string }> {
  const all: Record<string, unknown>[] = [];
  let next: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.json(restReq("backup", region, `backup.${region}.amazonaws.com`, path, { maxResults: "1000", ...query, ...(next ? { nextToken: next } : {}) }));
    if (!r.ok) return { error: awsWhy(r.r) };
    all.push(...arr(r.o[key]).filter(isObj));
    next = str(r.o.NextToken) || undefined;
    if (!next) break;
  }
  return { items: all };
}
/** AWS Backup's REST JSON gives timestamps as epoch seconds; accept an ISO string too. */
const epoch = (v: unknown): number | undefined => (typeof v === "number" ? v * 1000 : typeof v === "string" && Number.isFinite(Date.parse(v)) ? Date.parse(v) : undefined);
const BAD_JOB = new Set(["FAILED", "ABORTED", "EXPIRED", "PARTIAL"]);

// ListBackupJobs (GET /backup-jobs/?createdAfter=…, backup:ListBackupJobs): for each resource, the latest job in the
// window must be COMPLETED. A failure followed by a completed job on the same resource is recovered, not failed.
async function backupJobs(aws: Aws, out: Out, rr: string, region: string, o: AwsOptions) {
  const since = new Date(o.now.getTime() - o.backupWindowDays * 86_400_000).toISOString();
  const r = await backupList(aws, region, "/backup-jobs/", "BackupJobs", { createdAfter: since });
  if ("error" in r) return out.skip("backup_jobs_succeeded", rr, `backup jobs not readable: ${r.error}`);
  const latest = new Map<string, { state: string; at: number }>();
  for (const job of r.items) {
    const res = str(job.ResourceArn) ?? str(job.BackupJobId) ?? "?", at = epoch(job.CreationDate) ?? 0, state = String(job.State ?? "");
    if (["CREATED", "PENDING", "RUNNING"].includes(state)) continue;
    const had = latest.get(res);
    if (!had || at > had.at) latest.set(res, { state, at });
  }
  if (!latest.size && await noProtectedResource(aws, region)) return out.skip("backup_jobs_succeeded", rr, "AWS Backup protects no resource in this region (ListProtectedResources is empty), so no job is due; a plan with no resource assignment backs up nothing");
  if (!latest.size) return out.add("backup_jobs_succeeded", rr, "fail", `no finished AWS Backup job since ${since.slice(0, 10)} (${o.backupWindowDays} days); at least one completed job per protected resource required`);
  const bad = [...latest.entries()].filter(([, v]) => BAD_JOB.has(v.state));
  const counts = new Map<string, number>();
  for (const v of latest.values()) counts.set(v.state, (counts.get(v.state) ?? 0) + 1);
  out.add("backup_jobs_succeeded", rr, bad.length ? "fail" : "pass",
    `${latest.size} resource(s) backed up since ${since.slice(0, 10)}; latest job by state: ${[...counts.entries()].map(([k, n]) => `${k} ${n}`).join(", ")}${bad.length ? `; not completed: ${bad.slice(0, 10).map(([k, v]) => `${k.split(":").slice(-2).join(":")} ${v.state}`).join(", ")}` : ""}; every resource's latest job COMPLETED required`);
}

// ListProtectedResources (GET /resources/, backup:ListProtectedResources; docs.aws.amazon.com/aws-backup/latest/devguide/
// API_ListProtectedResources.html, and "Assigning resources to a backup plan", docs.aws.amazon.com/aws-backup/latest/devguide/
// assigning-resources.html, both read 2026-11-30): AWS Backup backs up only what a plan's resource assignment names. With
// no protected resource, an empty job list is not a failure (P13, 2026-11-30: two plans with no assignment failed both
// checks on Sagentix's account). An unreadable answer keeps the old verdict.
async function noProtectedResource(aws: Aws, region: string): Promise<boolean> {
  const r = await backupList(aws, region, "/resources/", "Results", {});
  return !("error" in r) && r.items.length === 0;
}

// ListRestoreJobs (GET /restore-jobs/?createdAfter=…, backup:ListRestoreJobs): a restore that completed in the period is
// a restore test on record. AWS Backup restore testing plans write restore jobs too, so both count.
async function restoreJobs(aws: Aws, out: Out, rr: string, region: string, o: AwsOptions) {
  const since = new Date(o.now.getTime() - o.restoreTestDays * 86_400_000).toISOString();
  const r = await backupList(aws, region, "/restore-jobs/", "RestoreJobs", { createdAfter: since });
  if ("error" in r) return out.skip("restore_tested", rr, `restore jobs not readable: ${r.error}`);
  if (!r.items.length && await noProtectedResource(aws, region)) return out.skip("restore_tested", rr, "AWS Backup protects no resource in this region, so there is nothing for it to restore; a restore test done outside AWS Backup is a record to upload");
  const done = r.items.filter((x) => x.Status === "COMPLETED");
  const last = done.map((x) => epoch(x.CompletionDate) ?? epoch(x.CreationDate) ?? 0).sort((a, b) => b - a)[0];
  const types = [...new Set(done.map((x) => j(x.ResourceType)).filter(Boolean))].slice(0, 10);
  out.add("restore_tested", rr, done.length ? "pass" : "fail",
    done.length ? `${done.length} completed restore job(s) since ${since.slice(0, 10)}${types.length ? ` (${types.join(", ")})` : ""}; latest ${last ? new Date(last).toISOString().slice(0, 10) : "undated"}; ${r.items.length - done.length} other(s)`
      : `no completed restore job since ${since.slice(0, 10)} (${o.restoreTestDays} days; ${r.items.length} restore job(s) in other states); a restore test in the period required, or record one done outside AWS Backup`);
}

// ── Network ─────────────────────────────────────────────────────────────────────────────────────

/** Every item of an EC2 Describe call that pages with NextToken. */
async function ec2List(aws: Aws, region: string, action: string, set: string, params: Record<string, string> = {}): Promise<{ items: XNode[] } | { error: string }> {
  const all: XNode[] = [];
  let next: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const req: AwsRequest = queryReq("ec2", region, action, EC2_V, { MaxResults: "1000", ...params, ...(next ? { NextToken: next } : {}) });
    const r = await aws.xml(req);
    if (!r.ok) return { error: awsWhy(r.r) };
    const top = r.x.kids[0];
    all.push(...items(path(top, set)));
    next = kidText(top, "nextToken") || undefined;
    if (!next) break;
  }
  return { items: all };
}

const OPEN = new Set(["0.0.0.0/0", "::/0"]);

/** Admin ports (22, 3389) an ingress permission opens to the whole internet. */
export function openAdminPorts(perm: XNode): number[] {
  const proto = kidText(perm, "ipProtocol") ?? "";
  if (proto !== "-1" && proto !== "tcp" && proto !== "6") return [];
  const cidrs = [...items(path(perm, "ipRanges")).map((r) => kidText(r, "cidrIp")), ...items(path(perm, "ipv6Ranges")).map((r) => kidText(r, "cidrIpv6"))];
  if (!cidrs.some((c) => c && OPEN.has(c))) return [];
  if (proto === "-1") return [...ADMIN_PORTS];
  const from = Number(kidText(perm, "fromPort") ?? 0), to = Number(kidText(perm, "toPort") ?? 65535);
  return rangeHits(from, to, ADMIN_PORTS);
}

async function securityGroups(aws: Aws, out: Out, rr: string, region: string) {
  const sgs = await ec2List(aws, region, "DescribeSecurityGroups", "securityGroupInfo");
  if ("error" in sgs) return out.skip("sg_no_open_admin_ports", rr, `security groups not listable: ${sgs.error}`);
  if (!sgs.items.length) return out.skip("sg_no_open_admin_ports", rr, "no security group in the region");
  for (const g of sgs.items) {
    const open = [...new Set(items(path(g, "ipPermissions")).flatMap(openAdminPorts))].sort((a, b) => a - b);
    out.add("sg_no_open_admin_ports", `security group ${region}/${kidText(g, "groupId") ?? "?"}`, open.length ? "fail" : "pass",
      open.length ? `ingress from 0.0.0.0/0 or ::/0 allows port(s) ${open.join(", ")}` : "no ingress rule opens 22 or 3389 to 0.0.0.0/0 or ::/0");
  }
}

// ── Patching ────────────────────────────────────────────────────────────────────────────────────

// Each running EC2 instance against Systems Manager Patch Manager's last scan. AWS Systems Manager API Reference,
// ListResourceComplianceSummaries and ResourceComplianceSummaryItem (docs.aws.amazon.com/systems-manager/latest/
// APIReference/API_ListResourceComplianceSummaries.html, read 2026-10-26): MaxResults 1 to 50, NextToken, items with
// ResourceId, ComplianceType, Status COMPLIANT | NON_COMPLIANT and NonCompliantSummary.NonCompliantCount; the filter
// Key=ComplianceType,Values=Patch,Type=EQUAL is the AWS CLI reference's own example (docs.aws.amazon.com/cli/latest/
// reference/ssm/list-resource-compliance-summaries.html, read 2026-10-26). Running instances come from EC2
// DescribeInstances with Filter instance-state-name=running (API_DescribeInstances.html, read 2026-10-26). An instance
// with no Patch summary was never scanned by Patch Manager (or is not a managed node), so nothing shows it is patched.
async function patchCompliance(aws: Aws, out: Out, rr: string, region: string) {
  const res = await ec2List(aws, region, "DescribeInstances", "reservationSet", { "Filter.1.Name": "instance-state-name", "Filter.1.Value.1": "running" });
  if ("error" in res) return out.skip("ssm_patch_compliance", rr, `EC2 instances not listable: ${res.error}`);
  const instances = res.items.flatMap((r) => items(path(r, "instancesSet"))).map((i) => kidText(i, "instanceId")).filter((x): x is string => !!x);
  if (!instances.length) return out.skip("ssm_patch_compliance", rr, "no running EC2 instance in the region");
  const patch = new Map<string, Record<string, unknown>>();
  let next: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.json(jsonReq("ssm", region, "ListResourceComplianceSummaries", {
      Filters: [{ Key: "ComplianceType", Values: ["Patch"], Type: "EQUAL" }], MaxResults: 50, ...(next ? { NextToken: next } : {}),
    }));
    if (!r.ok) return out.skip("ssm_patch_compliance", rr, `Systems Manager patch compliance not readable: ${awsWhy(r.r)}`);
    for (const i of arr(r.o.ResourceComplianceSummaryItems).filter(isObj)) if (i.ComplianceType === "Patch" && str(i.ResourceId)) patch.set(String(i.ResourceId), i);
    next = str(r.o.NextToken) || undefined;
    if (!next) break;
  }
  for (const id of instances) {
    const s = patch.get(id);
    const resource = `ec2 instance ${region}/${id}`;
    if (!s) { out.add("ssm_patch_compliance", resource, "fail", "running, but Systems Manager has no Patch compliance for it (not a managed node, or never scanned by Patch Manager); COMPLIANT required"); continue; }
    const missing = isObj(s.NonCompliantSummary) ? Number(s.NonCompliantSummary.NonCompliantCount ?? 0) : 0;
    const when = isObj(s.ExecutionSummary) && typeof s.ExecutionSummary.ExecutionTime === "number" ? new Date(s.ExecutionSummary.ExecutionTime * 1000).toISOString().slice(0, 10) : "unknown";
    out.add("ssm_patch_compliance", resource, s.Status === "COMPLIANT" ? "pass" : "fail",
      `Patch compliance ${j(s.Status)}, ${missing} non-compliant patch(es), overall severity ${j(s.OverallSeverity ?? null)}, last scan ${when}; COMPLIANT required`);
  }
}
