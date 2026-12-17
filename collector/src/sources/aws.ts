// AWS: the credentials' account, or every account of the AWS Organization with --aws-org-role, in the
// regions of --aws-regions. Credentials come from the environment (see aws/api.ts envCredentials) and may
// assume --aws-role-arn first. Every call is a signed read; no SDK.

import { pool } from "../pool.ts";
import type { Environment, OptionValue, Result, Source } from "../types.ts";
import { AWS_SECRET_ENVS, Aws, assumeRole, callerAccount, envCredentials, fetchAwsTransport, type AwsTransport } from "./aws/api.ts";
import { AWS_CHECKS, DEFAULT_BACKUP_WINDOW_DAYS, DEFAULT_INACTIVE_DAYS, DEFAULT_KEY_MAX_AGE_DAYS, DEFAULT_RESTORE_TEST_DAYS, accountChecks } from "./aws/checks.ts";
import { DEFAULT_ENVIRONMENT_TAG, Environments, parseEnvironments } from "./aws/environments.ts";
import { orgAccounts } from "./aws/org.ts";
import { DEFAULT_DRIFT_MAX_DAYS, DEFAULT_SESSION_MAX_HOURS } from "./aws/services.ts";
import { allSkipped, list, optStr, scrub } from "./shared-cloud.ts";

export const DEFAULT_AWS_REGION = "us-east-1";
/** Accounts of an organization read at the same time. */
const ACCOUNTS_AT_ONCE = 4;

const regionsOf = (opts: Record<string, OptionValue>, env: NodeJS.ProcessEnv) => {
  const r = list(opts["aws-regions"]);
  return r.length ? r : [env.AWS_REGION || env.AWS_DEFAULT_REGION || DEFAULT_AWS_REGION];
};

/** A positive number of days from an option, or the default. */
const posDays = (v: unknown, d: number) => { const n = Number(typeof v === "string" ? v : NaN); return Number.isFinite(n) && n > 0 ? n : d; };

export const aws: Source = {
  name: "aws",
  options: {
    "aws-regions": { type: "string", multiple: true, help: "AWS regions to check, comma-separated (default AWS_REGION, else us-east-1); the first is the home region" },
    "aws-role-arn": { type: "string", help: "IAM role to assume with the environment's credentials before reading (read-only role)" },
    "aws-external-id": { type: "string", help: "external id for --aws-role-arn" },
    "aws-key-max-age-days": { type: "string", help: `oldest an active IAM access key may be (default ${DEFAULT_KEY_MAX_AGE_DAYS})` },
    "aws-inactive-days": { type: "string", help: `days an IAM user's password and active keys may go unused (default ${DEFAULT_INACTIVE_DAYS})` },
    "aws-backup-window-days": { type: "string", help: `days of AWS Backup jobs read; each resource's latest must be COMPLETED (default ${DEFAULT_BACKUP_WINDOW_DAYS})` },
    "aws-restore-test-days": { type: "string", help: `days within which a completed restore job must exist (default ${DEFAULT_RESTORE_TEST_DAYS})` },
    "aws-org-role": { type: "string", help: "read every active account of the AWS Organization through the role of this name in each one (run from the management account or a delegated administrator)" },
    "aws-environments": { type: "string", multiple: true, help: "what each account is for, comma-separated: 111122223333=production,444455556666=staging (production, staging, test, or another word, kept as \"other\")" },
    "aws-environment-tag": { type: "string", help: `tag key that names the environment of an account or a resource (default ${DEFAULT_ENVIRONMENT_TAG})` },
    "aws-session-max-hours": { type: "string", help: `longest session an IAM Identity Center permission set may give (default ${DEFAULT_SESSION_MAX_HOURS})` },
    "aws-drift-max-days": { type: "string", help: `days within which each CloudFormation stack must have been checked for drift (default ${DEFAULT_DRIFT_MAX_DAYS})` },
  },
  emits: AWS_CHECKS.map((c) => `aws.${c}`),
  describe(opts) {
    const r = list(opts["aws-regions"]);
    return `${optStr(opts["aws-org-role"]) ? `the AWS Organization's accounts through role ${optStr(opts["aws-org-role"])}` : "the credentials' AWS account"} / regions ${r.length ? r.join(",") : "default"}${typeof opts["aws-role-arn"] === "string" ? ` / role ${opts["aws-role-arn"]}` : ""}`;
  },
  validate(opts) {
    const { bad } = parseEnvironments(list(opts["aws-environments"]));
    if (bad.length) return `--aws-environments takes <12-digit account id>=<environment>, not ${bad.slice(0, 3).map((b) => JSON.stringify(b)).join(", ")}`;
    const role = optStr(opts["aws-org-role"]);
    return role && !/^[\w+=,.@/-]{1,128}$/.test(role) ? "--aws-org-role takes the role's name, without its ARN" : undefined;
  },
  async run(ctx) {
    const regions = regionsOf(ctx.opts, ctx.env);
    const skipAll = (reason: string): Result[] => allSkipped("aws", AWS_CHECKS, "aws account (unknown)", reason);
    const injected = ctx.clients.aws as AwsTransport | null | undefined;
    let transport: AwsTransport;
    const secrets: (string | undefined)[] = AWS_SECRET_ENVS.map((n) => ctx.env[n]);
    if (injected === null) return skipAll("no AWS credentials");
    if (injected) transport = injected;
    else {
      const c = await envCredentials(ctx.env, regions[0]);
      if (!c) return skipAll("no AWS credentials: set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY (aws-actions/configure-aws-credentials does) or AWS_ROLE_ARN with AWS_WEB_IDENTITY_TOKEN_FILE");
      if ("error" in c) return skipAll(c.error);
      secrets.push(c.secretAccessKey, c.sessionToken);
      transport = fetchAwsTransport(c);
    }
    const roleArn = typeof ctx.opts["aws-role-arn"] === "string" ? ctx.opts["aws-role-arn"] : undefined;
    if (roleArn) {
      const extId = typeof ctx.opts["aws-external-id"] === "string" ? ctx.opts["aws-external-id"] : undefined;
      const c = await assumeRole(new Aws(transport).t, regions[0], roleArn, extId);
      if ("error" in c) return scrub(skipAll(c.error), secrets);
      secrets.push(c.secretAccessKey, c.sessionToken, extId);
      if (!injected) transport = fetchAwsTransport(c);
    }
    const api = new Aws(transport);
    const who = await callerAccount(api, regions[0]);
    if ("error" in who) return scrub(skipAll(`the credentials' account is unknown (sts:GetCallerIdentity: ${who.error})`), secrets);
    const days = Number(ctx.opts["aws-key-max-age-days"] ?? DEFAULT_KEY_MAX_AGE_DAYS);
    const idle = Number(ctx.opts["aws-inactive-days"] ?? DEFAULT_INACTIVE_DAYS);
    const tag = optStr(ctx.opts["aws-environment-tag"]) ?? DEFAULT_ENVIRONMENT_TAG;
    const named = parseEnvironments(list(ctx.opts["aws-environments"])).accounts;
    const orgRole = optStr(ctx.opts["aws-org-role"]);
    // aws.accounts: one Identity Center list per identity store across every account read (aws/accounts.ts).
    const identityStoresSeen = new Set<string>();
    const check = (a: Aws, account: string, environments: ReadonlyMap<string, Environment>) => accountChecks(a, account, {
      regions, keyMaxAgeDays: Number.isFinite(days) && days > 0 ? days : DEFAULT_KEY_MAX_AGE_DAYS,
      inactiveDays: Number.isFinite(idle) && idle > 0 ? idle : DEFAULT_INACTIVE_DAYS, now: ctx.now,
      backupWindowDays: posDays(ctx.opts["aws-backup-window-days"], DEFAULT_BACKUP_WINDOW_DAYS), restoreTestDays: posDays(ctx.opts["aws-restore-test-days"], DEFAULT_RESTORE_TEST_DAYS),
      environments: new Environments(account, environments), environmentTag: tag,
      sessionMaxHours: posDays(ctx.opts["aws-session-max-hours"], DEFAULT_SESSION_MAX_HOURS), driftMaxDays: posDays(ctx.opts["aws-drift-max-days"], DEFAULT_DRIFT_MAX_DAYS),
      listCtx: { opts: ctx.opts, now: ctx.now }, identityStoresSeen, orgRun: !!orgRole,
    });
    if (!orgRole) return scrub(await check(api, who.account, named), secrets);

    const org = await orgAccounts(api, tag);
    if ("error" in org) return scrub(allSkipped("aws", AWS_CHECKS, `aws account ${who.account}`, org.error), secrets);
    if (org.closed) ctx.warn(`aws: ${org.closed} account(s) of the organization are not active and were not read`);
    // The list given at setup wins over an account's tag.
    const environments = new Map([...org.accounts.flatMap((a) => (a.environment ? [[a.id, a.environment] as const] : [])), ...named]);
    const runs = await pool(org.accounts, ACCOUNTS_AT_ONCE, async ({ id }) => {
      // The credentials' own account needs no role (a service-managed StackSet never deploys one to the management account).
      if (id === who.account) return check(api, id, environments);
      const c = await assumeRole(api.t, regions[0], `arn:aws:iam::${id}:role/${orgRole}`, optStr(ctx.opts["aws-external-id"]));
      if ("error" in c) return allSkipped("aws", AWS_CHECKS, `aws account ${id}`, c.error);
      secrets.push(c.secretAccessKey, c.sessionToken);
      // "rds instance <region>/<name>" names no account, and two accounts may well hold an "app" in one region: the name is
      // kept as it was for the collector's own account, and says which account for the others.
      return (await check(new Aws(transport.as?.(c) ?? fetchAwsTransport(c)), id, environments))
        .map((r) => (r.resource.startsWith("rds instance ") ? { ...r, resource: `${r.resource} (account ${id})` } : r));
    });
    const results = runs.flatMap((r, i) => (r.status === "fulfilled" ? r.value
      : allSkipped("aws", AWS_CHECKS, `aws account ${org.accounts[i].id}`, `the account's checks stopped: ${(r.reason as Error)?.message ?? "unknown error"}`)));
    return scrub(results, secrets);
  },
};
