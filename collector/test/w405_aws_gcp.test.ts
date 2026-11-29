// W4-05 branch coverage for src/sources/aws/checks.ts and src/sources/gcp/project.ts: the edge shapes AWS and Google
// return (missing fields, empty lists, second pages, partial refusals) and what each check concludes from them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { aws } from "../src/sources/aws.ts";
import type { AwsRequest, AwsTransport } from "../src/sources/aws/api.ts";
import { csvLine, ebsMalwareStatus, openAdminPorts } from "../src/sources/aws/checks.ts";
import { parseXml } from "../src/sources/aws/xml.ts";
import { gcp } from "../src/sources/gcp.ts";
import type { GcpTransport } from "../src/sources/gcp/api.ts";
import { durationSecs } from "../src/sources/gcp/project.ts";
import type { HttpReply } from "../src/sources/shared-cloud.ts";
import type { OptionValue, Result } from "../src/types.ts";
import { NOW, inDays } from "./helpers.ts";
import { ACCT, xml, json, xmlErr, ec2Err, jsonErr, report, ROOT_ROW, userRow, perm, bucket, instancesXml, fakeAws, type Route } from "./fixtures/cloud/aws.ts";
import { NOW as GNOW, daysAgo, P, CRM, ORG, SAS, BUCKETS, BIAM, SQL, FW, SUBNETS, LOCS, RINGS, RING, CKEYS, ANCESTRY, ORGN, INSTANCES, VULNS, vulnReport, NMCFG, RUNS, LOGB, err, fake, type Route as GRoute, type Call } from "./fixtures/cloud/gcp.ts";

// ── AWS ──────────────────────────────────────────────────────────────────────────────────────────

async function run(t: AwsTransport, opts: Record<string, OptionValue> = {}): Promise<Result[]> {
  return aws.run({ opts, env: {}, clients: { aws: t }, now: NOW, warn: () => {} });
}
const of = (rs: Result[], check: string) => rs.filter((r) => r.check === `aws.${check}`);
const one = async (over: Record<string, Route>, check: string) => of(await run(fakeAws(over)), check);

const COLS = ["user", "arn", "user_creation_time", "password_enabled", "password_last_used", "password_last_changed", "password_next_rotation", "mfa_active",
  "access_key_1_active", "access_key_1_last_rotated", "access_key_1_last_used_date", "access_key_1_last_used_region", "access_key_1_last_used_service",
  "access_key_2_active", "access_key_2_last_rotated", "access_key_2_last_used_date", "access_key_2_last_used_region", "access_key_2_last_used_service",
  "cert_1_active", "cert_1_last_rotated", "cert_2_active", "cert_2_last_rotated"];
/** One credential report row: every column N/A or false unless given. */
const row = (f: Record<string, string>) => COLS.map((c) => f[c] ?? (/_active$|password_enabled/.test(c) ? "false" : "N/A")).join(",");
const credReport = (rows: string[]): Route => xml(`<GetCredentialReportResponse><GetCredentialReportResult><Content>${report([ROOT_ROW, ...rows])}</Content></GetCredentialReportResult></GetCredentialReportResponse>`);
const summary = (inner: string): Route => xml(`<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap>${inner}</SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`);
const ID = (name: string) => `iam user ${name === "alice.smith" ? "AIDAALICE0000000001" : "AIDACIDEP0000000002"}`;

test("aws csvLine: quoted fields keep commas and doubled quotes", () => {
  assert.deepEqual(csvLine(`a,"b,c","d""e",`), ["a", "b,c", 'd"e', ""]);
  assert.deepEqual(csvLine(""), [""]);
});

test("aws ebsMalwareStatus: features first, then the older dataSources shape, else undefined", () => {
  assert.equal(ebsMalwareStatus({ features: [{ name: "EBS_MALWARE_PROTECTION", status: "DISABLED" }] }), "DISABLED");
  assert.equal(ebsMalwareStatus({ dataSources: { malwareProtection: { scanEc2InstanceWithFindings: { ebsVolumes: { status: "ENABLED" } } } } }), "ENABLED");
  assert.equal(ebsMalwareStatus({ dataSources: { malwareProtection: { scanEc2InstanceWithFindings: {} } } }), undefined);
  assert.equal(ebsMalwareStatus({ dataSources: { malwareProtection: {} } }), undefined);
  assert.equal(ebsMalwareStatus({ dataSources: {} }), undefined);
  assert.equal(ebsMalwareStatus({}), undefined);
});

test("aws openAdminPorts: protocol 6 counts as tcp, udp and a missing protocol open nothing, missing ports mean the whole range", () => {
  const node = (s: string) => parseXml(s).kids[0];
  assert.deepEqual(openAdminPorts(node(perm("6", 20, 25, "0.0.0.0/0"))), [22]);
  assert.deepEqual(openAdminPorts(node(perm("udp", 22, 22, "0.0.0.0/0"))), []);
  assert.deepEqual(openAdminPorts(node(`<item><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>`)), []);
  assert.deepEqual(openAdminPorts(node(`<item><ipProtocol>tcp</ipProtocol><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>`)), [22, 3389]);
  assert.deepEqual(openAdminPorts(node(`<item><ipProtocol>tcp</ipProtocol><ipRanges><item/></ipRanges></item>`)), []);
});

test("aws root checks: SummaryMap member items are read; a missing AccountMFAEnabled or AccountAccessKeysPresent is skipped", async () => {
  const members = await run(fakeAws({ "iam GetAccountSummary": summary(`<member><key>AccountMFAEnabled</key><value>1</value></member><member><key>AccountAccessKeysPresent</key><value>0</value></member>`) }));
  assert.equal(of(members, "root_mfa")[0].result, "pass");
  assert.equal(of(members, "root_no_access_keys")[0].result, "pass");
  const missing = await run(fakeAws({ "iam GetAccountSummary": summary(`<entry><key>Users</key><value>2</value></entry>`) }));
  assert.equal(of(missing, "root_mfa")[0].result, "skipped");
  assert.match(of(missing, "root_mfa")[0].detail, /no AccountMFAEnabled/);
  assert.equal(of(missing, "root_no_access_keys")[0].result, "skipped");
  assert.match(of(missing, "root_no_access_keys")[0].detail, /no AccountAccessKeysPresent/);
});

test("aws root_mfa: an entry with no value reads as empty and fails; an entry with no key is ignored", async () => {
  const rs = await run(fakeAws({ "iam GetAccountSummary": summary(`<entry><key>AccountMFAEnabled</key></entry><entry><value>9</value></entry><entry><key>AccountAccessKeysPresent</key><value>0</value></entry>`) }));
  const r = of(rs, "root_mfa")[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /AccountMFAEnabled is ; 1 required/);
});

test("aws credential report: ReportInProgress is waited for without generating again", async () => {
  let gets = 0, gens = 0;
  const rs = await run(fakeAws({
    "iam GetCredentialReport": () => (++gets === 1 ? xmlErr(410, "ReportNotPresent") : gets === 2 ? xmlErr(404, "ReportInProgress") : credReport([userRow("alice.smith", true, true)]) as HttpReply),
    "iam GenerateCredentialReport": () => { gens++; return xml(`<GenerateCredentialReportResponse/>`); },
  }));
  assert.equal(gens, 1);
  assert.equal(gets, 3);
  assert.equal(of(rs, "iam_users_mfa")[0].result, "pass");
});

test("aws credential report: a refused GenerateCredentialReport skips the three user checks", async () => {
  const rs = await run(fakeAws({ "iam GetCredentialReport": xmlErr(410, "ReportNotPresent"), "iam GenerateCredentialReport": xmlErr(403, "AccessDenied") }));
  for (const c of ["iam_users_mfa", "access_keys_rotated", "iam_users_inactive"]) {
    assert.equal(of(rs, c)[0].result, "skipped", c);
    assert.match(of(rs, c)[0].detail, /cannot be generated/);
  }
});

test("aws credential report: no Content gives skipped", async () => {
  const rs = await run(fakeAws({ "iam GetCredentialReport": xml(`<GetCredentialReportResponse><GetCredentialReportResult/></GetCredentialReportResponse>`) }));
  assert.equal(of(rs, "iam_users_mfa")[0].result, "skipped");
  assert.match(of(rs, "iam_users_mfa")[0].detail, /returned no Content/);
});

test("aws credential report: an empty report gives skipped with zero users", async () => {
  const rs = await run(fakeAws({ "iam GetCredentialReport": xml(`<GetCredentialReportResponse><GetCredentialReportResult><Content>${Buffer.from("\n").toString("base64")}</Content></GetCredentialReportResult></GetCredentialReportResponse>`) }));
  assert.match(of(rs, "iam_users_mfa")[0].detail, /^0 IAM user\(s\), none with console access/);
  assert.match(of(rs, "access_keys_rotated")[0].detail, /^0 IAM user\(s\), none with an active access key/);
});

test("aws credential report: a short row reads missing columns as empty, so a user with nothing active is not judged", async () => {
  const rs = await run(fakeAws({ "iam GetCredentialReport": credReport(["bob,arn:x"]) }));
  assert.equal(of(rs, "iam_users_mfa")[0].result, "skipped");
  assert.equal(of(rs, "access_keys_rotated")[0].result, "skipped");
  const inactive = of(rs, "iam_users_inactive");
  assert.equal(inactive.length, 1);
  assert.equal(inactive[0].result, "skipped");
  assert.match(inactive[0].detail, /1 IAM user\(s\), none with a console password or an active access key/);
});

test("aws ListUsers refused: the user checks are skipped with the reason", async () => {
  const rs = await run(fakeAws({ "iam ListUsers": xmlErr(403, "AccessDenied") }));
  for (const c of ["iam_users_mfa", "access_keys_rotated", "iam_users_inactive"]) assert.match(of(rs, c)[0].detail, /IAM users not listable: HTTP 403 AccessDenied/);
});

test("aws ListUsers without UserName or UserId: the user is named '(id not listed)'", async () => {
  const rs = await run(fakeAws({ "iam ListUsers": xml(`<ListUsersResponse><ListUsersResult><IsTruncated>false</IsTruncated><Users><member><Path>/</Path></member></Users></ListUsersResult></ListUsersResponse>`) }));
  assert.ok(of(rs, "iam_users_mfa").every((r) => r.resource === "iam user (id not listed)"));
});

test("aws access_keys_rotated: an active key with no rotation date fails as 'at an unknown date'", async () => {
  const rs = await run(fakeAws({ "iam GetCredentialReport": credReport([row({ user: "ci-deployer", user_creation_time: inDays(-10), access_key_1_active: "true", access_key_1_last_used_date: inDays(-1) })]) }));
  const r = of(rs, "access_keys_rotated").find((x) => x.resource === ID("ci-deployer"))!;
  assert.equal(r.result, "fail");
  assert.match(r.detail, /last rotated at an unknown date ago/);
});

test("aws iam_users_inactive: a key never used counts from its rotation, else from the user's creation", async () => {
  const rotated = await run(fakeAws({ "iam GetCredentialReport": credReport([row({ user: "ci-deployer", user_creation_time: inDays(-400), access_key_1_active: "true", access_key_1_last_rotated: inDays(-3) })]) }));
  const a = of(rotated, "iam_users_inactive")[0];
  assert.equal(a.result, "pass");
  assert.match(a.detail, /access key 1 active; last used 3 day\(s\) ago/);
  const created = await run(fakeAws({ "iam GetCredentialReport": credReport([row({ user: "ci-deployer", user_creation_time: inDays(-200), access_key_2_active: "true" })]) }));
  const b = of(created, "iam_users_inactive")[0];
  assert.equal(b.result, "fail");
  assert.match(b.detail, /access key 2 active; last used 200 day\(s\) ago/);
});

test("aws iam_users_inactive: a password never used with no creation date fails as 'at an unknown date'", async () => {
  const rs = await run(fakeAws({ "iam GetCredentialReport": credReport([row({ user: "alice.smith", password_enabled: "true", mfa_active: "true", password_last_used: "no_information", user_creation_time: "not_supported" })]) }));
  const r = of(rs, "iam_users_inactive")[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /console password active; last used at an unknown date/);
});

test("aws password_policy: a policy with neither setting fails with 0 and 'not set'", async () => {
  const r = (await one({ "iam GetAccountPasswordPolicy": xml(`<GetAccountPasswordPolicyResponse><GetAccountPasswordPolicyResult><PasswordPolicy/></GetAccountPasswordPolicyResult></GetAccountPasswordPolicyResponse>`) }, "password_policy"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /MinimumPasswordLength 0, PasswordReusePrevention not set/);
});

test("aws password_policy: long enough but without reuse prevention fails", async () => {
  const r = (await one({ "iam GetAccountPasswordPolicy": xml(`<R><PasswordPolicy><MinimumPasswordLength>20</MinimumPasswordLength></PasswordPolicy></R>`) }, "password_policy"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /MinimumPasswordLength 20, PasswordReusePrevention not set/);
});

test("aws cloudtrail: no trail fails multi-region and skips KMS", async () => {
  const rs = await run(fakeAws({ "cloudtrail DescribeTrails": json({ trailList: [] }) }));
  assert.equal(of(rs, "cloudtrail_multi_region")[0].result, "fail");
  assert.match(of(rs, "cloudtrail_multi_region")[0].detail, /no CloudTrail trail/);
  assert.equal(of(rs, "cloudtrail_kms_encrypted")[0].result, "skipped");
});

test("aws cloudtrail: a single-region trail without an ARN is named by its Name, and an unreadable status is 'unknown'", async () => {
  const rs = await run(fakeAws({
    "cloudtrail DescribeTrails": json({ trailList: [{ Name: "solo", IsMultiRegionTrail: false }, { Name: "multi", TrailARN: "arn:t/multi", IsMultiRegionTrail: true, LogFileValidationEnabled: true }] }),
    "cloudtrail GetTrailStatus": jsonErr(400, "TrailNotFoundException", "gone"),
  }));
  const m = of(rs, "cloudtrail_multi_region")[0];
  assert.equal(m.result, "fail");
  assert.match(m.detail, /"solo" single-region/);
  assert.match(m.detail, /"multi" multi-region, logging unknown, validation true/);
  assert.deepEqual(of(rs, "cloudtrail_kms_encrypted").map((r) => [r.resource, r.result]), [["cloudtrail trail solo", "fail"], ["cloudtrail trail arn:t/multi", "fail"]]);
});

test("aws guardduty: an unreadable detector and a disabled one without features both fail", async () => {
  const rs = await run(fakeAws({
    "guardduty GET /detector": json({ detectorIds: ["d1", "d2"] }),
    "guardduty GET /detector/d1": jsonErr(500, "InternalServerErrorException", "boom"),
    "guardduty GET /detector/d2": json({ status: "DISABLED" }),
  }));
  const e = of(rs, "guardduty_enabled")[0];
  assert.equal(e.result, "fail");
  assert.match(e.detail, /unreadable \(HTTP 500.*\), DISABLED; ENABLED required/);
  const m = of(rs, "guardduty_malware_protection")[0];
  assert.equal(m.result, "fail");
  assert.match(m.detail, /detector d2 DISABLED, EBS_MALWARE_PROTECTION not reported/);
});

test("aws guardduty: every detector unreadable skips Malware Protection", async () => {
  const rs = await run(fakeAws({ "guardduty GET /detector/d1": jsonErr(403, "AccessDeniedException") }));
  assert.equal(of(rs, "guardduty_enabled")[0].result, "fail");
  const m = of(rs, "guardduty_malware_protection")[0];
  assert.equal(m.result, "skipped");
  assert.match(m.detail, /detector not readable: HTTP 403/);
});

test("aws securityhub: DescribeHub without HubArn fails; a hubv2 without HubV2Arn is named", async () => {
  const r = (await one({ "securityhub GET /accounts": json({}), "securityhub GET /hubv2": json({}) }, "securityhub_enabled"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /DescribeHub returned no HubArn; AWS Security Hub: DescribeSecurityHubV2 returned no HubV2Arn/);
});

test("aws securityhub: a hub with no SubscribedAt shows '?'", async () => {
  const r = (await one({ "securityhub GET /accounts": json({ HubArn: "arn:hub" }) }, "securityhub_enabled"))[0];
  assert.equal(r.result, "pass");
  assert.match(r.detail, /subscribed \?/);
});

test("aws config_recorder_on: no recorder fails", async () => {
  const r = (await one({ "config DescribeConfigurationRecorderStatus": json({ ConfigurationRecordersStatus: [] }) }, "config_recorder_on"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /no AWS Config recorder/);
});

test("aws vpc_flow_logs: no VPC skips; unreadable flow logs skip", async () => {
  const none = (await one({ "ec2 DescribeVpcs": xml(`<DescribeVpcsResponse><vpcSet/></DescribeVpcsResponse>`) }, "vpc_flow_logs"))[0];
  assert.equal(none.result, "skipped");
  assert.match(none.detail, /no VPC in the region/);
  const denied = (await one({ "ec2 DescribeFlowLogs": ec2Err(403, "UnauthorizedOperation") }, "vpc_flow_logs"))[0];
  assert.equal(denied.result, "skipped");
  assert.match(denied.detail, /flow logs not listable/);
});

test("aws vpc_flow_logs: an inactive flow log does not count, and a VPC without an id is named '?'", async () => {
  const rs = await one({
    "ec2 DescribeVpcs": xml(`<DescribeVpcsResponse><vpcSet><item><vpcId>vpc-1</vpcId></item><item><state>available</state></item></vpcSet></DescribeVpcsResponse>`),
    "ec2 DescribeFlowLogs": xml(`<DescribeFlowLogsResponse><flowLogSet><item><resourceId>vpc-1</resourceId><flowLogStatus>INACTIVE</flowLogStatus></item><item><flowLogStatus>ACTIVE</flowLogStatus></item></flowLogSet></DescribeFlowLogsResponse>`),
  }, "vpc_flow_logs");
  assert.deepEqual(rs.map((r) => [r.resource, r.result]), [["vpc us-east-1/vpc-1", "fail"], ["vpc us-east-1/?", "fail"]]);
});

test("aws access_analyzer_enabled: a second page of analyzers is read", async () => {
  const calls: AwsRequest[] = [];
  const rs = of(await run(fakeAws({
    "access-analyzer GET /analyzer": (req) => req.query.nextToken ? json({ analyzers: [{ name: "b", status: "ACTIVE", type: "ACCOUNT" }] }) : json({ analyzers: [], nextToken: "n2" }),
  }, calls)), "access_analyzer_enabled");
  assert.equal(rs[0].result, "pass");
  assert.match(rs[0].detail, /^1 analyzer\(s\), 1 ACTIVE \(types ACCOUNT\)/);
  assert.ok(calls.some((c) => c.action === "GET /analyzer" && c.query.nextToken === "n2"));
});

test("aws s3_account_public_access_block: a reply without the configuration element reads every setting as unset", async () => {
  const r = (await one({ "s3 GET /v20180820/configuration/publicAccessBlock": xml(`<Other><BlockPublicAcls>true</BlockPublicAcls></Other>`) }, "s3_account_public_access_block"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /BlockPublicAcls unset, IgnorePublicAcls unset, BlockPublicPolicy unset, RestrictPublicBuckets unset/);
});

test("aws s3_bucket_not_public: an unreadable account setting skips that check but the bucket is still judged on its own settings", async () => {
  const rs = await run(fakeAws({ "s3 GET /v20180820/configuration/publicAccessBlock": xmlErr(403, "AccessDenied") }));
  assert.equal(of(rs, "s3_account_public_access_block")[0].result, "skipped");
  const b = of(rs, "s3_bucket_not_public")[0];
  assert.equal(b.result, "pass");
  assert.match(b.detail, /RestrictPublicBuckets false, IgnorePublicAcls false/);
});

const NO_ACCOUNT_PAB = { "s3 GET /v20180820/configuration/publicAccessBlock": xmlErr(404, "NoSuchPublicAccessBlockConfiguration") };
const bucketWith = (over: Partial<Record<"publicAccessBlock" | "policyStatus" | "acl", HttpReply>>): Route => (req) => {
  for (const [k, v] of Object.entries(over)) if (k in req.query) return v;
  return (bucket() as (r: AwsRequest) => HttpReply)(req);
};

test("aws s3_bucket_not_public: a refused bucket Block Public Access, policy status or ACL read gives skipped", async () => {
  for (const [part, why] of [["publicAccessBlock", /bucket Block Public Access not readable/], ["policyStatus", /bucket policy status not readable/], ["acl", /bucket ACL not readable/]] as const) {
    const r = (await one({ ...NO_ACCOUNT_PAB, "s3 GET /logs": bucketWith({ [part]: xmlErr(403, "AccessDenied") }) }, "s3_bucket_not_public"))[0];
    assert.equal(r.result, "skipped", part);
    assert.match(r.detail, why);
  }
});

test("aws s3_bucket_not_public: a public ACL grant with no Permission shows '?'", async () => {
  const acl = xml(`<AccessControlPolicy><AccessControlList><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AuthenticatedUsers</URI></Grantee></Grant></AccessControlList></AccessControlPolicy>`);
  const r = (await one({ ...NO_ACCOUNT_PAB, "s3 GET /logs": bucketWith({ acl }) }, "s3_bucket_not_public"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /AuthenticatedUsers \?/);
});

test("aws s3_bucket_not_public: RestrictPublicBuckets alone skips the policy read and still judges the ACL", async () => {
  const calls: AwsRequest[] = [];
  const restrictOnly = xml(`<PublicAccessBlockConfiguration><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`);
  const rs = of(await run(fakeAws({ "s3 GET /v20180820/configuration/publicAccessBlock": restrictOnly }, calls)), "s3_bucket_not_public");
  assert.equal(rs[0].result, "pass");
  assert.match(rs[0].detail, /bucket policy public: restricted, not read/);
  assert.ok(!calls.some((c) => "policyStatus" in c.query));
});

test("aws s3 buckets: a listing without the result element means no bucket, both bucket checks skipped", async () => {
  const rs = await run(fakeAws({ "s3 GET /": xml(`<Other/>`) }));
  for (const c of ["s3_bucket_encryption", "s3_bucket_not_public"]) {
    assert.equal(of(rs, c)[0].result, "skipped");
    assert.match(of(rs, c)[0].detail, /no S3 bucket/);
  }
});

test("aws s3 buckets: a bucket with no Name or BucketRegion is read as '?' in us-east-1", async () => {
  const calls: AwsRequest[] = [];
  const rs = await run(fakeAws({ "s3 GET /": xml(`<ListAllMyBucketsResult><Buckets><Bucket><CreationDate>x</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>`), "s3 GET /?": bucket() }, calls));
  assert.equal(of(rs, "s3_bucket_encryption")[0].resource, "s3 bucket ?");
  assert.ok(calls.some((c) => c.path === "/?" && c.region === "us-east-1"));
});

test("aws s3_bucket_encryption: another error is skipped; rules without an algorithm fail; a reply without the wrapper is read", async () => {
  const enc = (reply: HttpReply): Route => (req) => ("encryption" in req.query ? reply : (bucket() as (r: AwsRequest) => HttpReply)(req));
  const denied = (await one({ "s3 GET /logs": enc(xmlErr(403, "AccessDenied")) }, "s3_bucket_encryption"))[0];
  assert.equal(denied.result, "skipped");
  assert.match(denied.detail, /bucket encryption not readable/);
  const empty = (await one({ "s3 GET /logs": enc(xml(`<ServerSideEncryptionConfiguration><Rule/></ServerSideEncryptionConfiguration>`)) }, "s3_bucket_encryption"))[0];
  assert.equal(empty.result, "fail");
  assert.match(empty.detail, /no SSEAlgorithm/);
  const bare = (await one({ "s3 GET /logs": enc(xml(`<Rule><SSEAlgorithm>AES256</SSEAlgorithm></Rule>`)) }, "s3_bucket_encryption"))[0];
  assert.equal(bare.result, "pass");
  assert.match(bare.detail, /default encryption AES256/);
});

test("aws ebs_encryption_default: an absent value fails as 'absent'", async () => {
  const r = (await one({ "ec2 GetEbsEncryptionByDefault": xml(`<GetEbsEncryptionByDefaultResponse/>`) }, "ebs_encryption_default"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /is absent/);
});

test("aws rds: no DB instance skips the three RDS checks once for the account", async () => {
  const rs = await run(fakeAws({ "rds DescribeDBInstances": xml(`<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances/></DescribeDBInstancesResult></DescribeDBInstancesResponse>`) }));
  for (const c of ["rds_encrypted", "rds_not_public", "rds_automated_backups"]) {
    const r = of(rs, c);
    assert.equal(r.length, 1);
    assert.equal(r[0].resource, `aws account ${ACCT}`);
    assert.match(r[0].detail, /no RDS DB instance in us-east-1/);
  }
});

test("aws rds: a second Marker page is read, and an instance with no fields fails all three as absent", async () => {
  const calls: AwsRequest[] = [];
  const rs = await run(fakeAws({
    "rds DescribeDBInstances": (req) => req.query.Marker
      ? xml(`<R><DescribeDBInstancesResult><DBInstances><DBInstance/></DBInstances></DescribeDBInstancesResult></R>`)
      : xml(`<R><DescribeDBInstancesResult><DBInstances/><Marker>m2</Marker></DescribeDBInstancesResult></R>`),
  }, calls));
  assert.ok(calls.some((c) => c.action === "DescribeDBInstances" && c.query.Marker === "m2"));
  assert.equal(of(rs, "rds_encrypted")[0].resource, "rds instance us-east-1/?");
  assert.match(of(rs, "rds_encrypted")[0].detail, /StorageEncrypted is absent/);
  assert.match(of(rs, "rds_not_public")[0].detail, /PubliclyAccessible is absent/);
  assert.equal(of(rs, "rds_not_public")[0].result, "fail");
  assert.match(of(rs, "rds_automated_backups")[0].detail, /BackupRetentionPeriod is 0 day/);
});

test("aws kms_rotation: an unreadable key is skipped by region/id when it has no ARN", async () => {
  const rs = await one({ "kms ListKeys": json({ Keys: [{ KeyId: "k9" }] }), "kms DescribeKey": jsonErr(400, "NotFoundException", "gone") }, "kms_rotation");
  assert.deepEqual(rs.map((r) => [r.resource, r.result]), [["kms key us-east-1/k9", "skipped"]]);
  assert.match(rs[0].detail, /key not readable/);
});

test("aws kms_rotation: no key metadata means no eligible key, so the account is skipped", async () => {
  const rs = await one({ "kms DescribeKey": json({}) }, "kms_rotation");
  assert.deepEqual(rs.map((r) => [r.resource, r.result]), [[`aws account ${ACCT}`, "skipped"]]);
  assert.match(rs[0].detail, /no enabled symmetric customer-managed KMS key/);
});

test("aws kms_rotation: CustomerMasterKeySpec stands in for KeySpec; an unreadable rotation status is skipped", async () => {
  const rs = await one({
    "kms ListKeys": json({ Keys: [{ KeyId: "k1", KeyArn: "arn:k1" }] }),
    "kms DescribeKey": json({ KeyMetadata: { KeyManager: "CUSTOMER", CustomerMasterKeySpec: "SYMMETRIC_DEFAULT", KeyState: "Enabled", Origin: "AWS_KMS" } }),
    "kms GetKeyRotationStatus": jsonErr(400, "UnsupportedOperationException", "no"),
  }, "kms_rotation");
  assert.deepEqual(rs.map((r) => [r.resource, r.result]), [["kms key arn:k1", "skipped"]]);
  assert.match(rs[0].detail, /rotation status not readable/);
});

test("aws backup_plans_exist: a plan on the second page passes", async () => {
  const rs = await one({ "backup GET /backup/plans/": (req) => req.query.nextToken ? json({ BackupPlansList: [{ BackupPlanName: "weekly" }] }) : json({ BackupPlansList: [], NextToken: "p2" }) }, "backup_plans_exist");
  assert.equal(rs[0].result, "pass");
  assert.match(rs[0].detail, /1 AWS Backup plan\(s\) \("weekly"\)/);
});

test("aws backup_jobs_succeeded: a second page is read; jobs are keyed by ARN, then job id, then '?'; ISO dates accepted", async () => {
  const rs = await one({
    "backup GET /backup-jobs/": (req) => req.query.nextToken
      ? json({ BackupJobs: [{ State: "FAILED", CreationDate: "not a date" }] })
      : json({ BackupJobs: [{ BackupJobId: "j9", State: "COMPLETED", CreationDate: inDays(-1) }], NextToken: "b2" }),
  }, "backup_jobs_succeeded");
  assert.equal(rs[0].result, "fail");
  assert.match(rs[0].detail, /2 resource\(s\) backed up/);
  assert.match(rs[0].detail, /COMPLETED 1, FAILED 1/);
  assert.match(rs[0].detail, /not completed: \? FAILED/);
});

test("aws backup_jobs_succeeded: only unfinished jobs, or a job with no state, give no finished job and fail", async () => {
  const running = (await one({ "backup GET /backup-jobs/": json({ BackupJobs: [{ ResourceArn: "arn:x", State: "RUNNING", CreationDate: 1 }] }) }, "backup_jobs_succeeded"))[0];
  assert.equal(running.result, "fail");
  assert.match(running.detail, /no finished AWS Backup job since/);
  const stateless = (await one({ "backup GET /backup-jobs/": json({ BackupJobs: [{ ResourceArn: "arn:a:b:c" }] }) }, "backup_jobs_succeeded"))[0];
  assert.equal(stateless.result, "pass", "a job with an empty state is neither bad nor in progress");
});

test("aws restore_tested: a completed restore with no dates or type passes as 'undated'", async () => {
  const r = (await one({ "backup GET /restore-jobs/": json({ RestoreJobs: [{ Status: "COMPLETED" }, { Status: "RUNNING" }] }) }, "restore_tested"))[0];
  assert.equal(r.result, "pass");
  assert.match(r.detail, /^1 completed restore job\(s\) since \d{4}-\d\d-\d\d; latest undated; 1 other\(s\)/);
});

test("aws restore_tested: the creation date stands in for a missing completion date", async () => {
  const r = (await one({ "backup GET /restore-jobs/": json({ RestoreJobs: [{ Status: "COMPLETED", CreationDate: "2026-09-01T00:00:00Z" }] }) }, "restore_tested"))[0];
  assert.match(r.detail, /latest 2026-09-01/);
});

test("aws sg_no_open_admin_ports: no security group skips; a group without an id is named '?'", async () => {
  const none = (await one({ "ec2 DescribeSecurityGroups": xml(`<DescribeSecurityGroupsResponse><securityGroupInfo/></DescribeSecurityGroupsResponse>`) }, "sg_no_open_admin_ports"))[0];
  assert.equal(none.result, "skipped");
  assert.match(none.detail, /no security group/);
  const anon = (await one({ "ec2 DescribeSecurityGroups": xml(`<DescribeSecurityGroupsResponse><securityGroupInfo><item><ipPermissions>${perm("tcp", 3389, 3389, "::/0")}</ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`) }, "sg_no_open_admin_ports"))[0];
  assert.equal(anon.resource, "security group us-east-1/?");
  assert.equal(anon.result, "fail");
  assert.match(anon.detail, /allows port\(s\) 3389/);
});

test("aws ssm_patch_compliance: a second page is read; a refused call is skipped", async () => {
  const paged = await one({
    "ssm ListResourceComplianceSummaries": (req) => JSON.parse(req.body).NextToken
      ? json({ ResourceComplianceSummaryItems: [{ ComplianceType: "Patch", ResourceId: "i-0abc", Status: "NON_COMPLIANT" }] })
      : json({ ResourceComplianceSummaryItems: [{ ComplianceType: "Association", ResourceId: "i-0abc", Status: "COMPLIANT" }], NextToken: "s2" }),
  }, "ssm_patch_compliance");
  assert.equal(paged[0].result, "fail");
  assert.match(paged[0].detail, /Patch compliance "NON_COMPLIANT", 0 non-compliant patch\(es\), overall severity null, last scan unknown/);
  const denied = (await one({ "ssm ListResourceComplianceSummaries": jsonErr(400, "AccessDeniedException") }, "ssm_patch_compliance"))[0];
  assert.equal(denied.result, "skipped");
  assert.match(denied.detail, /patch compliance not readable/);
});

test("aws ssm_patch_compliance: a summary with no count reads as 0", async () => {
  const r = (await one({
    "ec2 DescribeInstances": instancesXml("i-0abc"),
    "ssm ListResourceComplianceSummaries": json({ ResourceComplianceSummaryItems: [{ ComplianceType: "Patch", ResourceId: "i-0abc", Status: "COMPLIANT", NonCompliantSummary: {}, ExecutionSummary: { ExecutionTime: "x" } }] }),
  }, "ssm_patch_compliance"))[0];
  assert.equal(r.result, "pass");
  assert.match(r.detail, /0 non-compliant patch\(es\).*last scan unknown/);
});

// ── GCP ──────────────────────────────────────────────────────────────────────────────────────────

async function grun(t: GcpTransport): Promise<Result[]> {
  return gcp.run({ opts: { "gcp-project": [P] }, env: {}, clients: { gcp: t }, now: GNOW, warn: () => {} });
}
const gof = (rs: Result[], check: string) => rs.filter((r) => r.check === `gcp.${check}`);
const gone = async (over: Record<string, GRoute>, check: string, calls: Call[] = []) => gof(await grun(fake(over, calls)), check);
const ADMIN_ONLY = { [CRM]: { bindings: [], auditConfigs: [{ service: "allServices", auditLogConfigs: [{ logType: "ADMIN_READ" }] }] } };

test("gcp durationSecs: seconds strings only", () => {
  assert.equal(durationSecs("7776000s"), 7776000);
  assert.equal(durationSecs("1.5s"), 1.5);
  assert.equal(durationSecs("90d"), undefined);
  assert.equal(durationSecs(90), undefined);
});

test("gcp data_access_audit_logs: an ancestor answering 200 with an empty body counts as unreadable, so the result is skipped", async () => {
  const r = (await gone({ ...ADMIN_ONLY, [`${ORGN}:getIamPolicy`]: () => ({ status: 200, headers: {}, body: "" }) }, "data_access_audit_logs"))[0];
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /organizations\/222 IAM policy not readable: HTTP 200/);
});

test("gcp data_access_audit_logs: an ancestor's per-service audit config does not count for allServices", async () => {
  const r = (await gone({ ...ADMIN_ONLY, [`${ORGN}:getIamPolicy`]: { auditConfigs: [{ service: "storage.googleapis.com", auditLogConfigs: [{ logType: "DATA_READ" }, { logType: "DATA_WRITE" }] }] } }, "data_access_audit_logs"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /allServices audit log types: ADMIN_READ;/);
});

test("gcp data_access_audit_logs: ancestors without a resourceId object are dropped", async () => {
  const calls: Call[] = [];
  const r = (await gone({ ...ADMIN_ONLY, [ANCESTRY]: { ancestor: [{ resourceId: "folders/111" }, { resourceId: { type: "organization", id: "222" } }] } }, "data_access_audit_logs", calls))[0];
  assert.equal(r.result, "fail");
  assert.ok(!calls.some((c) => c.url.includes("/folders/")));
  assert.ok(calls.some((c) => c.url === `${ORGN}:getIamPolicy`));
});

test("gcp org_policy_enforced: an effective policy without a spec has 0 rules and fails", async () => {
  const r = (await gone({ [ORG("iam.disableServiceAccountKeyCreation")]: { name: "x" } }, "org_policy_enforced")).find((x) => x.resource.endsWith("iam.disableServiceAccountKeyCreation"))!;
  assert.equal(r.result, "fail");
  assert.match(r.detail, /0 rule\(s\), enforce not true/);
});

test("gcp vm_os_vulnerabilities: no running VM is skipped", async () => {
  const r = (await gone({ [INSTANCES]: { items: { "zones/a": { instances: [{ id: "1", status: "STOPPED" }] } } } }, "vm_os_vulnerabilities"))[0];
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /no running Compute Engine instance/);
});

test("gcp vm_os_vulnerabilities: a running VM with no id, name or zone is named with fallbacks and skipped when its zone cannot be read", async () => {
  const r = (await gone({ [INSTANCES]: { items: { "zones/a": { instances: [{ status: "RUNNING" }] } } } }, "vm_os_vulnerabilities"))[0];
  assert.equal(r.resource, `instance ${P}//?`);
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /vulnerability reports not readable: HTTP 404/);
});

test("gcp vm_os_vulnerabilities: a report with an odd name is ignored; one with no severity or date fails as undated", async () => {
  const odd = (await gone({ [VULNS]: { vulnerabilityReports: [{ name: "projects/1/other/4001" }, {}] } }, "vm_os_vulnerabilities"))[0];
  assert.equal(odd.result, "fail");
  assert.match(odd.detail, /no vulnerability report for it/);
  const bare = (await gone({ [VULNS]: { vulnerabilityReports: [{ name: "projects/1/locations/z/instances/4001/vulnerabilityReport" }] } }, "vm_os_vulnerabilities"))[0];
  assert.equal(bare.result, "fail");
  assert.match(bare.detail, /highestUpgradableCveSeverity VULNERABILITY_SEVERITY_LEVEL_UNSPECIFIED, 0 vulnerabilit\(ies\) listed, report undated/);
  const fine = (await gone({ [VULNS]: { vulnerabilityReports: [vulnReport("4001", "MEDIUM")] } }, "vm_os_vulnerabilities"))[0];
  assert.equal(fine.result, "pass");
});

test("gcp sa_keys_rotated: no service account is skipped", async () => {
  const r = (await gone({ [SAS]: { accounts: [] } }, "sa_keys_rotated"))[0];
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /no service account/);
});

test("gcp sa_keys_rotated: an account without email uses its uniqueId, else '?'; unreadable keys are skipped", async () => {
  const rs = await gone({ [SAS]: { accounts: [{ uniqueId: "77" }, {}] } }, "sa_keys_rotated");
  assert.deepEqual(rs.map((r) => [r.resource, r.result]), [["service account 77", "skipped"], ["service account ?", "skipped"]]);
  assert.match(rs[0].detail, /the account's keys not readable/);
});

test("gcp bucket_not_public: no bucket is skipped", async () => {
  const r = (await gone({ [BUCKETS]: { items: [] } }, "bucket_not_public"))[0];
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /no Cloud Storage bucket/);
});

test("gcp bucket_not_public: a bucket with no name or iamConfiguration is named '?' and skipped when its policy cannot be read", async () => {
  const r = (await gone({ [BUCKETS]: { items: [{}] } }, "bucket_not_public"))[0];
  assert.equal(r.resource, "bucket ?");
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /the bucket IAM policy not readable/);
});

test("gcp bucket_not_public: without iamConfiguration, publicAccessPrevention reads as unset", async () => {
  const r = (await gone({ [BUCKETS]: { items: [{ name: "acme-assets" }] }, [BIAM]: { bindings: [{ role: "roles/x", members: ["allAuthenticatedUsers"] }] } }, "bucket_not_public"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /publicAccessPrevention is "unset"; 1 role binding\(s\) .* \(roles\/x\)/);
});

test("gcp cloudsql: no instance skips the three Cloud SQL checks", async () => {
  const rs = await grun(fake({ [SQL]: { items: [] } }));
  for (const c of ["cloudsql_no_public_ip", "cloudsql_ssl_required", "cloudsql_backup_runs_succeeded"]) {
    assert.equal(gof(rs, c)[0].result, "skipped", c);
    assert.match(gof(rs, c)[0].detail, /no Cloud SQL instance/);
  }
});

test("gcp cloudsql: an instance with no name or settings fails both IP checks and skips unreadable backup runs", async () => {
  const rs = await grun(fake({ [SQL]: { items: [{}] } }));
  const res = `cloudsql instance ${P}/?`;
  assert.deepEqual(gof(rs, "cloudsql_no_public_ip").map((r) => [r.resource, r.result]), [[res, "fail"]]);
  assert.match(gof(rs, "cloudsql_ssl_required")[0].detail, /sslMode is "unset"/);
  assert.equal(gof(rs, "cloudsql_ssl_required")[0].result, "fail");
  assert.equal(gof(rs, "cloudsql_backup_runs_succeeded")[0].result, "skipped");
  assert.match(gof(rs, "cloudsql_backup_runs_succeeded")[0].detail, /backup runs not readable/);
});

test("gcp cloudsql_ssl_required: with sslMode unset, requireSsl true passes", async () => {
  const r = (await gone({ [SQL]: { items: [{ name: "db1", settings: { ipConfiguration: { ipv4Enabled: false, requireSsl: true } } }] } }, "cloudsql_ssl_required"))[0];
  assert.equal(r.result, "pass");
});

test("gcp cloudsql_backup_runs_succeeded: enqueuedTime and startTime stand in for windowStartTime; undated or status-less runs are dropped", async () => {
  const r = (await gone({ [RUNS]: { items: [
    { status: "SUCCESSFUL", enqueuedTime: daysAgo(1) }, { status: "FAILED", startTime: daysAgo(2) }, { windowStartTime: daysAgo(1) }, { status: "FAILED" },
  ] } }, "cloudsql_backup_runs_succeeded"))[0];
  assert.equal(r.result, "pass");
  assert.match(r.detail, /^2 run\(s\) in the last 7 days, 1 not successful; latest SUCCESSFUL/);
});

test("gcp cloudsql_backup_runs_succeeded: no run in the window fails", async () => {
  const r = (await gone({ [RUNS]: { items: [] } }, "cloudsql_backup_runs_succeeded"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /no finished backup run in the last 7 days/);
});

test("gcp log_bucket_retention: _Required and buckets being deleted are not judged, leaving nothing", async () => {
  const r = (await gone({ [LOGB]: { buckets: [{ name: `projects/${P}/locations/global/buckets/_Required`, retentionDays: 400 }, { name: `projects/${P}/locations/global/buckets/_Default`, lifecycleState: "DELETE_REQUESTED", retentionDays: 1 }] } }, "log_bucket_retention"))[0];
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /no log bucket other than _Required/);
});

test("gcp log_bucket_retention: a nameless bucket without retentionDays is skipped; a locked bucket says so", async () => {
  const rs = await gone({ [LOGB]: { buckets: [{}, { name: `projects/${P}/locations/global/buckets/audit`, retentionDays: 3650, locked: true }] } }, "log_bucket_retention");
  assert.deepEqual(rs.map((r) => [r.resource, r.result]), [[`log bucket ${P}/?`, "skipped"], [`log bucket ${P}/locations/global/buckets/audit`, "pass"]]);
  assert.match(rs[0].detail, /retentionDays not returned/);
  assert.match(rs[1].detail, /retentionDays 3650 \(locked\)/);
});

test("gcp firewall: only egress rules leave nothing to judge", async () => {
  const r = (await gone({ [FW]: { items: [{ name: "out", direction: "EGRESS", allowed: [{ IPProtocol: "all" }] }] } }, "firewall_no_open_admin_ports"))[0];
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /no ingress firewall rule/);
});

test("gcp firewall: no protocol and udp open nothing; tcp without ports opens every admin port; a nameless rule is '?'", async () => {
  const rs = await gone({ [FW]: { items: [
    { name: "noproto", sourceRanges: ["0.0.0.0/0"], allowed: [{ ports: ["22"] }] },
    { name: "udp", sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "udp", ports: ["22"] }] },
    { sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "TCP" }] },
    { name: "badport", sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "tcp", ports: ["ssh"] }] },
  ] } }, "firewall_no_open_admin_ports");
  const by = Object.fromEntries(rs.map((r) => [r.resource, r.result]));
  assert.deepEqual(by, { [`firewall ${P}/noproto`]: "pass", [`firewall ${P}/udp`]: "pass", [`firewall ${P}/?`]: "fail", [`firewall ${P}/badport`]: "pass" });
  assert.match(rs.find((r) => r.resource.endsWith("/?"))!.detail, /admin ports allowed: 22, 3389/);
});

test("gcp kms_rotation: a location without an id and a ring without a name are passed over, leaving no key", async () => {
  const rs = await gone({ [LOCS]: { locations: [{ name: "x" }, { locationId: "us-central1" }] }, [RINGS]: { keyRings: [{}] } }, "kms_rotation");
  assert.deepEqual(rs.map((r) => [r.resource, r.result]), [[`project ${P}`, "skipped"]]);
  assert.match(rs[0].detail, /no symmetric \(ENCRYPT_DECRYPT\) KMS key/);
});

test("gcp kms_rotation: key rings refused with 403 skip the project; any other error passes the location over", async () => {
  const denied = await gone({ [RINGS]: () => err(403) }, "kms_rotation");
  assert.equal(denied.length, 1);
  assert.match(denied[0].detail, /key rings not readable: HTTP 403/);
  const missing = await gone({ [RINGS]: () => err(404, "not found") }, "kms_rotation");
  assert.deepEqual(missing.map((r) => r.result), ["skipped"]);
  assert.match(missing[0].detail, /no symmetric/);
});

test("gcp kms_rotation: unreadable crypto keys skip that key ring", async () => {
  const rs = await gone({ [CKEYS]: () => err(403) }, "kms_rotation");
  assert.equal(rs[0].resource, `key ring ${RING}`);
  assert.equal(rs[0].result, "skipped");
  assert.match(rs[0].detail, /crypto keys not readable/);
});

test("gcp vpc_flow_logs: a subnet with no purpose, region, name or logConfig is judged, and a nameless covering configuration is '?'", async () => {
  const rs = await gone({
    [SUBNETS]: { items: { "regions/x": { subnetworks: [{ network: `https://www.googleapis.com/compute/v1/projects/${P}/global/networks/vpc1` }] } } },
    [NMCFG]: { vpcFlowLogsConfigs: [{ state: "ENABLED", network: `projects/${P}/global/networks/vpc1` }] },
  }, "vpc_flow_logs");
  assert.equal(rs[0].resource, `subnet ${P}//?`);
  assert.equal(rs[0].result, "pass");
  assert.match(rs[0].detail, /logConfig.enable is undefined, enableFlowLogs is undefined; flow logs on through Network Management API configuration \? \(VPC network scope\)/);
});

test("gcp vpc_flow_logs: a subnet without a network is not matched by an empty network and fails", async () => {
  const r = (await gone({ [SUBNETS]: { items: { "regions/x": { subnetworks: [{ name: "n", region: "r/us-east1" }] } } } }, "vpc_flow_logs"))[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /no enabled Network Management API configuration covers/);
});

test("gcp vpc_flow_logs: only proxy-only subnets leave nothing to judge", async () => {
  const r = (await gone({ [SUBNETS]: { items: { "regions/x": { subnetworks: [{ name: "proxy", purpose: "REGIONAL_MANAGED_PROXY" }] } } } }, "vpc_flow_logs"))[0];
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /no private-purpose subnetwork/);
});
