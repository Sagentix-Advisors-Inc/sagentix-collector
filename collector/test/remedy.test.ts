// One copy-pasteable command per refused permission (src/remedy.ts, W1-03): the doctor prints it under the fix, a run's
// PERMISSION_MISSING hint carries it when it fits sos-app's 400 characters, and no secret ever goes into one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GRAPH_APP, graphPermission, oauthScope, remedyFor, roleName } from "../src/remedy.ts";
import { PROBES, permissionFor } from "../src/doctor.ts";
import { classify, MAX_HINT } from "../src/diagnostics.ts";
import { main, EXIT } from "../src/cli.ts";
import type { SourceContext } from "../src/types.ts";
import { capture, NOW } from "./helpers.ts";

const CLIENT = "11111111-2222-3333-4444-555555555555";
const ctx = (clients: Record<string, unknown>, env: NodeJS.ProcessEnv = {}, opts: SourceContext["opts"] = {}): SourceContext =>
  ({ opts, env, clients: { sleep: async () => {}, ...clients }, now: NOW, warn: () => {} });
const refused = (ok: (path: string) => boolean) => ({ get: async (p: string) => ({ status: ok(p) ? 200 : 403, headers: {}, body: { error: { message: "Insufficient privileges" } } }) });

test("the permission and scope names are read from the doctor's words", () => {
  assert.equal(graphPermission("the application permission Policy.Read.All (Conditional Access needs Entra ID P1)"), "Policy.Read.All");
  assert.equal(graphPermission("the WindowsDefenderATP application permission Machine.Read.All"), "Machine.Read.All");
  assert.equal(graphPermission("okta.logs.read"), undefined);
  assert.equal(oauthScope("the scope https://www.googleapis.com/auth/admin.directory.user.readonly in domain-wide delegation"), "https://www.googleapis.com/auth/admin.directory.user.readonly");
  assert.equal(roleName("arn:aws:iam::123456789012:role/ci/sagentix-collector-readonly"), "sagentix-collector-readonly");
  assert.equal(roleName("arn:aws:iam::123456789012:user/x"), undefined);
});

test("each cloud's command grants only the read-only grant, to the collector's own identity", () => {
  const entra = remedyFor("entra", { permission: "the application permission AuditLog.Read.All", env: { ENTRA_CLIENT_ID: CLIENT } })!;
  assert.match(entra, new RegExp(`^APP=${CLIENT}; API=${GRAPH_APP}; az ad app permission add --id "\\$APP" --api "\\$API" --api-permissions "\\$\\(az ad sp show --id "\\$API" --query "appRoles\\[\\?value=='AuditLog\\.Read\\.All'\\]\\.id \\| \\[0\\]" -o tsv\\)=Role" && az ad app permission admin-consent --id "\\$APP"$`));
  // Intune falls back to Entra's client, as its source does; a value that is not a GUID never reaches the command.
  assert.match(remedyFor("intune", { permission: "the application permission DeviceManagementManagedDevices.Read.All", env: { ENTRA_CLIENT_ID: CLIENT } })!, new RegExp(`^APP=${CLIENT};`));
  assert.match(remedyFor("entra", { permission: "the application permission User.Read.All", env: { ENTRA_CLIENT_ID: "x; rm -rf /" } })!, /^APP=<CLIENT_ID>;/);
  assert.match(remedyFor("defender_endpoint", { permission: "the WindowsDefenderATP application permission Vulnerability.Read.All" })!,
    /API=\$\(az ad sp list --display-name WindowsDefenderATP .*value=='Vulnerability\.Read\.All'.*admin-consent/);
  assert.equal(remedyFor("aws", { permission: "", env: { AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/audit-ro" } }),
    "aws iam attach-role-policy --role-name audit-ro --policy-arn arn:aws:iam::aws:policy/SecurityAudit");
  assert.match(remedyFor("aws", { permission: "", env: { AWS_ACCESS_KEY_ID: "AKIAEXAMPLEEXAMPLE12" } })!, /^aws iam attach-user-policy --user-name sagentix-collector /);
  assert.doesNotMatch(remedyFor("aws", { permission: "", env: { AWS_ACCESS_KEY_ID: "AKIAEXAMPLEEXAMPLE12" } })!, /AKIA/);
  assert.equal(remedyFor("azure", { permission: "", env: { AZURE_CLIENT_ID: CLIENT }, subscription: "99999999-8888-7777-6666-555555555555" }),
    `for R in Reader "Security Reader"; do az role assignment create --assignee ${CLIENT} --role "$R" --scope /subscriptions/99999999-8888-7777-6666-555555555555; done`);
  const key = join(mkdtempSync(join(tmpdir(), "remedy-")), "k.json");
  writeFileSync(key, JSON.stringify({ client_email: "reader@acme-prod.iam.gserviceaccount.com", private_key: "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n" }));
  const gcp = remedyFor("gcp", { permission: "", env: { GCP_SA_KEY_FILE: key }, project: "acme-prod" })!;
  assert.equal(gcp, "for R in roles/iam.securityReviewer roles/viewer; do gcloud projects add-iam-policy-binding acme-prod --member=serviceAccount:reader@acme-prod.iam.gserviceaccount.com --role=$R --condition=None; done");
  assert.doesNotMatch(gcp, /PRIVATE/);
  assert.match(remedyFor("google_workspace", { permission: "the scope https://www.googleapis.com/auth/admin.reports.audit.readonly in domain-wide delegation" })!,
    /^https:\/\/www\.googleapis\.com\/auth\/admin\.reports\.audit\.readonly .*admin\.google\.com/);
  for (const s of ["okta", "github", "jamf", "no-such-source"]) assert.equal(remedyFor(s, { permission: "okta.logs.read" }), undefined, s);
});

test("the doctor prints the command under each refused Graph permission, and only there", async () => {
  const checks = await PROBES.entra(ctx({ entra: refused((p) => !p.startsWith("/auditLogs")) }, { ENTRA_CLIENT_ID: CLIENT }));
  const fail = checks.filter((c) => c.verdict === "fail");
  assert.equal(fail.length, 1);
  assert.match(fail[0].remedy!, /value=='AuditLog\.Read\.All'/);
  assert.ok(checks.filter((c) => c.verdict === "pass").every((c) => !c.remedy));
});

test("GCP and Azure probes name the project and subscription the refused call used", async () => {
  const gcpT = { request: async () => ({ status: 403, headers: {}, body: {} }) };
  const [, g] = await PROBES.gcp(ctx({ gcp: gcpT }, {}, { "gcp-project": "acme-prod" }));
  assert.equal(g.verdict, "fail");
  assert.match(g.remedy!, /add-iam-policy-binding acme-prod --member=serviceAccount:sagentix-collector@acme-prod\.iam\.gserviceaccount\.com/);
  const azT = { get: async () => ({ status: 403, headers: {}, body: {} }) };
  const sub = "99999999-8888-7777-6666-555555555555";
  const [, a] = await PROBES.azure(ctx({ azure: azT }, { AZURE_CLIENT_ID: CLIENT }, { "azure-subscription": sub }));
  assert.match(a.remedy!, new RegExp(`--assignee ${CLIENT} .*--scope /subscriptions/${sub}`));
});

test("`collector doctor` prints the command on a `run:` line after the fix", async () => {
  const c = capture({ clients: { sleep: async () => {}, entra: refused((p) => !p.startsWith("/policies/authorizationPolicy")) }, env: { ENTRA_TENANT_ID: CLIENT, ENTRA_CLIENT_ID: CLIENT, ENTRA_CLIENT_SECRET: "s3cr3t-value-never-printed" } });
  assert.equal(await main(["doctor", "--source", "entra"], c.deps), EXIT.error);
  const out = c.stdout.join("\n");
  assert.match(out, /fix: grant the application permission Policy\.Read\.All\n {8}run: APP=11111111-2222-3333-4444-555555555555; API=00000003-0000-0000-c000-000000000000; az ad app permission add .*value=='Policy\.Read\.All'.*admin-consent/);
  assert.ok(!out.includes("s3cr3t-value-never-printed"));
});

test("a run's PERMISSION_MISSING hint carries the command when it fits sos-app's cap, with placeholders only", () => {
  assert.match(permissionFor("aws", "/")!, /SecurityAudit/);
  const aws = classify(undefined, { source: "aws", status: 403, url: "https://iam.amazonaws.com/" });
  assert.match(aws.hint, /The command: aws iam attach-role-policy --role-name sagentix-collector-readonly --policy-arn arn:aws:iam::aws:policy\/SecurityAudit$/);
  const gcp = classify(undefined, { source: "gcp", status: 403, url: "https://cloudresourcemanager.googleapis.com/v1/projects/acme-prod:getIamPolicy" });
  assert.match(gcp.hint, /<PROJECT_ID>/);
  for (const d of [aws, gcp]) assert.ok(d.hint.length <= MAX_HINT);
  // Microsoft's command is longer than the cap: the hint names the permission and leaves the command to the doctor.
  const entra = classify(undefined, { source: "entra", status: 403, url: "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits" });
  assert.match(entra.hint, /^Grant the application permission AuditLog\.Read\.All/);
  assert.ok(entra.hint.length <= MAX_HINT);
});
