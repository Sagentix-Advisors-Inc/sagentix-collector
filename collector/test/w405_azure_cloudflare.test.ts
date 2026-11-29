// W4-05 branch coverage for the Azure and Cloudflare sources: the edge answers each check meets (missing properties,
// empty lists, unreadable sub-calls), and the truncation paths added in W4-05 (azure listAll's note after ARM_MAX_PAGES
// or an off-host nextLink; Cloudflare getAll's cutNote for members, tokens, Access apps, certificate packs and custom
// hostnames). Every fake is in memory; nothing touches the network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { azure } from "../src/sources/azure.ts";
import { ARM, ARM_MAX_PAGES, armGet, armMessage, listAll, listPartial, rgName, tokenFromEnv, type AzureTransport } from "../src/sources/azure/api.ts";
import { adminPortsIn, jobTime, openAdminRules } from "../src/sources/azure/checks.ts";
import { accountChecks, SUPER_ADMIN } from "../src/sources/cloudflare/account.ts";
import { CF_MAX_PAGES, type CfResponse } from "../src/sources/cloudflare/api.ts";
import { zoneChecks, ZONE_CHECKS } from "../src/sources/cloudflare/zone.ts";
import type { HttpReply } from "../src/sources/shared-cloud.ts";
import type { OptionValue, Result } from "../src/types.ts";
import { NOW, SUB, S, RG, json, list, armErr, VM, patchView, goodPatch, fake } from "./fixtures/cloud/azure.ts";
import { ACCOUNT, ZONE, errBody, fakeCloudflare, inDays, okBody } from "./helpers.ts";

// ── Azure ─────────────────────────────────────────────────────────────────────────────────────────

async function runAz(t: AzureTransport, opts: Record<string, OptionValue> = {}): Promise<Result[]> {
  return azure.run({ opts: { "azure-subscription": SUB, ...opts }, env: {}, clients: { azure: t }, now: NOW, warn: () => {} });
}
const az = (rs: Result[], check: string) => rs.filter((r) => r.check === `azure.${check}`);
const one = (rs: Result[], check: string) => {
  const r = az(rs, check);
  assert.equal(r.length, 1, `${check}: ${JSON.stringify(r)}`);
  return r[0];
};
/** A transport answering every GET with the same reply. */
const always = (reply: HttpReply): AzureTransport => ({ async get() { return reply; } });

test("azure tokenFromEnv: a direct token wins over a client secret; tenant and client alone give no credential", async () => {
  let fetched = 0;
  const f = (async () => { fetched++; return new Response("{}"); }) as unknown as typeof fetch;
  const src = tokenFromEnv({ AZURE_ACCESS_TOKEN: "direct-token", AZURE_TENANT_ID: "t", AZURE_CLIENT_ID: "c", AZURE_CLIENT_SECRET: "s" }, f);
  assert.equal(await src!(), "direct-token");
  assert.equal(fetched, 0, "a direct token needs no token request");
  assert.equal(tokenFromEnv({ AZURE_TENANT_ID: "t", AZURE_CLIENT_ID: "c" }, f), undefined);
});

test("azure tokenFromEnv: a token endpoint answering non-JSON, an array or an empty object is refused with the status only", async () => {
  const env = { AZURE_TENANT_ID: "t", AZURE_CLIENT_ID: "c", AZURE_CLIENT_SECRET: "sec-value" };
  const refused = async (res: Response) => {
    const src = tokenFromEnv(env, (async () => res) as unknown as typeof fetch)!;
    return (await src().then(() => "no error", (e: Error) => e.message));
  };
  assert.equal(await refused(new Response("<html>bad gateway</html>", { status: 502 })), "Azure token request refused (HTTP 502)");
  assert.equal(await refused(new Response(JSON.stringify(["x"]), { status: 200 })), "Azure token request refused (HTTP 200)");
  assert.equal(await refused(new Response(JSON.stringify({}), { status: 400 })), "Azure token request refused (HTTP 400)");
});

test("azure armGet: an empty or non-JSON body reads as null; armMessage falls back from message to code to the raw body", async () => {
  assert.equal((await armGet(always({ status: 204, headers: {}, body: "" }), `${ARM}/x`)).json, null);
  assert.equal((await armGet(always({ status: 200, headers: {}, body: "{not json" }), `${ARM}/x`)).json, null);
  const msg = async (reply: HttpReply) => armMessage(await armGet(always(reply), `${ARM}/x`));
  assert.equal(await msg(json(400, { error: { code: "InvalidFilter" } })), "InvalidFilter");
  assert.equal(await msg(json(400, { error: {} })), "");
  assert.equal(await msg({ status: 0, headers: {}, body: "refused a URL outside ARM" }), "refused a URL outside ARM");
  assert.equal(await msg(json(500, { message: "not in error" })), "", "no error object and a real status: no message");
});

test("azure rgName: the resource group when the id has one, the bare name otherwise, ? when neither is given", () => {
  assert.equal(rgName(`${RG}/providers/Microsoft.KeyVault/vaults/kv1`, "kv1"), "prod/kv1");
  assert.equal(rgName(`${S}/providers/Microsoft.Security/pricings/x`, "x"), "x");
  assert.equal(rgName(undefined, undefined), "?");
  assert.equal(rgName(42, "n"), "n");
});

test("azure listPartial/listAll: a list that keeps a nextLink past maxPages is truncated, and listAll turns that into a note", async () => {
  const url = `${ARM}${S}/providers/Microsoft.Compute/disks?api-version=x`;
  let calls = 0;
  const endless: AzureTransport = { async get() { calls++; return json(200, list([{ name: `d${calls}` }], `${url}&page=${calls + 1}`)); } };
  const part = await listPartial(endless, url, 3);
  assert.ok(!("error" in part));
  assert.deepEqual([part.items.length, part.truncated, part.pages], [3, true, 3]);
  const all = await listAll(endless, url, 4);
  assert.ok("error" in all);
  assert.equal(all.error.status, 0);
  assert.equal(all.error.note, "the list stopped after 4 page(s) and 4 item(s) with a nextLink still left, so it was not judged on a partial list");
  assert.equal(armMessage(all.error), all.error.note, "the note doubles as the status-0 message");
  // A page whose value is not an array is a failing reply, not a list.
  const bad = await listAll(always(json(200, { value: "nope" })), url);
  assert.ok("error" in bad && bad.error.note === undefined);
  // A complete list comes back as items.
  const fine = await listAll(always(json(200, list([{ name: "a" }, 7]))), url);
  assert.ok(!("error" in fine));
  assert.deepEqual(fine.items, [{ name: "a" }], "non-objects in value are dropped");
});

test("azure: a list still carrying a nextLink after ARM_MAX_PAGES pages is skipped with the note, never judged on the part read", async () => {
  let pages = 0;
  const kvPath = `${S}/providers/Microsoft.KeyVault/vaults`;
  const rs = await runAz(fake({
    // Every page holds a weak vault: judged on the part, the check would fail.
    [kvPath]: (u: string) => { pages++; return json(200, list([{ id: `${RG}/x/kv${pages}`, name: `kv${pages}`, properties: { enableSoftDelete: false } }], `${ARM}${kvPath}?api-version=x&$skiptoken=${pages}`)); },
  }));
  assert.equal(pages, ARM_MAX_PAGES);
  const kv = one(rs, "keyvault_recoverable");
  assert.equal(kv.result, "skipped");
  assert.equal(kv.resource, `subscription ${SUB}`);
  assert.equal(kv.detail, `key vaults not readable: the list stopped after ${ARM_MAX_PAGES} page(s) and ${ARM_MAX_PAGES} item(s) with a nextLink still left, so it was not judged on a partial list`);
});

test("azure: a nextLink off management.azure.com leaves the list unfinished, so the check is skipped with the note", async () => {
  const rs = await runAz(fake({ [`${S}/providers/Microsoft.Compute/disks`]: list([{ id: `${RG}/x/os1`, name: "os1", properties: {} }], "https://evil.example/next") }));
  const d = one(rs, "disk_encryption");
  assert.equal(d.result, "skipped");
  assert.match(d.detail, /^managed disks not readable: the list stopped after 1 page\(s\) and 1 item\(s\) with a nextLink still left/);
});

test("azure: an empty subscription skips what has nothing to judge, and fails backup for want of a vault", async () => {
  const empty = list([]);
  const rs = await runAz(fake({
    [`${S}/providers/Microsoft.Security/pricings`]: list([{ name: "Containers", properties: { pricingTier: "Free", deprecated: true } }]),
    [`${S}/providers/Microsoft.Security/secureScores`]: list([{ name: "other" }]),
    [`${S}/providers/Microsoft.KeyVault/vaults`]: empty,
    [`${S}/providers/Microsoft.Storage/storageAccounts`]: empty,
    [`${S}/providers/Microsoft.Sql/servers`]: empty,
    [`${S}/providers/Microsoft.Network/networkSecurityGroups`]: empty,
    [`${S}/providers/Microsoft.Compute/disks`]: empty,
    [`${S}/providers/Microsoft.RecoveryServices/vaults`]: empty,
    [`${S}/providers/Microsoft.OperationalInsights/workspaces`]: empty,
    [`${S}/providers/Microsoft.Compute/virtualMachines`]: list([{ name: "no-id-vm" }]),
  }));
  const want: Record<string, [string, RegExp]> = {
    defender_plans: ["skipped", /no current Defender for Cloud plan/],
    secure_score: ["skipped", /no ascScore percentage/],
    keyvault_recoverable: ["skipped", /no key vault/],
    storage_secure_transfer: ["skipped", /no storage account/],
    storage_no_public_blob: ["skipped", /no storage account/],
    storage_min_tls: ["skipped", /no storage account/],
    sql_tde: ["skipped", /no Azure SQL database \(master excluded\)/],
    sql_firewall_not_open: ["skipped", /no Azure SQL logical server/],
    nsg_no_open_admin_ports: ["skipped", /no network security group/],
    disk_encryption: ["skipped", /no managed disk/],
    backup_protected_items: ["fail", /no Recovery Services vault, so nothing is backed up/],
    backup_jobs_succeeded: ["skipped", /^no Recovery Services vault$/],
    restore_tested: ["skipped", /^no Recovery Services vault$/],
    log_analytics_retention: ["skipped", /no Log Analytics workspace/],
    vm_patches_current: ["skipped", /no virtual machine/],
  };
  for (const [check, [result, detail]] of Object.entries(want)) {
    const r = one(rs, check);
    assert.equal(r.result, result, `${check}: ${r.detail}`);
    assert.match(r.detail, detail, check);
  }
});

test("azure defender_plans: Arm on Standard passes; a Standard plan passes even when nothing needs it or resources are unreadable; no tier reads as null", async () => {
  const pricings = list([
    { name: "Arm", properties: { pricingTier: "Standard" } },
    { name: "VirtualMachines" },
    { name: "KeyVaults", properties: { pricingTier: "Standard" } },
    { name: "StorageAccounts", properties: { pricingTier: "Standard" } },
  ]);
  const resourcesRoute = (url: string): HttpReply => {
    const want = /resourceType eq '([^']+)'/.exec(decodeURIComponent(url))?.[1];
    if (want === "Microsoft.Storage/storageAccounts") return armErr(403, "denied");
    return json(200, list(want === "Microsoft.Compute/virtualMachines" ? [{ id: `${RG}/x/vm1` }] : []));
  };
  const rs = az(await runAz(fake({ [`${S}/providers/Microsoft.Security/pricings`]: pricings, [`${S}/resources`]: resourcesRoute })), "defender_plans");
  const by = Object.fromEntries(rs.map((r) => [r.resource.split(" ")[2], r]));
  assert.deepEqual([by.Arm.result, by.VirtualMachines.result, by.KeyVaults.result, by.StorageAccounts.result], ["pass", "fail", "pass", "pass"]);
  assert.match(by.VirtualMachines.detail, /^pricingTier is undefined; the subscription has 1 Microsoft.Compute\/virtualMachines/);
  assert.match(by.KeyVaults.detail, /the subscription has no Microsoft.KeyVault\/vaults, so the plan is not required/);
  assert.match(by.StorageAccounts.detail, /resources not listable .*Microsoft.Storage\/storageAccounts \(HTTP 403: denied/);
});

test("azure: items without properties are judged on Azure's documented defaults, and named ? when unnamed", async () => {
  const rs = await runAz(fake({
    [`${S}/providers/Microsoft.Security/secureScores`]: list([{ name: "ascScore" }]),
    [`${S}/providers/Microsoft.Insights/diagnosticSettings`]: list([{ name: "bare" }, { name: "all-logs", properties: { storageAccountId: "st", logs: [{ categoryGroup: "allLogs", enabled: true }] } }]),
    [`${S}/providers/Microsoft.KeyVault/vaults`]: list([{ name: "kv-bare" }]),
    [`${S}/providers/Microsoft.Storage/storageAccounts`]: list([{ id: `${RG}/x/st9`, name: "st9" }]),
    [`${S}/providers/Microsoft.Network/networkSecurityGroups`]: list([
      { name: "bare-nsg" },
      { id: `${RG}/x/edge`, name: "edge", properties: { securityRules: [
        { name: "no-props" },
        { properties: { direction: "Inbound", access: "Allow", protocol: "*", sourceAddressPrefix: "Internet", destinationPortRange: "22" } },
        { name: "odd-port", properties: { direction: "Inbound", access: "Allow", protocol: "Tcp", sourceAddressPrefix: "*", destinationPortRange: "ssh" } },
      ] } },
    ]),
    [`${S}/providers/Microsoft.Authorization/policyAssignments`]: list([{ name: "a" }, { name: "b", properties: { enforcementMode: "DoNotEnforce" } }, { name: "c", properties: {} }]),
    [`${S}/providers/Microsoft.Compute/disks`]: list([{ name: "d0" }, { id: `${RG}/x/d1`, name: "d1", properties: { encryptionSettingsCollection: { enabled: true } } }]),
  }));
  assert.equal(one(rs, "secure_score").result, "skipped");
  const ds = one(rs, "activity_log_export");
  assert.equal(ds.result, "pass");
  assert.match(ds.detail, /^2 subscription diagnostic setting\(s\), 1 export .*\("all-logs"\)/);
  const kv = one(rs, "keyvault_recoverable");
  assert.deepEqual([kv.resource, kv.result], ["key vault kv-bare", "fail"]);
  assert.equal(kv.detail, "enableSoftDelete not returned (Azure's documented default is true), enablePurgeProtection null; both true required");
  assert.deepEqual([one(rs, "storage_secure_transfer").result, one(rs, "storage_secure_transfer").detail], ["fail", "supportsHttpsTrafficOnly is null; true required"]);
  assert.deepEqual([one(rs, "storage_no_public_blob").result, one(rs, "storage_no_public_blob").detail], ["pass", "allowBlobPublicAccess is not set (Azure reads that as false); false required"]);
  assert.match(one(rs, "storage_min_tls").detail, /not set \(Azure reads that as TLS 1.0\)/);
  const nsg = Object.fromEntries(az(rs, "nsg_no_open_admin_ports").map((r) => [r.resource, r]));
  assert.equal(nsg["nsg bare-nsg"].result, "pass");
  assert.match(nsg["nsg bare-nsg"].detail, /^0 custom rule\(s\)/);
  assert.equal(nsg["nsg prod/edge"].result, "fail");
  assert.match(nsg["nsg prod/edge"].detail, /^3 custom rule\(s\); inbound Allow from the Internet on \?:22;/);
  const pa = one(rs, "policy_assignments");
  assert.equal(pa.detail, "3 policy assignment(s) apply to the subscription (2 with enforcementMode Default); at least one required");
  const disks = Object.fromEntries(az(rs, "disk_encryption").map((r) => [r.resource, r]));
  assert.deepEqual([disks["disk d0"].result, disks["disk d0"].detail], ["fail", "encryption.type null, Azure Disk Encryption off; encryption at rest required"]);
  assert.deepEqual([disks["disk prod/d1"].result, disks["disk prod/d1"].detail], ["pass", "encryption.type null, Azure Disk Encryption on; encryption at rest required"]);
});

test("azure NSG helpers: an unparseable port spec opens nothing, a rule without properties or a non-Inbound one is passed over", () => {
  assert.deepEqual(adminPortsIn("ssh"), []);
  assert.deepEqual(adminPortsIn(" 3389 - 3390 "), [3389]);
  assert.deepEqual(openAdminRules({}), []);
  assert.deepEqual(openAdminRules({ properties: { securityRules: [{ name: "x" }, { name: "out", properties: { direction: "Outbound", access: "Allow", protocol: "Tcp", sourceAddressPrefix: "*", destinationPortRange: "*" } }] } }), []);
});

test("azure backup: a vault without an id and unreadable protected items are skipped; with no jobs read, restore_tested is skipped", async () => {
  const rsv2 = `${RG}/providers/Microsoft.RecoveryServices/vaults/rsv2`;
  const rs = await runAz(fake({
    [`${S}/providers/Microsoft.RecoveryServices/vaults`]: list([{ name: "ghost" }, { id: rsv2, name: "rsv2" }]),
    [`${rsv2}/backupProtectedItems`]: armErr(403, "no backup reader"),
    [`${rsv2}/backupJobs`]: armErr(403, "no backup reader"),
  }));
  const prot = Object.fromEntries(az(rs, "backup_protected_items").map((r) => [r.resource, r]));
  assert.deepEqual([prot["recovery vault ghost"].result, prot["recovery vault ghost"].detail], ["skipped", "the vault has no id"]);
  assert.equal(prot["recovery vault prod/rsv2"].result, "skipped");
  assert.match(prot["recovery vault prod/rsv2"].detail, /^protected items not readable: HTTP 403: no backup reader/);
  const jobs = az(rs, "backup_jobs_succeeded");
  assert.deepEqual(jobs.map((r) => [r.resource, r.result]), [["recovery vault prod/rsv2", "skipped"]], "the vault without an id gets no job result");
  assert.match(jobs[0].detail, /^backup jobs not readable: HTTP 403/);
  const rt = one(rs, "restore_tested");
  assert.deepEqual([rt.result, rt.detail], ["skipped", "no vault's backup jobs could be read"]);
});

test("azure backup_jobs_succeeded: each item's latest finished job counts; warnings are counted, Cancelled fails, odd jobs are passed over", async () => {
  const jobs = list([
    { name: "bare" },
    { name: "no-time", properties: { operation: "Backup", status: "Failed", entityFriendlyName: "vm9" } },
    { name: "running", properties: { operation: "Backup", status: "InProgress", entityFriendlyName: "vm8", startTime: "2026-10-14T01:00:00Z" } },
    { name: "vm1-new", properties: { operation: "Backup", status: "Completed", entityFriendlyName: "vm1", startTime: "2026-10-14T01:00:00Z" } },
    { name: "vm1-old", properties: { operation: "Backup", status: "Failed", entityFriendlyName: "vm1", startTime: "2026-10-12T01:00:00Z" } },
    { name: "vm2", properties: { operation: "Backup", status: "CompletedWithWarnings", entityFriendlyName: "vm2", startTime: "2026-10-14T02:00:00Z" } },
    { name: "unnamed-entity", properties: { operation: "Backup", status: "Cancelled", startTime: "2026-10-14T03:00:00Z" } },
    { properties: { operation: "Backup", status: "Completed", startTime: "2026-10-14T04:00:00Z" } },
  ]);
  const rs = await runAz(fake({ [`${RG}/providers/Microsoft.RecoveryServices/vaults/rsv/backupJobs`]: jobs }));
  const b = one(rs, "backup_jobs_succeeded");
  assert.equal(b.result, "fail");
  assert.equal(b.detail, "4 item(s) backed up in the last 7 days; 3 latest job(s) completed (1 with warnings); not completed: unnamed-entity Cancelled; every item's latest job Completed required");
  const rt = one(rs, "restore_tested");
  assert.deepEqual([rt.result, rt.detail], ["fail", "no completed restore job in 1 vault(s) within 365 days; a restore test in the period required, or record one done outside Azure Backup"]);
});

test("azure backup_jobs_succeeded: no finished backup in the window fails; a restore in the period passes restore_tested", async () => {
  const rs = await runAz(fake({ [`${RG}/providers/Microsoft.RecoveryServices/vaults/rsv/backupJobs`]: list([
    { name: "old", properties: { operation: "Backup", status: "Completed", entityFriendlyName: "vm1", startTime: "2026-09-01T00:00:00Z" } },
    { name: "r", properties: { operation: "Restore", status: "Completed", entityFriendlyName: "vm1", startTime: "2026-10-01T00:00:00Z" } },
  ]) }), { "azure-backup-window-days": "3" });
  const b = one(rs, "backup_jobs_succeeded");
  assert.deepEqual([b.result, b.detail], ["fail", "no finished backup job in the last 3 days; each protected item's latest job Completed required"]);
  const rt = one(rs, "restore_tested");
  assert.deepEqual([rt.result, rt.detail], ["pass", "1 completed restore job(s) in 1 vault(s) within 365 days; latest 2026-10-01"]);
});

test("azure jobTime: Azure Backup's 12-hour clock, midnight as 12 AM and afternoon as PM", () => {
  assert.equal(jobTime(new Date("2026-10-15T00:05:09Z")), "2026-10-15 12:05:09 AM");
  assert.equal(jobTime(new Date("2026-10-15T09:30:00Z")), "2026-10-15 09:30:00 AM");
  assert.equal(jobTime(new Date("2026-10-15T12:00:00Z")), "2026-10-15 12:00:00 PM");
  assert.equal(jobTime(new Date("2026-10-15T23:59:59Z")), "2026-10-15 11:59:59 PM");
});

test("azure log_analytics_retention: a workspace without retentionInDays is skipped, the others are judged", async () => {
  const rs = az(await runAz(fake({ [`${S}/providers/Microsoft.OperationalInsights/workspaces`]: list([{ name: "w0" }, { id: `${RG}/x/w1`, name: "w1", properties: { retentionInDays: 400 } }]) })), "log_analytics_retention");
  assert.deepEqual(rs.map((r) => [r.resource, r.result, r.detail.split(";")[0]]), [
    ["log analytics workspace w0", "skipped", "retentionInDays not returned"],
    ["log analytics workspace prod/w1", "pass", "retentionInDays 400"],
  ]);
});

test("azure sql: servers without an id are passed over; unreadable databases, TDE state and firewall rules are skipped", async () => {
  const sql2 = `${RG}/providers/Microsoft.Sql/servers/sql2`, sql1 = `${RG}/providers/Microsoft.Sql/servers/sql1`;
  const rs = await runAz(fake({
    [`${S}/providers/Microsoft.Sql/servers`]: list([{ name: "ghost" }, { id: sql1, name: "sql1" }, { id: sql2, name: "sql2" }]),
    [`${sql1}/databases`]: list([{ id: `${sql1}/databases/app`, name: "app" }, { id: `${sql1}/databases/hr`, name: "hr" }, { name: "no-id" }]),
    [`${sql1}/databases/app/transparentDataEncryption/current`]: json(200, "not an object"),
    [`${sql1}/databases/hr/transparentDataEncryption/current`]: armErr(500, "backend busy"),
    [`${sql2}/databases`]: armErr(403, "denied"),
    [`${sql2}/firewallRules`]: armErr(403, "denied"),
  }));
  const tde = Object.fromEntries(az(rs, "sql_tde").map((r) => [r.resource, r]));
  assert.deepEqual(Object.keys(tde).sort(), ["sql database prod/sql1/app", "sql database prod/sql1/hr", "sql server prod/sql2"]);
  for (const r of Object.values(tde)) assert.equal(r.result, "skipped");
  assert.equal(tde["sql database prod/sql1/app"].detail, "TDE state not readable: HTTP 200");
  assert.match(tde["sql database prod/sql1/hr"].detail, /^TDE state not readable: HTTP 500: backend busy/);
  assert.match(tde["sql server prod/sql2"].detail, /^databases not readable: HTTP 403: denied/);
  const fw = Object.fromEntries(az(rs, "sql_firewall_not_open").map((r) => [r.resource, r]));
  assert.deepEqual(Object.keys(fw).sort(), ["sql server prod/sql1", "sql server prod/sql2"]);
  assert.equal(fw["sql server prod/sql2"].result, "skipped");
  assert.match(fw["sql server prod/sql2"].detail, /^firewall rules not readable/);
});

test("azure sql_firewall_not_open: malformed addresses are passed over; an unnamed rule wider than a /8 fails as ?", async () => {
  const rs = await runAz(fake({ [`${RG}/providers/Microsoft.Sql/servers/sql1/firewallRules`]: list([
    { name: "octet", properties: { startIpAddress: "300.0.0.1", endIpAddress: "1.2.3.4" } },
    { name: "number", properties: { startIpAddress: 5, endIpAddress: "1.1.1.1" } },
    { name: "no-props" },
    { properties: { startIpAddress: "1.0.0.0", endIpAddress: "200.0.0.0" } },
  ]) }));
  const r = one(rs, "sql_firewall_not_open");
  assert.equal(r.result, "fail");
  assert.match(r.detail, /^publicNetworkAccess null; 4 firewall rule\(s\); wider than a \/8: \? 1\.0\.0\.0-200\.0\.0\.0;/);
});

test("azure vm_patches_current: windows and linux patch modes, unreadable or unreported power state, an assessment in progress or empty", async () => {
  const vm = (n: string) => `${RG}/providers/Microsoft.Compute/virtualMachines/${n}`;
  const rs = az(await runAz(fake({
    [`${S}/providers/Microsoft.Compute/virtualMachines`]: list([
      { id: vm("win"), name: "win", properties: { osProfile: { windowsConfiguration: { patchSettings: { patchMode: "AutomaticByOS" } } } } },
      { id: vm("bare"), name: "bare" },
      { id: vm("prog"), name: "prog", properties: { osProfile: { linuxConfiguration: {} } } },
      { id: vm("empty"), name: "empty", properties: { osProfile: { linuxConfiguration: { patchSettings: {} } } } },
      { id: vm("warn"), name: "warn", properties: {} },
      { id: vm("unread"), name: "unread" },
    ]),
    [`${vm("win")}/instanceView`]: patchView({ ...goodPatch, criticalAndSecurityPatchCount: 1 }),
    [`${vm("bare")}/instanceView`]: { statuses: [{}, { code: "ProvisioningState/succeeded" }] },
    [`${vm("prog")}/instanceView`]: patchView({ status: "InProgress" }),
    [`${vm("empty")}/instanceView`]: patchView({}),
    [`${vm("warn")}/instanceView`]: patchView({ ...goodPatch, status: "CompletedWithWarnings" }),
    [`${vm("unread")}/instanceView`]: armErr(404, "gone"),
  })), "vm_patches_current");
  const by = Object.fromEntries(rs.map((r) => [r.resource.replace("vm prod/", ""), r]));
  assert.equal(by.win.result, "fail");
  assert.match(by.win.detail, /^patchMode "AutomaticByOS"; last assessment Succeeded 1 day\(s\) ago, 1 critical or security patch\(es\) pending, 2 other;/);
  assert.deepEqual([by.bare.result, by.bare.detail], ["skipped", "power state not reported: only running VMs are assessed"]);
  assert.equal(by.prog.result, "skipped");
  assert.match(by.prog.detail, /^patchMode null; last assessment InProgress, \? critical or security patch\(es\) pending, \? other; the assessment is still running$/);
  assert.equal(by.empty.result, "fail");
  assert.match(by.empty.detail, /^patchMode null; last assessment status unknown, \? critical/);
  assert.equal(by.warn.result, "pass", by.warn.detail);
  assert.equal(by.unread.result, "skipped");
  assert.match(by.unread.detail, /^instance view not readable: HTTP 404: gone/);
});

test("azure: the default VM fixture route is still the one judged when not overridden (guards the fixture paths used above)", async () => {
  const r = one(await runAz(fake({ [`${VM}/instanceView`]: patchView(goodPatch) })), "vm_patches_current");
  assert.equal(r.result, "pass");
});

// ── Cloudflare ────────────────────────────────────────────────────────────────────────────────────

const Z = `/zones/${ZONE}`, A = `/accounts/${ACCOUNT}`;
type CfRoute = CfResponse | ((path: string) => CfResponse);
const cf = (rs: Result[], check: string) => rs.filter((r) => r.check === `cloudflare.${check}`);
const zone = async (over: Record<string, CfRoute> = {}) => (await zoneChecks(fakeCloudflare(over), ZONE, NOW));
const acct = async (over: Record<string, CfRoute> = {}, maxSuperAdmins = 3) => accountChecks(fakeCloudflare(over), ACCOUNT, { maxSuperAdmins });
const pageOf = (path: string) => Number(/[?&]page=(\d+)/.exec(path)?.[1]);
/** A list endpoint that never ends: every page is read, and result_info.total_pages (when given) says there are more. */
const endless = (item: (page: number) => unknown, totalPages?: number, perPage = 1) => (path: string): CfResponse =>
  okBody(Array.from({ length: perPage }, (_, i) => item(pageOf(path) * 1000 + i)), totalPages ? { result_info: { total_pages: totalPages } } : {});

test("cloudflare zone: an unreadable zone skips every zone check with the reason", async () => {
  const r = await zone({ [Z]: errBody(403, "forbidden") });
  assert.equal(r.results.length, ZONE_CHECKS.length);
  assert.equal(r.accountId, undefined);
  for (const x of r.results) assert.deepEqual([x.resource, x.result, x.detail], [`zone ${ZONE}`, "skipped", "zone not readable: HTTP 403: forbidden (the token may lack the read permission for this call, or the feature is not on the plan)"]);
});

test("cloudflare zone: a zone without name or account is named by its id; a plan named Enterprise skips bot judgement", async () => {
  const r = await zone({ [Z]: okBody({ id: ZONE, plan: { name: "Enterprise Website" } }), [`${Z}/bot_management`]: okBody({ fight_mode: false }) });
  assert.equal(r.name, ZONE);
  assert.equal(r.accountId, undefined);
  const bot = cf(r.results, "bot_protection")[0];
  assert.deepEqual([bot.resource, bot.result], [`zone ${ZONE}`, "skipped"]);
  assert.match(bot.detail, /^Enterprise plan/);
});

test("cloudflare zone: with no plan, no fight mode and no sbfm value bot protection fails; sbfm managed_challenge passes", async () => {
  const none = cf((await zone({ [Z]: okBody({ id: ZONE, name: "example.com" }), [`${Z}/bot_management`]: okBody({}) })).results, "bot_protection")[0];
  assert.equal(none.result, "fail");
  assert.match(none.detail, /^fight_mode is undefined, sbfm_definitely_automated is null;/);
  const sbfm = cf((await zone({ [`${Z}/bot_management`]: okBody({ fight_mode: false, sbfm_definitely_automated: "managed_challenge" }) })).results, "bot_protection")[0];
  assert.deepEqual([sbfm.result, sbfm.detail], ["pass", "Super Bot Fight Mode acts on definitely automated traffic: managed_challenge"]);
});

test("cloudflare zone: HSTS as a plain value, DNSSEC with no result, and rulesets without ids or with no rules", async () => {
  const rs = (await zone({
    [`${Z}/settings/security_header`]: okBody({ id: "security_header", value: "off" }),
    [`${Z}/dnssec`]: okBody(null),
    [`${Z}/rulesets/phases/http_request_firewall_managed/entrypoint`]: okBody({ rules: [{ action: "execute" }, { action: "execute", enabled: false, action_parameters: { id: "x" } }] }),
    [`${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`]: errBody(404, "not found"),
    [`${Z}/rulesets/phases/http_ratelimit/entrypoint`]: okBody("no ruleset object"),
  })).results;
  const hsts = cf(rs, "hsts")[0];
  assert.deepEqual([hsts.result, hsts.detail.split(";")[0]], ["fail", "HSTS enabled=undefined max_age=undefined include_subdomains=undefined"]);
  assert.deepEqual([cf(rs, "dnssec")[0].result, cf(rs, "dnssec")[0].detail], ["fail", "DNSSEC status is undefined; active required"]);
  const waf = cf(rs, "waf_managed_ruleset")[0];
  assert.deepEqual([waf.result, waf.detail], ["pass", "1 enabled execute rule(s) in phase http_request_firewall_managed (rulesets ?); at least one required"]);
  const custom = cf(rs, "waf_custom_rules")[0];
  assert.deepEqual([custom.result, custom.detail], ["fail", "0 custom rule(s) in phase http_request_firewall_custom, 0 enabled with a block or challenge action; at least one required"]);
  assert.match(cf(rs, "rate_limiting_rules")[0].detail, /^0 rate limiting rule\(s\)/);
  assert.equal(cf(rs, "rate_limiting_rules")[0].result, "fail");
  // An entrypoint with rules but no enabled execute rule names no ruleset.
  const noExec = cf((await zone({ [`${Z}/rulesets/phases/http_request_firewall_managed/entrypoint`]: okBody({ rules: [{ action: "log", enabled: true }] }) })).results, "waf_managed_ruleset")[0];
  assert.deepEqual([noExec.result, noExec.detail], ["fail", "0 enabled execute rule(s) in phase http_request_firewall_managed; at least one required"]);
});

test("cloudflare zone: a truncated certificate pack list adds one explicit skipped result, and the packs read are still judged", async () => {
  let pages = 0;
  const packs = (p: string) => { pages++; return endless((n) => ({ id: `p${n}`, type: "universal", status: "active", certificates: [{ expires_on: inDays(60) }] }), 999)(p); };
  const rs = cf((await zone({ [`${Z}/ssl/certificate_packs`]: packs })).results, "edge_certificates_valid");
  assert.equal(pages, CF_MAX_PAGES);
  const cut = rs.filter((r) => r.result === "skipped");
  assert.equal(cut.length, 1);
  assert.equal(cut[0].resource, "zone example.com");
  assert.equal(cut[0].detail, `the certificate pack list stopped after ${CF_MAX_PAGES} page(s) and ${CF_MAX_PAGES} item(s) of 999 page(s) (result_info.total_pages), so it was not judged as a whole`);
  assert.deepEqual([cut[0].itemsRead, cut[0].pagesRead, cut[0].complete], [CF_MAX_PAGES, CF_MAX_PAGES, false]);
  assert.equal(rs.filter((r) => r.result === "pass").length, CF_MAX_PAGES);
});

test("cloudflare zone: no pack fails; a pack not active fails; an active pack with no expiry is skipped", async () => {
  const none = cf((await zone({ [`${Z}/ssl/certificate_packs`]: okBody([]) })).results, "edge_certificates_valid");
  assert.deepEqual(none.map((r) => [r.result, r.detail]), [["fail", "no edge certificate pack on the zone; HTTPS through Cloudflare needs one"]]);
  const rs = cf((await zone({ [`${Z}/ssl/certificate_packs`]: okBody([
    { status: "pending_validation" },
    { id: "p2", type: "universal", status: "active", certificates: [{}, "x"] },
  ]) })).results, "edge_certificates_valid");
  assert.deepEqual(rs.map((r) => [r.resource, r.result, r.detail]), [
    ["zone example.com certificate pack unknown ?", "fail", "pack status is \"pending_validation\"; active required"],
    ["zone example.com certificate pack universal p2", "skipped", "pack is active but the API returned no certificate expiry"],
  ]);
});

test("cloudflare zone: a truncated custom hostname list (no total_pages) adds a skipped result and marks every judged one incomplete", async () => {
  const hosts = endless((n) => ({ id: `h${n}`, hostname: `h${n}.customer.test`, ssl: { settings: { min_tls_version: "1.2" } } }), undefined, 50);
  const rs = cf((await zone({ [`${Z}/custom_hostnames`]: hosts })).results, "custom_hostname_min_tls");
  const cut = rs.filter((r) => r.result === "skipped");
  assert.equal(cut.length, 1);
  assert.equal(cut[0].detail, `the custom hostname list stopped after ${CF_MAX_PAGES} page(s) and ${CF_MAX_PAGES * 50} item(s) with more pages left, so it was not judged as a whole`);
  const judged = rs.filter((r) => r.result === "pass");
  assert.equal(judged.length, CF_MAX_PAGES * 50);
  assert.ok(judged.every((r) => r.complete === false && r.pagesRead === CF_MAX_PAGES && r.detail.endsWith(`; the hostname list stopped at ${CF_MAX_PAGES} pages`)));
});

test("cloudflare zone: a hostname without its own min_tls_version takes the zone's; with the zone's unreadable it is skipped", async () => {
  const hosts = okBody([{ id: "h1", hostname: "a.customer.test" }, { id: "h2", ssl: {} }, { ssl: { settings: {} } }]);
  const rs = cf((await zone({ [`${Z}/custom_hostnames`]: hosts })).results, "custom_hostname_min_tls");
  assert.deepEqual(rs.map((r) => r.resource), ["custom hostname a.customer.test", "custom hostname h2", "custom hostname ?"]);
  for (const r of rs) {
    assert.equal(r.result, "pass");
    assert.equal(r.detail, "min_tls_version is \"1.2\" (not set on the hostname; the zone's value applies); 1.2 or 1.3 required");
    assert.equal(r.complete, true);
  }
  const unread = cf((await zone({ [`${Z}/custom_hostnames`]: hosts, [`${Z}/settings/min_tls_version`]: errBody(403) })).results, "custom_hostname_min_tls");
  for (const r of unread) {
    assert.deepEqual([r.result, r.detail, r.observed], ["skipped", "no min_tls_version on the hostname and the zone's could not be read", undefined]);
  }
});

test("cloudflare zone: a custom hostname error with no error list is a refused call, not 'not applicable'", async () => {
  for (const body of [null, { success: false }]) {
    const r = cf((await zone({ [`${Z}/custom_hostnames`]: { status: 500, body } })).results, "custom_hostname_min_tls")[0];
    assert.equal(r.result, "skipped");
    assert.equal(r.detail, "custom hostnames (Cloudflare for SaaS) not readable: HTTP 500");
    assert.equal(r.apiError?.status, 500);
  }
});

test("cloudflare account: settings missing from the account answer skip enforce_twofactor", async () => {
  for (const result of [null, { id: ACCOUNT }]) {
    const r = cf(await acct({ [A]: okBody(result) }), "account_enforces_2fa")[0];
    assert.deepEqual([r.result, r.detail], ["skipped", "the API did not return settings.enforce_twofactor"]);
  }
});

test("cloudflare account: a truncated member list skips both member checks with the cut note, never judging the part read", async () => {
  // Every member read is a Super Administrator without 2FA: judged on the part, both checks would fail.
  const members = endless((n) => ({ id: `m${n}`, status: "accepted", roles: [{ name: SUPER_ADMIN }], user: { two_factor_authentication_enabled: false } }), 999);
  const rs = await acct({ [`${A}/members`]: members });
  for (const c of ["members_have_2fa", "super_admins_limited"]) {
    const r = cf(rs, c);
    assert.equal(r.length, 1, c);
    assert.equal(r[0].result, "skipped");
    assert.equal(r[0].detail, `the member list stopped after ${CF_MAX_PAGES} page(s) and ${CF_MAX_PAGES} item(s) of 999 page(s) (result_info.total_pages), so it was not judged as a whole`);
    assert.deepEqual([r[0].itemsRead, r[0].pagesRead, r[0].complete], [CF_MAX_PAGES, CF_MAX_PAGES, false]);
  }
});

test("cloudflare account: member status, deny policies and unknown 2FA shape the member checks", async () => {
  const rs = await acct({ [`${A}/members`]: okBody([
    { id: "gone", status: "rejected", roles: [{ name: SUPER_ADMIN }], user: { two_factor_authentication_enabled: false } },
    { id: "invited", status: "pending", roles: [{ name: SUPER_ADMIN }] },
    { id: "via-policy", policies: [{ access: "allow", permission_groups: [{ name: SUPER_ADMIN }] }], user: { two_factor_authentication_enabled: true } },
    { id: "denied", status: "accepted", policies: [{ access: "deny", permission_groups: [{ name: SUPER_ADMIN }] }], user: {} },
    { status: "accepted" },
  ]) }, 1);
  const tfa = cf(rs, "members_have_2fa")[0];
  assert.deepEqual([tfa.result, tfa.detail], ["pass", "1 accepted member(s) with 2FA, 0 without, 2 not shown; all required"]);
  const sup = cf(rs, "super_admins_limited")[0];
  assert.deepEqual([sup.result, sup.detail], ["fail", `2 member(s) hold "${SUPER_ADMIN}" (member ids invited, via-policy); at most 1 allowed (--max-super-admins)`]);
  const unknown = cf(await acct({ [`${A}/members`]: okBody([{ id: "x", status: "accepted" }]) }), "members_have_2fa")[0];
  assert.deepEqual([unknown.result, unknown.detail], ["skipped", "the API did not show two_factor_authentication_enabled for any accepted member"]);
  const nobody = cf(await acct({ [`${A}/members`]: okBody([]) }), "super_admins_limited")[0];
  assert.deepEqual([nobody.result, nobody.detail], ["pass", `0 member(s) hold "${SUPER_ADMIN}"; at most 3 allowed (--max-super-admins)`]);
});

test("cloudflare account: a truncated token list adds one skipped result and still judges each token read", async () => {
  const tokens = endless((n) => ({ id: `t${n}`, name: `tok${n}`, status: "active", expires_on: inDays(30) }), 500);
  const rs = cf(await acct({ [`${A}/tokens`]: tokens }), "account_tokens_expire");
  const cut = rs.filter((r) => r.result === "skipped");
  assert.equal(cut.length, 1);
  assert.equal(cut[0].resource, `account ${ACCOUNT}`);
  assert.match(cut[0].detail, /^the API token list stopped after 200 page\(s\) and 200 item\(s\) of 500 page\(s\)/);
  assert.equal(rs.filter((r) => r.result === "pass").length, CF_MAX_PAGES);
});

test("cloudflare account: no active token is skipped; an unnamed token without expiry fails", async () => {
  const off = cf(await acct({ [`${A}/tokens`]: okBody([{ id: "t1", status: "disabled", expires_on: inDays(5) }]) }), "account_tokens_expire");
  assert.deepEqual(off.map((r) => [r.result, r.detail]), [["skipped", "no active account-owned API token is listed"]]);
  const bare = cf(await acct({ [`${A}/tokens`]: okBody([{}]) }), "account_tokens_expire");
  assert.deepEqual(bare.map((r) => [r.resource, r.result]), [["api token  (?)", "fail"]]);
  assert.match(bare[0].detail, /never expires/);
});

test("cloudflare account: a truncated Access app list adds a skipped result to each of the three Access checks", async () => {
  const apps = endless((n) => ({ id: `b${n}`, name: "Bookmark", type: "bookmark" }), 999);
  const rs = await acct({ [`${A}/access/apps`]: apps });
  for (const c of ["access_apps_have_policies", "access_mfa_required", "access_session_duration"]) {
    const r = cf(rs, c);
    assert.deepEqual(r.map((x) => x.result), ["skipped", "skipped"], c);
    assert.match(r[0].detail, /^the Access application list stopped after 200 page\(s\) and 200 item\(s\) of 999 page\(s\)/);
    assert.equal(r[0].complete, false);
    assert.equal(r[1].detail, "the account has no Access application that takes policies");
  }
});

test("cloudflare account: unreadable app policies skip policy and MFA; the session check fails only on a long application duration", async () => {
  const apps = okBody([
    { id: "long", name: "Long", domain: "long.example.com", type: "self_hosted", session_duration: "720h" },
    { id: "bad", name: "Bad", type: "self_hosted", session_duration: "forever" },
    { id: "def", type: "self_hosted" },
  ]);
  const deny = errBody(403, "forbidden");
  const rs = await acct({ [`${A}/access/apps`]: apps, [`${A}/access/apps/long/policies`]: deny, [`${A}/access/apps/bad/policies`]: deny, [`${A}/access/apps/def/policies`]: deny });
  const sd = Object.fromEntries(cf(rs, "access_session_duration").map((r) => [r.resource, r]));
  assert.deepEqual(Object.keys(sd), ["access app Long (long.example.com)", "access app Bad (bad)", "access app  (def)"]);
  assert.deepEqual([sd["access app Long (long.example.com)"].result, sd["access app Long (long.example.com)"].detail], ["fail", "session_duration is \"720h\"; 24h or less required"]);
  for (const k of ["access app Bad (bad)", "access app  (def)"]) {
    assert.equal(sd[k].result, "skipped");
    assert.match(sd[k].detail, /a policy session duration overrides the application's\) not readable: HTTP 403/);
  }
  for (const c of ["access_apps_have_policies", "access_mfa_required"]) assert.ok(cf(rs, c).every((r) => r.result === "skipped" && r.apiError?.status === 403), c);
});

test("cloudflare account: a policy or application session_duration that does not parse skips the session check", async () => {
  const app = (session_duration: string) => okBody([{ id: "app1", name: "Admin", type: "self_hosted", domain: "admin.example.com", session_duration }]);
  const allow = (extra: Record<string, unknown> = {}) => ({ id: "p1", decision: "allow", include: [{ email_domain: { domain: "example.com" } }], require: [{ auth_method: { auth_method: "mfa" } }], ...extra });
  const verdict = async (over: Record<string, CfRoute>) => cf(await acct(over), "access_session_duration")[0];
  const pol = await verdict({ [`${A}/access/apps/app1/policies`]: okBody([allow({ session_duration: "a week" })]) });
  assert.deepEqual([pol.result, pol.detail], ["skipped", "a policy session_duration \"a week\" does not parse"]);
  const inherits = await verdict({ [`${A}/access/apps`]: app("soon"), [`${A}/access/apps/app1/policies`]: okBody([allow()]) });
  assert.deepEqual([inherits.result, inherits.detail], ["skipped", "session_duration \"soon\" does not parse"]);
  const noAllow = await verdict({ [`${A}/access/apps`]: app("soon"), [`${A}/access/apps/app1/policies`]: okBody([{ id: "b", decision: "bypass", include: [{ ip: { ip: "10.0.0.0/8" } }] }]) });
  assert.deepEqual([noAllow.result, noAllow.detail], ["skipped", "session_duration \"soon\" does not parse"]);
  // No allow policy and a parseable application value: the application value is judged.
  const appOnly = await verdict({ [`${A}/access/apps/app1/policies`]: okBody([{ id: "b", decision: "bypass", include: [{ ip: { ip: "10.0.0.0/8" } }] }]) });
  assert.deepEqual([appOnly.result, appOnly.detail], ["pass", "session_duration is \"8h\"; 24h or less required for every allow policy"]);
});

test("cloudflare account: an allow policy for everyone that requires a group names who may enter", async () => {
  const rs = await acct({ [`${A}/access/apps/app1/policies`]: okBody([{ id: "p1", decision: "allow", include: [{ everyone: {} }], require: [{ group: { id: "g1" } }] }]) });
  const r = cf(rs, "access_apps_have_policies")[0];
  assert.equal(r.result, "pass");
  assert.match(r.detail, /^1 polic\(ies\): 1 allow \(0 let everyone in\)/);
  assert.equal(cf(rs, "access_mfa_required")[0].result, "fail");
});

test("cloudflare account: DNS filtering is in force with devices when locations are unreadable, and skipped when devices are", async () => {
  const verdict = async (over: Record<string, CfRoute>) => cf(await acct(over), "gateway_dns_filtering")[0];
  const devOnly = await verdict({ [`${A}/gateway/locations`]: errBody(403), [`${A}/devices/physical-devices`]: okBody([{ id: "d1" }]) });
  assert.equal(devOnly.result, "pass");
  assert.match(devOnly.detail, /; in force: \? DNS location\(s\), at least one enrolled device\(s\)$/);
  const locOnly = await verdict({ [`${A}/devices/physical-devices`]: errBody(403) });
  assert.equal(locOnly.result, "pass");
  assert.match(locOnly.detail, /; in force: 1 DNS location\(s\), \? enrolled device\(s\)$/);
  const devUnread = await verdict({ [`${A}/gateway/locations`]: okBody([]), [`${A}/devices/physical-devices`]: errBody(403, "no zero trust") });
  assert.equal(devUnread.result, "skipped");
  assert.match(devUnread.detail, /^enrolled devices not readable: HTTP 403: no zero trust/);
});

test("cloudflare account: posture rule types are listed; a configuration without settings fails antivirus", async () => {
  const rs = await acct({
    [`${A}/devices/posture`]: okBody([{ id: "d1", type: "firewall" }, { id: "d2", type: "firewall" }, { id: "d3", type: "os_version" }]),
    [`${A}/gateway/configuration`]: okBody({}),
  });
  assert.equal(cf(rs, "device_posture_rules")[0].detail, "3 device posture rule(s) (types: firewall, os_version); at least one required");
  const av = cf(rs, "gateway_antivirus")[0];
  assert.equal(av.result, "fail");
  assert.match(av.detail, /^antivirus.enabled_download_phase null, enabled_upload_phase null, fail_closed null; tls_decrypt.enabled null;/);
});

test("cloudflare account: R2 buckets are paged by cursor, and an unreadable r2.dev setting is skipped per bucket", async () => {
  const calls: string[] = [];
  const buckets = (p: string): CfResponse => p.includes("cursor=")
    ? okBody({ buckets: [{ name: "archive" }] })
    : okBody({ buckets: [{ name: "logs" }] }, { result_info: { cursor: "next page" } });
  const rs = cf(await accountChecks(fakeCloudflare({ [`${A}/r2/buckets`]: buckets, [`${A}/r2/buckets/archive/domains/managed`]: errBody(403, "no r2 read") }, calls), ACCOUNT, { maxSuperAdmins: 3 }), "r2_public_access_off");
  assert.ok(calls.includes(`${A}/r2/buckets?per_page=1000&cursor=next%20page`));
  assert.deepEqual(rs.map((r) => [r.resource, r.result]), [["r2 bucket logs", "pass"], ["r2 bucket archive", "skipped"]]);
  assert.match(rs[1].detail, /^the bucket's r2.dev setting not readable: HTTP 403: no r2 read/);
});

test("cloudflare: members, apps and plans with fields missing are named ? or read as empty", async () => {
  const m = await acct({ [`${A}/members`]: okBody([{ status: "accepted", roles: [{ name: SUPER_ADMIN }], user: { two_factor_authentication_enabled: false } }]) });
  assert.equal(cf(m, "members_have_2fa")[0].detail, "0 accepted member(s) with 2FA, 1 without (member ids ?); all required");
  assert.match(cf(m, "super_admins_limited")[0].detail, /^1 member\(s\) hold .* \(member ids \?\)/);
  // An mfa_config neither disabled nor naming authenticators defers to the level above (here: none, so a fail).
  const inherit = cf(await acct({
    [`${A}/access/apps`]: okBody([{ id: "app1", name: "Admin", type: "self_hosted", domain: "admin.example.com", mfa_config: {} }]),
    [`${A}/access/apps/app1/policies`]: okBody([{ id: "p", decision: "allow", include: [{ email_domain: { domain: "example.com" } }], mfa_config: { mfa_disabled: false } }]),
  }), "access_mfa_required")[0];
  assert.deepEqual([inherit.result, inherit.detail.split(" (")[0]], ["fail", "0 of 1 allow polic(ies) require MFA"]);
  const noId = cf(await acct({ [`${A}/access/apps`]: okBody([{ name: "Orphan", type: "self_hosted" }]) }), "access_apps_have_policies")[0];
  assert.deepEqual([noId.resource, noId.result], ["access app Orphan (?)", "skipped"]);
  // A plan object with neither legacy_id nor name is no plan: bot protection is judged, not skipped as Enterprise.
  const bot = cf((await zone({ [Z]: okBody({ id: ZONE, name: "example.com", plan: {} }), [`${Z}/bot_management`]: okBody({ fight_mode: false }) })).results, "bot_protection")[0];
  assert.equal(bot.result, "fail");
});
