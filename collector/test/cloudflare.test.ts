// The Cloudflare source against a fake API: one pass and one fail case per check, "skipped" when the
// API refuses, and the OPA sub-source.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cloudflare } from "../src/sources/cloudflare.ts";
import type { CfResponse, CloudflareApi } from "../src/sources/cloudflare/api.ts";
import { DEFAULT_POLICY_DIR, NO_POLICY, OPA_CHECKS, opaChecks, spawnOpa, type OpaRunner } from "../src/sources/cloudflare/opa.ts";
import type { OptionValue, Result } from "../src/types.ts";
import { ACCOUNT, NOW, ZONE, cannedOpa, errBody, fakeCloudflare, inDays, missingOpa, okBody } from "./helpers.ts";

const Z = `/zones/${ZONE}`, A = `/accounts/${ACCOUNT}`;
const setting = (id: string, value: unknown) => okBody({ id, value });

async function runCf(api: CloudflareApi | null, opts: Record<string, OptionValue> = {}, opa: OpaRunner = missingOpa): Promise<Result[]> {
  return cloudflare.run({ opts, env: {}, clients: { cloudflare: api, opa }, now: NOW, warn: () => {} });
}
const of = (rs: Result[], check: string) => rs.filter((r) => r.check === `cloudflare.${check}`);

// One override per check that turns its pass into a fail.
const FAILS: Record<string, Record<string, CfResponse>> = {
  min_tls_version: { [`${Z}/settings/min_tls_version`]: setting("min_tls_version", "1.0") },
  tls_1_3: { [`${Z}/settings/tls_1_3`]: setting("tls_1_3", "off") },
  always_use_https: { [`${Z}/settings/always_use_https`]: setting("always_use_https", "off") },
  automatic_https_rewrites: { [`${Z}/settings/automatic_https_rewrites`]: setting("automatic_https_rewrites", "off") },
  ssl_mode: { [`${Z}/settings/ssl`]: setting("ssl", "flexible") },
  hsts: { [`${Z}/settings/security_header`]: setting("security_header", { strict_transport_security: { enabled: true, max_age: 86400, include_subdomains: true } }) },
  browser_integrity_check: { [`${Z}/settings/browser_check`]: setting("browser_check", "off") },
  dnssec: { [`${Z}/dnssec`]: okBody({ status: "disabled" }) },
  waf_managed_ruleset: { [`${Z}/rulesets/phases/http_request_firewall_managed/entrypoint`]: errBody(404, "not found") },
  waf_custom_rules: { [`${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`]: okBody({ rules: [{ action: "log", enabled: true }, { action: "block", enabled: false }] }) },
  rate_limiting_rules: { [`${Z}/rulesets/phases/http_ratelimit/entrypoint`]: errBody(404, "not found") },
  bot_protection: { [`${Z}/bot_management`]: okBody({ fight_mode: false, sbfm_definitely_automated: "allow" }) },
  leaked_credential_checks: { [`${Z}/leaked-credential-checks`]: okBody({ enabled: false }) },
  edge_certificates_valid: { [`${Z}/ssl/certificate_packs`]: okBody([{ id: "p9", type: "sni_custom", status: "active", certificates: [{ expires_on: inDays(20) }] }]) },
  custom_hostname_min_tls: { [`${Z}/custom_hostnames`]: okBody([{ id: "h1", hostname: "old.customer.test", ssl: { settings: { min_tls_version: "1.0" } } }]) },
  page_shield: { [`${Z}/page_shield`]: okBody({ enabled: false }) },
  security_txt: { [`${Z}/security-center/securitytxt`]: okBody({ enabled: false, contact: [] }) },
  account_enforces_2fa: { [A]: okBody({ id: ACCOUNT, settings: { enforce_twofactor: false } }) },
  members_have_2fa: { [`${A}/members`]: okBody([{ id: "m1", status: "accepted", roles: [], user: { two_factor_authentication_enabled: false } }]) },
  super_admins_limited: { [`${A}/members`]: okBody(["a", "b", "c", "d"].map((id) => ({ id, status: "accepted", roles: [{ name: "Super Administrator - All Privileges" }], user: { two_factor_authentication_enabled: true } }))) },
  audit_log_available: { [`${A}/audit_logs`]: okBody([]) },
  account_tokens_expire: { [`${A}/tokens`]: okBody([{ id: "t2", name: "forever", status: "active" }]) },
  security_notifications: { [`${A}/alerting/v3/policies`]: okBody([{ id: "n2", alert_type: "billing_usage_alert", enabled: true }, { id: "n3", alert_type: "dos_attack_l7", enabled: false }]) },
  access_apps_have_policies: { [`${A}/access/apps/app1/policies`]: okBody([{ id: "p2", decision: "bypass", include: [{ everyone: {} }], require: [] }]) },
  access_mfa_required: { [`${A}/access/apps/app1/policies`]: okBody([{ id: "p3", decision: "allow", include: [{ email_domain: { domain: "example.com" } }], require: [] }]) },
  access_session_duration: { [`${A}/access/apps`]: okBody([{ id: "app1", name: "Admin", type: "self_hosted", domain: "admin.example.com", session_duration: "720h" }]) },
  gateway_dns_filtering: { [`${A}/gateway/rules`]: okBody([{ id: "g2", enabled: true, action: "allow", filters: ["dns"] }]) },
  device_posture_rules: { [`${A}/devices/posture`]: okBody([]) },
  r2_public_access_off: { [`${A}/r2/buckets/logs/domains/managed`]: okBody({ domain: "pub-1.r2.dev", enabled: true }) },
  usage_notification: { [`${A}/alerting/v3/policies`]: okBody([{ id: "n1", alert_type: "dos_attack_l7", enabled: true }, { id: "n4", alert_type: "billing_usage_alert", enabled: false }]) },
  tunnels_behind_access: { [`${A}/cfd_tunnel/tun1/configurations`]: okBody({ config: { ingress: [{ hostname: "open.example.com", service: "http://localhost:1" }, { service: "http_status:404" }] } }) },
  r2_retention_lock: { [`${A}/r2/buckets/logs/lock`]: okBody({ rules: [{ id: "old", enabled: false, condition: { type: "Indefinite" } }] }) },
  ai_gateway_authenticated: { [`${A}/ai-gateway/gateways`]: okBody([{ id: "main", authentication: false, collect_logs: true, guardrails: { response: { S1: "BLOCK" } } }]) },
  ai_gateway_logging: { [`${A}/ai-gateway/gateways`]: okBody([{ id: "main", authentication: true, collect_logs: false, guardrails: { response: { S1: "BLOCK" } } }]) },
  ai_gateway_output_filtered: { [`${A}/ai-gateway/gateways`]: okBody([{ id: "main", authentication: true, collect_logs: true, dlp: { enabled: true, policies: [{ id: "p1", enabled: true, action: "BLOCK", check: ["REQUEST"], profiles: [] }] }, guardrails: { prompt: { S1: "BLOCK" } } }]) },
  workers_no_plaintext_secrets: { [`${A}/workers/scripts/api/settings`]: okBody({ bindings: [{ name: "STRIPE_API_KEY", type: "plain_text", text: "sk_live_MUST_NOT_LEAK" }] }) },
  gateway_antivirus: { [`${A}/gateway/configuration`]: okBody({ settings: { antivirus: { enabled_download_phase: true }, tls_decrypt: { enabled: false } } }) },
};

test("every API check the source declares has a pass and a fail case here", () => {
  const api = cloudflare.emits.map((c) => c.replace(/^cloudflare\./, ""));
  assert.deepEqual(Object.keys(FAILS).sort(), [...api].sort());
  assert.ok(Object.keys(FAILS).length >= 15);
});

test("a well-configured account passes every API check", async () => {
  const rs = await runCf(fakeCloudflare());
  for (const check of Object.keys(FAILS)) {
    const mine = of(rs, check);
    assert.ok(mine.length >= 1, `${check}: no result`);
    for (const r of mine) assert.equal(r.result, "pass", `${check} [${r.resource}]: ${r.detail}`);
  }
});

for (const [check, over] of Object.entries(FAILS)) {
  test(`${check}: pass on the strong fixture, fail with the observed value when weakened`, async () => {
    const pass = of(await runCf(fakeCloudflare()), check);
    assert.ok(pass.length && pass.every((r) => r.result === "pass"), JSON.stringify(pass));
    const fail = of(await runCf(fakeCloudflare(over)), check);
    assert.ok(fail.some((r) => r.result === "fail"), `${check}: ${JSON.stringify(fail)}`);
    for (const r of fail) assert.ok(r.detail.length > 0 && r.detail.length <= 1000);
  });
}

test("a 403 from the API gives skipped, never pass, for every check", async () => {
  // Zones listable and readable, everything else refused.
  const api: CloudflareApi = {
    async get(path) {
      const p = path.split("?")[0];
      if (p === "/zones" || p === Z) return fakeCloudflare().get(path);
      return errBody(403, "Authentication error");
    },
  };
  const rs = await runCf(api);
  assert.ok(rs.length >= cloudflare.emits.length);
  for (const r of rs) assert.equal(r.result, "skipped", `${r.check}: ${r.detail}`);
  assert.ok(rs.every((r) => /HTTP 403/.test(r.detail)), "the detail names the refusal");
});

test("usage_notification is skipped, never failed, when Cloudflare offers the account no usage or budget alert", async () => {
  const none = okBody([{ id: "n1", alert_type: "dos_attack_l7", enabled: true }]);
  const offered = of(await runCf(fakeCloudflare({ [`${A}/alerting/v3/policies`]: none })), "usage_notification")[0];
  assert.equal(offered.result, "fail");
  const notOffered = of(await runCf(fakeCloudflare({ [`${A}/alerting/v3/policies`]: none, [`${A}/alerting/v3/available_alerts`]: okBody({ Security: [{ type: "dos_attack_l7" }] }) })), "usage_notification")[0];
  assert.equal(notOffered.result, "skipped");
  assert.match(notOffered.detail, /not offered/);
});

test("tunnels_behind_access: a wildcard Access application covers a hostname; a locally managed tunnel and a missing Tunnel Read are skipped", async () => {
  const wild = okBody([{ id: "app1", name: "All", type: "self_hosted", domain: "x.example.com", destinations: [{ type: "public", uri: "*.example.com" }], session_duration: "8h" }]);
  const open = okBody({ config: { ingress: [{ hostname: "open.example.com", service: "http://localhost:1" }] } });
  const covered = of(await runCf(fakeCloudflare({ [`${A}/access/apps`]: wild, [`${A}/cfd_tunnel/tun1/configurations`]: open })), "tunnels_behind_access")[0];
  assert.equal(covered.result, "pass", covered.detail);
  const local = of(await runCf(fakeCloudflare({ [`${A}/cfd_tunnel`]: okBody([{ id: "tun2", name: "edge", config_src: "local" }]) })), "tunnels_behind_access")[0];
  assert.equal(local.result, "skipped");
  assert.match(local.detail, /locally managed/);
  const denied = of(await runCf(fakeCloudflare({ [`${A}/cfd_tunnel`]: errBody(403, "Authentication error") })), "tunnels_behind_access")[0];
  assert.equal(denied.result, "skipped");
  assert.match(denied.detail, /Cloudflare Tunnel Read/);
});

test("a feature missing from the plan is skipped (Page Shield on Free answers 403)", async () => {
  const rs = await runCf(fakeCloudflare({ [`${Z}/page_shield`]: errBody(403, "This zone is not entitled to use Page Shield") }));
  const ps = of(rs, "page_shield");
  assert.equal(ps.length, 1);
  assert.equal(ps[0].result, "skipped");
  assert.match(ps[0].detail, /not entitled/);
});

test("no security.txt configured (Cloudflare answers success with result \"\") is a fail, not skipped", async () => {
  const rs = await runCf(fakeCloudflare({ [`${Z}/security-center/securitytxt`]: okBody("") }));
  const st = of(rs, "security_txt");
  assert.equal(st.length, 1);
  assert.equal(st[0].result, "fail");
  assert.match(st[0].detail, /no security\.txt is configured/);
});

test("Access independent MFA counts at policy, application or organisation level, and a lower level can turn it off", async () => {
  const noRule = okBody([{ id: "p3", decision: "allow", include: [{ email_domain: { domain: "example.com" } }], require: [] }]);
  const app = (extra: Record<string, unknown>) => okBody([{ id: "app1", name: "Admin", type: "self_hosted", domain: "admin.example.com", session_duration: "8h", ...extra }]);
  const on = { allowed_authenticators: ["security_key", "biometrics"], session_duration: "24h" };
  const org = okBody({ auth_domain: "x.cloudflareaccess.com", mfa_required_for_all_apps: true, mfa_config: on });
  const verdict = async (over: Record<string, CfResponse>) => of(await runCf(fakeCloudflare({ [`${A}/access/apps/app1/policies`]: noRule, ...over })), "access_mfa_required")[0];
  const cases: [string, Record<string, CfResponse>, string][] = [
    ["none set", {}, "fail"],
    ["organisation", { [`${A}/access/organizations`]: org }, "pass"],
    ["application", { [`${A}/access/apps`]: app({ mfa_config: { mfa_disabled: false, ...on } }) }, "pass"],
    ["policy", { [`${A}/access/apps/app1/policies`]: okBody([{ id: "p3", decision: "allow", include: [{ email_domain: { domain: "example.com" } }], require: [], mfa_config: on }]) }, "pass"],
    ["organisation on, application disabled", { [`${A}/access/organizations`]: org, [`${A}/access/apps`]: app({ mfa_config: { mfa_disabled: true } }) }, "fail"],
    ["organisation set but not required for all apps", { [`${A}/access/organizations`]: okBody({ mfa_required_for_all_apps: false, mfa_config: on }) }, "fail"],
  ];
  for (const [name, over, want] of cases) {
    const r = await verdict(over);
    assert.equal(r.result, want, name);
    assert.match(r.detail, /independent MFA/);
  }
});

test("a Gateway DNS block rule passes only while a DNS location or an enrolled device sends queries to Gateway", async () => {
  const none = { [`${A}/gateway/locations`]: okBody([]), [`${A}/devices/physical-devices`]: okBody([]) };
  const verdict = async (over: Record<string, CfResponse>) => of(await runCf(fakeCloudflare(over)), "gateway_dns_filtering")[0];
  const idle = await verdict(none);
  assert.equal(idle.result, "fail");
  assert.match(idle.detail, /filter nothing/);
  assert.equal((await verdict({ ...none, [`${A}/devices/physical-devices`]: okBody([{ id: "dev1" }]) })).result, "pass");
  assert.equal((await verdict({ ...none, [`${A}/gateway/locations`]: okBody([{ id: "l1" }]) })).result, "pass");
  assert.equal((await verdict({ ...none, [`${A}/gateway/locations`]: errBody(403, "forbidden") })).result, "skipped");
});

test("no token: every API check is skipped", async () => {
  const rs = await runCf(null, { zone: [ZONE], account: [ACCOUNT] });
  assert.ok(rs.length >= cloudflare.emits.length);
  for (const r of rs) assert.equal(r.result, "skipped");
});

test("resources name the zone, pack, hostname, app, token and bucket; (check, resource) is unique", async () => {
  const rs = await runCf(fakeCloudflare());
  const res = new Set(rs.map((r) => r.resource));
  for (const want of ["zone example.com", `account ${ACCOUNT}`, "zone example.com certificate pack universal pack1", "custom hostname app.customer.test",
    "access app Admin (admin.example.com)", "api token sagentix-collector-readonly (t1)", "r2 bucket logs"]) assert.ok(res.has(want), want);
  const keys = rs.map((r) => `${r.check}|${r.resource}`);
  assert.equal(new Set(keys).size, keys.length);
});

test("--zone limits the run to that zone and skips the zone list", async () => {
  const calls: string[] = [];
  await runCf(fakeCloudflare({}, calls), { zone: [ZONE] });
  assert.ok(!calls.some((c) => c.split("?")[0] === "/zones"));
  assert.ok(calls.includes(Z));
});

test("the client is only asked to GET paths under the zone, the account or the zone list", async () => {
  const calls: string[] = [];
  await runCf(fakeCloudflare({}, calls));
  assert.ok(calls.length > 30);
  for (const p of calls) assert.match(p, new RegExp(`^/(zones(\\?|$)|zones/${ZONE}|accounts/${ACCOUNT})`));
});

test("the fetch client sends GET with the bearer token and nothing else", async () => {
  const { fetchCloudflareApi } = await import("../src/sources/cloudflare/api.ts");
  const seen: { url: string; init: RequestInit }[] = [];
  const api = fetchCloudflareApi("tok", (async (url: string, init: RequestInit) => {
    seen.push({ url, init });
    return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
  }) as unknown as typeof fetch);
  await api.get("/zones");
  assert.equal(seen[0].init.method, "GET");
  assert.equal((seen[0].init.headers as Record<string, string>).authorization, "Bearer tok");
  assert.equal(seen[0].init.body, undefined);
});

test("Enterprise bot management is skipped, not judged", async () => {
  const rs = await runCf(fakeCloudflare({
    [Z]: okBody({ id: ZONE, name: "example.com", account: { id: ACCOUNT }, plan: { legacy_id: "enterprise" } }),
    [`${Z}/bot_management`]: okBody({ fight_mode: false, auto_update_model: true }),
  }));
  assert.equal(of(rs, "bot_protection")[0].result, "skipped");
});

test("a Cloudflare-managed certificate with 20 days left passes; an uploaded one fails", async () => {
  const pack = (type: string) => ({ [`${Z}/ssl/certificate_packs`]: okBody([{ id: "p", type, status: "active", certificates: [{ expires_on: inDays(20) }] }]) });
  assert.equal(of(await runCf(fakeCloudflare(pack("universal"))), "edge_certificates_valid")[0].result, "pass");
  assert.equal(of(await runCf(fakeCloudflare(pack("sni_custom"))), "edge_certificates_valid")[0].result, "fail");
});

test("ssl_mode: Strict (SSL-Only Origin Pull) validates the origin as Full (strict) does, so origin_pull passes; full fails", async () => {
  assert.equal(of(await runCf(fakeCloudflare({ [`${Z}/settings/ssl`]: setting("ssl", "origin_pull") })), "ssl_mode")[0].result, "pass");
  assert.equal(of(await runCf(fakeCloudflare({ [`${Z}/settings/ssl`]: setting("ssl", "full") })), "ssl_mode")[0].result, "fail");
});

test("bot_protection: on a zone routed to Cloudflare Tunnel, definitely automated set to allow is what Cloudflare asks for", async () => {
  const tunnel = { [`${Z}/dns_records`]: okBody([{ id: "r1", type: "CNAME", name: "app.example.com", content: "6ff42ae2-765d-4adf-8112-31c55c1551ef.cfargotunnel.com" }]) };
  const sbfm = (extra: Record<string, unknown>) => ({ [`${Z}/bot_management`]: okBody({ fight_mode: false, sbfm_definitely_automated: "allow", ...extra }) });
  const calls: string[] = [];
  const t = of(await runCf(fakeCloudflare({ ...tunnel, ...sbfm({}) }, calls)), "bot_protection")[0];
  assert.equal(t.result, "skipped", t.detail);
  assert.ok(calls.some((c) => c.startsWith(`${Z}/dns_records?type=CNAME&content.endswith=.cfargotunnel.com`)));
  assert.equal(of(await runCf(fakeCloudflare({ ...tunnel, ...sbfm({ sbfm_likely_automated: "managed_challenge" }) })), "bot_protection")[0].result, "pass");
  // No tunnel record: allow is still a fail.
  assert.equal(of(await runCf(fakeCloudflare({ [`${Z}/dns_records`]: okBody([]), ...sbfm({}) })), "bot_protection")[0].result, "fail");
});

test("edge_certificates_valid: a managed pack's floor follows its validity period (Cloudflare renews 2-week certificates 3 days out)", async () => {
  const pack = (validity_days: number, left: number) => ({ [`${Z}/ssl/certificate_packs`]: okBody([{ id: "p", type: "advanced", status: "active", validity_days, certificates: [{ expires_on: inDays(left) }] }]) });
  assert.equal(of(await runCf(fakeCloudflare(pack(14, 10))), "edge_certificates_valid")[0].result, "pass");
  assert.equal(of(await runCf(fakeCloudflare(pack(30, 6))), "edge_certificates_valid")[0].result, "pass");
  assert.equal(of(await runCf(fakeCloudflare(pack(30, 2))), "edge_certificates_valid")[0].result, "fail");
  assert.equal(of(await runCf(fakeCloudflare(pack(90, 10))), "edge_certificates_valid")[0].result, "fail");
});

test("security_txt: an expiry at or before the run date, or none, is a fail (RFC 9116 §2.5.5: the file is stale)", async () => {
  const st = (extra: Record<string, unknown>) => ({ [`${Z}/security-center/securitytxt`]: okBody({ enabled: true, contact: ["mailto:security@example.com"], ...extra }) });
  const past = of(await runCf(fakeCloudflare(st({ expires: inDays(-1) }))), "security_txt")[0];
  assert.equal(past.result, "fail");
  assert.match(past.detail, /stale/);
  assert.equal(of(await runCf(fakeCloudflare(st({}))), "security_txt")[0].result, "fail");
  assert.equal(of(await runCf(fakeCloudflare(st({ expires: inDays(30) }))), "security_txt")[0].result, "pass");
});

test("access_session_duration: a policy's own session duration overrides the application's", async () => {
  const app = (session_duration: string) => ({ [`${A}/access/apps`]: okBody([{ id: "app1", name: "Admin", type: "self_hosted", domain: "admin.example.com", session_duration }]) });
  const pol = (session_duration?: string) => ({ [`${A}/access/apps/app1/policies`]: okBody([{ id: "p1", decision: "allow", include: [{ email_domain: { domain: "example.com" } }], require: [{ auth_method: { auth_method: "mfa" } }], ...(session_duration ? { session_duration } : {}) }]) });
  const longPolicy = of(await runCf(fakeCloudflare({ ...app("8h"), ...pol("720h") })), "access_session_duration")[0];
  assert.equal(longPolicy.result, "fail", longPolicy.detail);
  assert.equal(of(await runCf(fakeCloudflare({ ...app("720h"), ...pol("12h") })), "access_session_duration")[0].result, "pass");
  assert.equal(of(await runCf(fakeCloudflare({ ...app("720h"), ...pol() })), "access_session_duration")[0].result, "fail");
});

test("access_apps_have_policies: an application behind Service Auth that names its service token passes; MFA is skipped", async () => {
  const svc = (include: unknown[]) => ({ [`${A}/access/apps/app1/policies`]: okBody([{ id: "s1", decision: "non_identity", include, require: [], exclude: [] }]) });
  const rs = await runCf(fakeCloudflare(svc([{ service_token: { token_id: "7a1f0c2e-0000-4000-8000-000000000001" } }])));
  assert.equal(of(rs, "access_apps_have_policies")[0].result, "pass", of(rs, "access_apps_have_policies")[0].detail);
  assert.equal(of(rs, "access_mfa_required")[0].result, "skipped");
  assert.equal(of(await runCf(fakeCloudflare(svc([{ everyone: {} }]))), "access_apps_have_policies")[0].result, "fail");
});

test("an account with no Access app, R2 bucket or custom hostname gets skipped for those checks", async () => {
  const rs = await runCf(fakeCloudflare({
    [`${A}/access/apps`]: okBody([]), [`${A}/r2/buckets`]: okBody({ buckets: [] }), [`${Z}/custom_hostnames`]: okBody([]),
  }));
  for (const c of ["access_apps_have_policies", "access_mfa_required", "access_session_duration", "r2_public_access_off", "custom_hostname_min_tls"]) {
    assert.deepEqual(of(rs, c).map((r) => r.result), ["skipped"], c);
  }
});

// ── OPA sub-source ────────────────────────────────────────────────────────────────────────────────

const dir = mkdtempSync(join(tmpdir(), "collector-opa-"));
const zs = (id: string, value: unknown) => ({ address: `module.baseline.cloudflare_zone_setting.${id}`, mode: "managed", type: "cloudflare_zone_setting", name: id,
  values: { zone_id: "z1", setting_id: id, value } });
const hardened = [
  zs("min_tls_version", "1.2"), zs("tls_1_3", "on"), zs("always_use_https", "on"), zs("automatic_https_rewrites", "on"), zs("ssl", "strict"),
  zs("security_header", { strict_transport_security: { enabled: true, max_age: 31536000, include_subdomains: true, nosniff: true, preload: false } }),
  { address: "module.baseline.cloudflare_zone_dnssec.this", mode: "managed", type: "cloudflare_zone_dnssec", name: "this", values: { zone_id: "z1", status: "active" } },
  { address: "module.baseline.cloudflare_ruleset.waf_managed", mode: "managed", type: "cloudflare_ruleset", name: "waf_managed",
    values: { zone_id: "z1", kind: "zone", phase: "http_request_firewall_managed", rules: [{ action: "execute", action_parameters: { id: "efb7b8c949ac4650a09736fc376e9aee" }, expression: "true", enabled: true }] } },
];
const statePath = join(dir, "state.json");
writeFileSync(statePath, JSON.stringify({ format_version: "1.0", values: { root_module: { resources: [], child_modules: [{ address: "module.baseline", resources: hardened }] } } }));

test("OPA results carry the API check ids and resource \"tofu <address>\"", async () => {
  const seen: string[][] = [];
  const rs = await opaChecks(cannedOpa([
    { ksi: "KSI-SVC-SIN", rule: "min_tls_version", zone_id: "z1", pass: false, msg: "1.0" },
    { ksi: "KSI-SVC-VRI", rule: "dnssec", zone_id: "z1", pass: true, msg: "active" },
    { ksi: "KSI-SVC-VRI", rule: "dnssec", zone_id: "z2", pass: false, msg: "absent" },
  ], seen), dir, statePath);
  assert.deepEqual(rs.map((r) => [r.check, r.resource, r.result]), [
    ["cloudflare.min_tls_version", "tofu module.baseline.cloudflare_zone_setting.min_tls_version", "fail"],
    ["cloudflare.dnssec", "tofu module.baseline.cloudflare_zone_dnssec.this", "pass"],
    ["cloudflare.dnssec", "tofu zone z2: no cloudflare_zone_dnssec", "fail"],
  ]);
  assert.deepEqual(seen[0], ["eval", "--format", "json", "--data", dir, "--input", statePath, "data.sagentix.cloudflare.checks"]);
});

test("a missing opa binary or state file makes OPA checks skipped, never passed", async () => {
  for (const rs of [
    await opaChecks(missingOpa, dir, statePath),
    await opaChecks(spawnOpa({ PATH: "/nonexistent" }), dir, statePath),
    await opaChecks(cannedOpa([]), dir, join(dir, "absent.json")),
  ]) {
    assert.equal(rs.length, OPA_CHECKS.length);
    for (const r of rs) assert.equal(r.result, "skipped");
  }
  assert.deepEqual(await opaChecks(missingOpa, undefined, undefined), [], "no --tofu-state: OPA is not asked");
});

// W4-03 (2026-11-26): the default no longer points into the private repository's tree. Without --policy the collector
// looks in ./opa-policies under its working directory, and skips with instructions when that is absent.
test("no --policy and no ./opa-policies: every OPA check is skipped with instructions, and opa is never run", async () => {
  const empty = mkdtempSync(join(tmpdir(), "collector-nopolicy-"));
  const seen: string[][] = [];
  const rs = await opaChecks(cannedOpa([{ rule: "dnssec", zone_id: "z1", pass: true, msg: "ok" }], seen), undefined, statePath, empty);
  assert.equal(rs.length, OPA_CHECKS.length);
  for (const r of rs) {
    assert.equal(r.result, "skipped", "never passed without policies");
    assert.equal(r.detail, NO_POLICY);
  }
  assert.match(NO_POLICY, /pass --policy <dir>/);
  assert.doesNotMatch(NO_POLICY, /iac|\.\.\//, "names no path of the private tree");
  assert.deepEqual(seen, [], "opa is not run without policies");
});

test("a --policy directory that does not exist is skipped and named; ./opa-policies is used when --policy is absent", async () => {
  const rs = await opaChecks(cannedOpa([]), join(dir, "nowhere"), statePath);
  for (const r of rs) {
    assert.equal(r.result, "skipped");
    assert.match(r.detail, /no OPA policies at .*nowhere; pass --policy <dir>/);
  }
  const cwd = mkdtempSync(join(tmpdir(), "collector-localpolicy-"));
  mkdirSync(join(cwd, DEFAULT_POLICY_DIR));
  const seen: string[][] = [];
  const ok = await opaChecks(cannedOpa([{ rule: "dnssec", zone_id: "z1", pass: true, msg: "active" }], seen), undefined, statePath, cwd);
  assert.deepEqual(ok.map((r) => [r.check, r.result]), [["cloudflare.dnssec", "pass"]]);
  assert.equal(seen[0][4], join(cwd, DEFAULT_POLICY_DIR), "opa eval --data gets the local directory");
});

test("the Cloudflare source with --tofu-state and no --policy skips OPA with instructions when ./opa-policies is absent", async () => {
  const here = process.cwd(), empty = mkdtempSync(join(tmpdir(), "collector-nopolicy-src-"));
  process.chdir(empty);
  try {
    const rs = (await runCf(fakeCloudflare(), { "tofu-state": statePath }, cannedOpa([{ rule: "hsts", zone_id: "z1", pass: true, msg: "ok" }])))
      .filter((r) => r.resource === "tofu state");
    assert.equal(rs.length, OPA_CHECKS.length);
    for (const r of rs) assert.deepEqual([r.result, r.detail], ["skipped", NO_POLICY]);
  } finally {
    process.chdir(here);
  }
});

test("the real opa over ./opa-policies passes a hardened state (skipped when opa or the policies are absent)", async (t) => {
  // In the private tree collector/opa-policies links to the Rego; the public mirror has no policies and skips this.
  const rs = await opaChecks(spawnOpa(), undefined, statePath);
  if (rs.every((r) => r.result === "skipped" && /not on PATH|no OPA policies/.test(r.detail))) return t.skip("opa or the policies are absent");
  assert.equal(rs.length, 8);
  for (const r of rs) {
    assert.equal(r.result, "pass", `${r.check}: ${r.detail}`);
    assert.match(r.resource, /^tofu module\.baseline\.cloudflare_/);
    assert.ok(OPA_CHECKS.includes(r.check));
  }
});

test("the Cloudflare source runs OPA only with --tofu-state and merges its results", async () => {
  const rs = await runCf(fakeCloudflare(), { "tofu-state": statePath, policy: dir }, cannedOpa([{ rule: "hsts", zone_id: "z1", pass: true, msg: "ok" }]));
  assert.ok(rs.some((r) => r.check === "cloudflare.hsts" && r.resource === "tofu module.baseline.cloudflare_zone_setting.security_header"));
  assert.ok(rs.some((r) => r.check === "cloudflare.hsts" && r.resource === "zone example.com"));
});

test("gateway_antivirus: download scanning without TLS decryption fails; an unreadable configuration is skipped", async () => {
  const noTls = (await runCf(fakeCloudflare({ [`${A}/gateway/configuration`]: okBody({ settings: { antivirus: { enabled_download_phase: true }, tls_decrypt: { enabled: false } } }) }))).filter((r) => r.check === "cloudflare.gateway_antivirus");
  assert.equal(noTls[0].result, "fail");
  assert.match(noTls[0].detail, /tls_decrypt.enabled false/);
  const off = (await runCf(fakeCloudflare({ [`${A}/gateway/configuration`]: okBody({ settings: {} }) }))).filter((r) => r.check === "cloudflare.gateway_antivirus");
  assert.equal(off[0].result, "fail");
  const denied = (await runCf(fakeCloudflare({ [`${A}/gateway/configuration`]: errBody(403) }))).filter((r) => r.check === "cloudflare.gateway_antivirus");
  assert.equal(denied[0].result, "skipped");
});

test("custom hostnames on a zone without Cloudflare for SaaS (error 1404) are not applicable, not a refusal", async () => {
  const Zp = `/zones/${ZONE}`;
  const noQuota: CfResponse = { status: 403, body: { success: false, errors: [{ code: 1404, message: "No quota has been allocated for this zone or for this account." }], messages: [], result: null } };
  const rs = of(await runCf(fakeCloudflare({ [`${Zp}/custom_hostnames`]: noQuota })), "custom_hostname_min_tls");
  assert.equal(rs.length, 1);
  assert.equal(rs[0].result, "skipped");
  assert.match(rs[0].detail, /^not applicable: the zone does not use Cloudflare for SaaS/);
  assert.equal(rs[0].apiError, undefined);
  // Any other 403 is still a refused call.
  const other = of(await runCf(fakeCloudflare({ [`${Zp}/custom_hostnames`]: errBody(403, "Unauthorized to access requested resource") })), "custom_hostname_min_tls");
  assert.equal(other[0].apiError?.status, 403);
});

test("workers_no_plaintext_secrets reads binding names only: a plain-text value never reaches a result", async () => {
  const rs = await runCf(fakeCloudflare({ [`${A}/workers/scripts/api/settings`]: okBody({ bindings: [{ name: "STRIPE_API_KEY", type: "plain_text", text: "sk_live_MUST_NOT_LEAK" }] }) }));
  const r = of(rs, "workers_no_plaintext_secrets")[0];
  assert.equal(r.result, "fail");
  assert.match(r.detail, /STRIPE_API_KEY/);
  assert.ok(!JSON.stringify(rs).includes("sk_live_MUST_NOT_LEAK"));
});

test("workers_no_plaintext_secrets: a name that describes a credential (a list of names, an id) is not one", async () => {
  const rs = await runCf(fakeCloudflare({ [`${A}/workers/scripts/api/settings`]: okBody({ bindings: [
    { name: "SERVICE_TOKEN_NAMES", type: "json", text: "[]" }, { name: "AWS_ACCESS_KEY_ID", type: "plain_text", text: "x" },
    { name: "API_TOKEN", type: "secret_text" }] }) }));
  const r = of(rs, "workers_no_plaintext_secrets")[0];
  assert.equal(r.result, "pass", r.detail);
  const bad = await runCf(fakeCloudflare({ [`${A}/workers/scripts/api/settings`]: okBody({ bindings: [{ name: "SERVICE_TOKEN", type: "plain_text", text: "x" }] }) }));
  assert.equal(of(bad, "workers_no_plaintext_secrets")[0].result, "fail");
});

test("AI Gateway and Workers checks are skipped, never failed, on an account without them; the first DLP shape counts as response scanning", async () => {
  const none = await runCf(fakeCloudflare({ [`${A}/ai-gateway/gateways`]: okBody([]), [`${A}/workers/scripts`]: okBody([]) }));
  for (const c of ["ai_gateway_authenticated", "ai_gateway_logging", "ai_gateway_output_filtered", "workers_no_plaintext_secrets"]) assert.equal(of(none, c)[0].result, "skipped", c);
  const v1 = await runCf(fakeCloudflare({ [`${A}/ai-gateway/gateways`]: okBody([{ id: "g", authentication: true, collect_logs: true, dlp: { enabled: true, action: "FLAG", profiles: ["p"] } }]) }));
  assert.equal(of(v1, "ai_gateway_output_filtered")[0].result, "pass");
  const off = await runCf(fakeCloudflare({ [`${A}/ai-gateway/gateways`]: okBody([{ id: "g", authentication: true, collect_logs: true, dlp: { enabled: false, action: "FLAG", profiles: ["p"] } }]) }));
  assert.equal(of(off, "ai_gateway_output_filtered")[0].result, "fail");
});

test("r2_retention_lock is skipped when no bucket's lock rules can be read", async () => {
  const r = of(await runCf(fakeCloudflare({ [`${A}/r2/buckets/logs/lock`]: errBody(403, "Unauthorized") })), "r2_retention_lock")[0];
  assert.equal(r.result, "skipped");
});
