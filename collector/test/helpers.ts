// Fakes shared by the tests. Nothing here touches the network.
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CloudflareApi, CfResponse } from "../src/sources/cloudflare/api.ts";
import type { OpaRunner } from "../src/sources/cloudflare/opa.ts";
import type { Deps } from "../src/cli.ts";
import { SOURCES } from "../src/sources/index.ts";
import { answerMessage, generateKeyPair, sha256Hex, signBody, verifyWithAny } from "../src/keys.ts";

/** A channel key for the fake sos-apps (the real one's public half is pinned in src/channel_keys.ts). */
export const TEST_CHANNEL = generateKeyPair();

/** The headers of a fetch call, whatever shape the caller gave them in. */
const headerOf = (init: RequestInit | undefined, name: string) => new Headers(init?.headers as HeadersInit | undefined).get(name);

/** True when the request's headers carry a valid signature v2 by `publicKey` over method, path, ts, nonce and the hash
 *  of `signed` (apps/sos-app/docs/COLLECTOR_CHANNEL.md, section 10). */
export function verifiesV2(publicKey: string, headers: unknown, method: string, path: string, signed: Uint8Array): boolean {
  const h = new Headers(headers as HeadersInit);
  if (h.get("x-sagentix-sig-version") !== "2") return false;
  const msg = `sagentix-sig/2\n${method}\n${path}\n${h.get("x-sagentix-ts")}\n${h.get("x-sagentix-nonce")}\n${sha256Hex(signed)}`;
  return verifyWithAny([publicKey], h.get("x-sagentix-signature") ?? "", new TextEncoder().encode(msg));
}

/** Wraps a fake sos-app so each answer carries x-sagentix-answer-signature for the request's path and nonce, as sos-app
 *  does with its channel key. `key` another key (a forged answer); null leaves answers unsigned (no channel key yet). */
export function signedAnswers(f: typeof fetch, key: string | null = TEST_CHANNEL.privatePem): typeof fetch {
  return (async (url: string | URL | Request, init?: RequestInit) => {
    const res = await f(url, init);
    const text = await res.text();
    const headers = new Headers(res.headers);
    const nonce = headerOf(init, "x-sagentix-nonce");
    if (key && nonce) headers.set("x-sagentix-answer-signature", signBody(key, answerMessage(new URL(String(url)).pathname, nonce, text)));
    return new Response(text, { status: res.status, headers });
  }) as typeof fetch;
}

/** False in the public mirror, whose catalogues carry no control mappings (scripts/public-catalogue.mjs). */
export const MAPPED = JSON.parse(readFileSync(new URL("../../apps/sos-app/src/data/checks/cloudflare.json", import.meta.url), "utf8")).checks[0].hub !== undefined;
export const NO_MAPPINGS = !MAPPED && "the public catalogue carries no control mappings";

export const ZONE = "0123456789abcdef0123456789abcdef";
export const ACCOUNT = "fedcba9876543210fedcba9876543210";
export const NOW = new Date("2026-10-15T12:00:00Z");
export const inDays = (n: number) => new Date(NOW.getTime() + n * 86_400_000).toISOString();

export const okBody = (result: unknown, extra: Record<string, unknown> = {}): CfResponse =>
  ({ status: 200, body: { success: true, errors: [], messages: [], result, ...extra } });
export const errBody = (status: number, message = "Authentication error"): CfResponse =>
  ({ status, body: { success: false, errors: [{ code: 10000, message }], messages: [], result: null } });

const Z = `/zones/${ZONE}`, A = `/accounts/${ACCOUNT}`;
const setting = (id: string, value: unknown) => okBody({ id, value, editable: true });

/** A well-configured zone and account: every API check passes. Keyed by path without the query. */
export function strongRoutes(): Record<string, CfResponse> {
  return {
    "/zones": okBody([{ id: ZONE, name: "example.com", account: { id: ACCOUNT } }], { result_info: { page: 1, per_page: 50, total_pages: 1, count: 1 } }),
    [Z]: okBody({ id: ZONE, name: "example.com", account: { id: ACCOUNT }, plan: { legacy_id: "pro", name: "Pro Website" } }),
    [`${Z}/settings/min_tls_version`]: setting("min_tls_version", "1.2"),
    [`${Z}/settings/tls_1_3`]: setting("tls_1_3", "on"),
    [`${Z}/settings/always_use_https`]: setting("always_use_https", "on"),
    [`${Z}/settings/automatic_https_rewrites`]: setting("automatic_https_rewrites", "on"),
    [`${Z}/settings/ssl`]: setting("ssl", "strict"),
    [`${Z}/settings/security_header`]: setting("security_header", { strict_transport_security: { enabled: true, max_age: 31536000, include_subdomains: true, nosniff: true, preload: false } }),
    [`${Z}/settings/browser_check`]: setting("browser_check", "on"),
    [`${Z}/dnssec`]: okBody({ status: "active" }),
    [`${Z}/rulesets/phases/http_request_firewall_managed/entrypoint`]: okBody({ phase: "http_request_firewall_managed", rules: [{ action: "execute", enabled: true, action_parameters: { id: "efb7b8c949ac4650a09736fc376e9aee" } }] }),
    [`${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`]: okBody({ phase: "http_request_firewall_custom", rules: [{ action: "block", enabled: true, expression: "ip.src.country eq \"T1\"" }] }),
    [`${Z}/rulesets/phases/http_ratelimit/entrypoint`]: okBody({ phase: "http_ratelimit", rules: [{ action: "block", enabled: true, ratelimit: { period: 60, requests_per_period: 100 } }] }),
    [`${Z}/bot_management`]: okBody({ fight_mode: true, enable_js: true }),
    [`${Z}/leaked-credential-checks`]: okBody({ enabled: true }),
    [`${Z}/ssl/certificate_packs`]: okBody([{ id: "pack1", type: "universal", status: "active", certificates: [{ id: "c1", status: "active", expires_on: inDays(60) }] }]),
    [`${Z}/custom_hostnames`]: okBody([{ id: "h1", hostname: "app.customer.test", ssl: { settings: { min_tls_version: "1.2" } } }]),
    [`${Z}/page_shield`]: okBody({ enabled: true, use_cloudflare_reporting_endpoint: true }),
    [`${Z}/security-center/securitytxt`]: okBody({ enabled: true, contact: ["mailto:security@example.com"], expires: inDays(300) }),
    [A]: okBody({ id: ACCOUNT, name: "Vendor", settings: { enforce_twofactor: true } }),
    [`${A}/members`]: okBody([
      { id: "m1", status: "accepted", roles: [{ id: "r1", name: "Super Administrator - All Privileges" }], user: { two_factor_authentication_enabled: true } },
      { id: "m2", status: "accepted", roles: [{ id: "r2", name: "Administrator" }], user: { two_factor_authentication_enabled: true } },
    ]),
    [`${A}/audit_logs`]: okBody([{ id: "a1", when: "2026-10-14T12:00:00Z" }]),
    [`${A}/tokens`]: okBody([{ id: "t1", name: "sagentix-collector-readonly", status: "active", expires_on: inDays(90) }]),
    [`${A}/alerting/v3/policies`]: okBody([{ id: "n1", name: "DDoS", alert_type: "dos_attack_l7", enabled: true }, { id: "n4", name: "Usage", alert_type: "billing_usage_alert", enabled: true }]),
    [`${A}/alerting/v3/available_alerts`]: okBody({ Billing: [{ type: "billing_usage_alert", display_name: "Usage Based Billing" }] }),
    [`${A}/cfd_tunnel`]: okBody([{ id: "tun1", name: "origin", config_src: "cloudflare", status: "healthy", deleted_at: null }]),
    [`${A}/cfd_tunnel/tun1/configurations`]: okBody({ tunnel_id: "tun1", source: "cloudflare", config: { ingress: [
      { hostname: "admin.example.com", service: "http://localhost:8080" },
      { hostname: "api.example.com", service: "http://localhost:9090", originRequest: { access: { required: true, teamName: "acme", audTag: ["aud1"] } } },
      { service: "http_status:404" }] } }),
    [`${A}/access/apps`]: okBody([{ id: "app1", name: "Admin", type: "self_hosted", domain: "admin.example.com", session_duration: "8h" }]),
    [`${A}/access/apps/app1/policies`]: okBody([{ id: "p1", decision: "allow", include: [{ email_domain: { domain: "example.com" } }], require: [{ auth_method: { auth_method: "mfa" } }], exclude: [] }]),
    [`${A}/gateway/rules`]: okBody([{ id: "g1", name: "Block malware", enabled: true, action: "block", filters: ["dns"], traffic: "any(dns.security_category[*] in {80})" }]),
    [`${A}/gateway/locations`]: okBody([{ id: "l1", name: "Office", client_default: true }]),
    [`${A}/devices/physical-devices`]: okBody([]),
    [`${A}/devices/posture`]: okBody([{ id: "d1", name: "Disk encrypted", type: "disk_encryption" }]),
    [`${A}/r2/buckets`]: okBody({ buckets: [{ name: "logs", creation_date: "2026-01-01T00:00:00Z" }] }),
    [`${A}/r2/buckets/logs/domains/managed`]: okBody({ bucketId: "b1", domain: "pub-1.r2.dev", enabled: false }),
    [`${A}/r2/buckets/logs/lock`]: okBody({ rules: [{ id: "keep-2y", enabled: true, prefix: "audit/", condition: { type: "Age", maxAgeSeconds: 730 * 86400 } }] }),
    [`${A}/ai-gateway/gateways`]: okBody([{ id: "main", authentication: true, collect_logs: true, logpush: false,
      dlp: { enabled: true, policies: [{ id: "p1", enabled: true, action: "BLOCK", check: ["REQUEST", "RESPONSE"], profiles: ["prof-1"] }] },
      guardrails: { prompt: { S1: "BLOCK" }, response: { S1: "FLAG" } } }]),
    [`${A}/workers/scripts`]: okBody([{ id: "api", created_on: "2026-01-01T00:00:00Z" }]),
    [`${A}/workers/scripts/api/settings`]: okBody({ bindings: [{ name: "APP_ENV", type: "plain_text", text: "prod" }, { name: "API_TOKEN", type: "secret_text" }, { name: "DB", type: "d1", id: "d1" }] }),
    [`${A}/gateway/configuration`]: okBody({ settings: { antivirus: { enabled_download_phase: true, enabled_upload_phase: true, fail_closed: false }, tls_decrypt: { enabled: true } } }),
  };
}

/** A fake read-only Cloudflare API. `over` replaces routes; every path asked is recorded. */
export function fakeCloudflare(over: Record<string, CfResponse | ((path: string) => CfResponse)> = {}, calls: string[] = []): CloudflareApi {
  const routes: Record<string, CfResponse | ((path: string) => CfResponse)> = { ...strongRoutes(), ...over };
  return {
    async get(path: string) {
      calls.push(path);
      const r = routes[path.split("?")[0]];
      if (r === undefined) return errBody(404, `no fake for ${path}`);
      return typeof r === "function" ? r(path) : r;
    },
  };
}

/** An opa runner that fails like a missing binary. */
export const missingOpa: OpaRunner = () => Promise.reject(Object.assign(new Error("spawn opa ENOENT"), { code: "ENOENT" }));

/** An opa runner that returns the given checks as `opa eval --format json` would. */
export function cannedOpa(checks: unknown[], seen: string[][] = []): OpaRunner {
  return async (args: string[]) => {
    seen.push(args);
    return { code: 0, stderr: "", stdout: JSON.stringify({ result: [{ expressions: [{ value: checks, text: "data.sagentix.cloudflare.checks" }] }] }) };
  };
}

/** `posts` are the evidence pushes; `channel` the check-ins and run reports (a fake sos-app that is up to date). */
export interface Captured { deps: Deps; stdout: string[]; stderr: string[]; posts: { url: string; init: RequestInit }[]; channel: { url: string; init: RequestInit }[]; dir: string }

export function capture(over: Partial<Deps> = {}, reply: { status: number; body: unknown } = { status: 201, body: { runId: "r1", checks: 1 } }): Captured {
  const stdout: string[] = [], stderr: string[] = [], posts: Captured["posts"] = [], channel: Captured["channel"] = [];
  const dir = mkdtempSync(join(tmpdir(), "collector-run-"));
  const deps: Deps = {
    fetch: (async (url: string | URL | Request, init?: RequestInit) => {
      posts.push({ url: String(url), init: init ?? {} });
      return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { "content-type": "application/json" } });
    }) as typeof fetch,
    channel: (async (url: string | URL | Request, init?: RequestInit) => {
      channel.push({ url: String(url), init: init ?? {} });
      const checkin = String(url).endsWith("/api/collect/checkin");
      return new Response(JSON.stringify(checkin ? { action: "none", target: null, reason: "up to date" } : { id: "rep-1", signatures: 0 }), { status: checkin ? 200 : 201 });
    }) as typeof fetch,
    cwd: dir,
    clients: { cloudflare: fakeCloudflare(), opa: missingOpa },
    sources: SOURCES,
    env: {},
    now: () => NOW,
    out: (s) => stdout.push(s),
    err: (s) => stderr.push(s),
    channelKeys: [TEST_CHANNEL.publicKey],
    ...over,
  };
  // The fake sos-app signs its answers with the test channel key, as the real one does (a test's own channel fake too).
  if (deps.channel) deps.channel = signedAnswers(deps.channel);
  return { deps, stdout, stderr, posts, channel, dir };
}
