// Fixtures for the zendesk source, shared by test/zendesk.test.ts and the end-to-end run. No trial account exists yet: the
// shapes come from Zendesk's API reference (developer.zendesk.com), read 2026-12-14. Names and numbers are invented.
import { ADMINS, AUDIT, CLIENTS, SECURITY, SETTINGS, zendesk, zendeskBase } from "../../../src/sources/zendesk.ts";
import { res, type Contract, type Routes } from "../../rest_fakes.ts";

export const BASE = zendeskBase("acme");
export const ok = (b: unknown) => res(200, b);
export const security = (agent: Record<string, unknown> = {}, ip: Record<string, unknown> = {}) => ok({ security_settings: {
  authentication: { agent: { zendesk_login: false, remote_login: true, enforce_sso: true, two_factor_enforce: false, ...agent }, end_user: { enforce_sso: false } },
  ip: { ip_restriction_enabled: true, ip_ranges: "203.0.113.0/24", enable_agent_ip_restrictions: true, ...ip } } });
export const settings = (api: unknown = "false", priv: unknown = true) => ok({ settings: { api: { api_token_access: api, api_password_access: "false" }, tickets: { private_attachments: priv, email_attachments: true } } });
export const admin = (id: number, over: Record<string, unknown> = {}) => ({ id, role: "admin", role_type: 4, active: true, suspended: false, email: "never@sent.example", ...over });
const next = `${BASE}/api/v2/users.json?page%5Bafter%5D=xyz&page%5Bsize%5D=100&role%5B%5D=admin`;

export const strong = (): Routes => ({
  [SECURITY]: security(),
  [SETTINGS]: settings(),
  [ADMINS]: ok({ users: [admin(1), admin(2)], meta: { has_more: true, after_cursor: "xyz" }, links: { next } }),
  [next.slice(BASE.length)]: ok({ users: [admin(3, { active: false }), admin(4, { suspended: true })], meta: { has_more: false }, links: { next: null } }),
  [CLIENTS]: ok({ clients: [{ id: 9, name: "Sagentix collector", identifier: "sagentix", kind: "confidential", scopes: ["read", "security:read"] }], meta: { has_more: false } }),
  [AUDIT]: ok({ audit_logs: [{ id: 1, action: "update", source_type: "user", created_at: "2026-12-01T00:00:00Z" }], meta: { has_more: true } }),
});

export const C: Contract = {
  source: zendesk, clientKey: "zendesk", base: BASE, prefix: "zendesk", strong,
  opts: { "zendesk-subdomain": "acme", "zendesk-require-ip-restriction": true }, env: { ZENDESK_CLIENT_ID: "sagentix", ZENDESK_CLIENT_SECRET: "zd-secret-0123456789" },
  rateLimited: { path: SETTINGS, check: "secure_downloads_on" },
  fails: {
    agents_sso_enforced: { [SECURITY]: security({ enforce_sso: false }) },
    agents_2fa_required: { [SECURITY]: security({ enforce_sso: false, two_factor_enforce: false }) },
    ip_restriction_on: { [SECURITY]: security({}, { ip_restriction_enabled: false }) },
    admins_limited: { [ADMINS]: ok({ users: [admin(1), admin(2), admin(3), admin(4)], meta: { has_more: false } }) },
    api_tokens_off: { [SETTINGS]: settings("true") },
    secure_downloads_on: { [SETTINGS]: settings("false", false) },
    oauth_clients_scoped: { [CLIENTS]: ok({ clients: [{ id: 9, name: "Old integration", scopes: [] }], meta: { has_more: false } }) },
    audit_log_available: { [AUDIT]: ok({ audit_logs: [], meta: { has_more: false } }) },
  },
};
