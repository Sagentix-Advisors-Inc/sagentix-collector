import { test } from "node:test";
import assert from "node:assert/strict";
import { AUDIT, SECURITY, ZENDESK_SCOPE, zendeskFromEnv } from "../src/sources/zendesk.ts";
import { contractSuite, fakeRest, of, res, runWith, type Routes } from "./rest_fakes.ts";
import { C, ok, security, strong } from "./fixtures/rest/zendesk.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const one = (rs: Awaited<ReturnType<typeof run>>, c: string) => { const m = of(rs, `zendesk.${c}`); assert.equal(m.length, 1, c); return m[0]; };

test("zendesk: a client-credentials token asked with read scopes only, then GET with Bearer", async () => {
  const seen: [string, RequestInit][] = [];
  const f = (async (u: string, i: RequestInit) => { seen.push([u, i]); return u.endsWith("/oauth/tokens") ? Response.json({ access_token: "tok-0123456789", token_type: "bearer", expires_in: 1800 }) : new Response("{}"); }) as typeof fetch;
  const api = zendeskFromEnv({ ZENDESK_CLIENT_ID: "sagentix", ZENDESK_CLIENT_SECRET: "s3cret-0123456789" }, "acme", f);
  assert.ok(typeof api !== "string"); await api.get(SECURITY);
  const form = new URLSearchParams(String(seen[0][1].body));
  assert.equal(seen[0][0], "https://acme.zendesk.com/oauth/tokens"); assert.equal(form.get("grant_type"), "client_credentials"); assert.equal(form.get("scope"), ZENDESK_SCOPE);
  assert.ok(!/write/.test(ZENDESK_SCOPE));
  assert.equal(seen[1][1].method, "GET"); assert.equal((seen[1][1].headers as Record<string, string>).authorization, "Bearer tok-0123456789");
});

test("zendesk: without single sign-on, 2FA must be required; a missing two_factor_enforce is not shown, never false", async () => {
  const pw = await run({ [SECURITY]: security({ enforce_sso: false, two_factor_enforce: true }) });
  assert.equal(one(pw, "agents_sso_enforced").result, "fail"); assert.equal(one(pw, "agents_2fa_required").result, "pass");
  assert.equal(one(await run({ [SECURITY]: security({ enforce_sso: false, two_factor_enforce: undefined }) }), "agents_2fa_required").result, "skipped");
});

test("zendesk: the IP restriction is judged only when asked; a 403 on the audit log is the plan, never a failure", async () => {
  assert.equal(one(await run({}, { "zendesk-require-ip-restriction": undefined }), "ip_restriction_on").result, "skipped");
  const a = one(await run({ [AUDIT]: res(403, { error: "Forbidden" }) }), "audit_log_available");
  assert.equal(a.result, "skipped"); assert.match(a.detail, /Enterprise/);
});

test("zendesk: inactive and suspended admins are not counted; an admin's email never reaches a result", async () => {
  const rs = await run();
  assert.match(one(rs, "admins_limited").detail, /^2 active admin/);
  assert.ok(!JSON.stringify(rs).includes("never@sent"));
});

test("zendesk: has_more with no link to the next page is a cut list, never a pass", async () => {
  const { CLIENTS } = await import("../src/sources/zendesk.ts");
  const r = one(await run({ [CLIENTS]: ok({ clients: [{ id: 9, name: "Scoped", scopes: ["read"] }], meta: { has_more: true }, links: { next: null } }) }), "oauth_clients_scoped");
  assert.equal(r.result, "skipped"); assert.equal(r.complete, false);
});
