// The Okta source against a fake management API.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ACCOUNTS_CHECK, accountStatus, okta, oktaFromEnv } from "../src/sources/okta.ts";
import { contractSuite, daysAgo, fakeRest, of, res, runWith, type Contract, type Routes } from "./rest_fakes.ts";
import { BASE, USERS1, USERS2, ALL_USERS, ALL_USERS_BODY, ok, enroll, gsp, asp, pwd, gspRule, aspRule, strong, C } from "./fixtures/rest/okta.ts";
import type { Result } from "../src/types.ts";

// The account list never fails (it carries a list, P17-b), so the contract runs without it; its own tests are below.
contractSuite({ ...C, source: { ...okta, emits: okta.emits.filter((e) => e !== ACCOUNTS_CHECK),
  run: async (ctx) => (await okta.run(ctx)).filter((r) => r.check !== ACCOUNTS_CHECK) } });

test("okta: users are read across Link rel=next pages", async () => {
  const calls: string[] = [];
  const rs = await runWith(C, fakeRest(BASE, strong(), calls));
  assert.ok(calls.includes(USERS2), calls.join("\n"));
  assert.match(of(rs, "okta.inactive_users")[0].detail, /^0 of 2 ACTIVE/);
});

test("okta: role assignees follow _links.next.href", async () => {
  const calls: string[] = [];
  await runWith(C, fakeRest(BASE, { ...strong(),
    "/api/v1/iam/assignees/users": (url) => url.includes("after=x")
      ? ok({ value: [{ id: "00u2" }] })
      : ok({ value: [{ id: "00u1" }], _links: { next: { href: `${BASE}/api/v1/iam/assignees/users?after=x&limit=100` } } }),
  }, calls));
  assert.ok(calls.includes("/api/v1/iam/assignees/users?after=x&limit=100"));
  assert.ok(calls.includes("/api/v1/users/00u2/roles"));
});

test("okta: Classic Engine (no authenticators API, no app sign-in policies) is skipped for those checks", async () => {
  const rs = await runWith(C, fakeRest(BASE, { ...strong(),
    "/api/v1/authenticators": res(401, { errorCode: "E0000015", errorSummary: "You do not have permission to access the feature you are requesting" }),
    "/api/v1/policies?type=ACCESS_POLICY": res(400, { errorCode: "E0000001", errorSummary: "Api validation failed: type" }),
  }));
  assert.equal(of(rs, "okta.phishing_resistant_authenticator")[0].result, "skipped");
  assert.match(of(rs, "okta.phishing_resistant_authenticator")[0].detail, /do not have permission/);
  assert.equal(of(rs, "okta.app_policies_require_2fa")[0].result, "skipped");
});

test("okta: Okta's X-Rate-Limit-Reset sets the wait", async () => {
  const waits: number[] = [];
  const reset = String(Math.floor(Date.now() / 1000) + 5);
  await runWith(C, fakeRest(BASE, { ...strong(), "/api/v1/logs": (u, n) => (n === 1 ? res(429, { errorSummary: "rate" }, { "x-rate-limit-reset": reset }) : ok([{ published: daysAgo(0) }])) }), { waits });
  assert.equal(waits.length, 1);
  assert.ok(waits[0] >= 1000 && waits[0] <= 60_000, String(waits[0]));
});

test("okta: the fetch client sends SSWS and GET only; the token never reaches a result", async () => {
  const seen: { url: string; init: RequestInit }[] = [];
  const fetchFn = (async (url: string, init: RequestInit) => {
    seen.push({ url, init });
    const h = init.headers as Record<string, string>;
    return new Response(JSON.stringify({ errorCode: "E0000006", errorSummary: `You do not have permission (${h.authorization})` }), { status: 403 });
  }) as unknown as typeof fetch;
  const env = { OKTA_DOMAIN: "acme.okta.com", OKTA_API_TOKEN: "00okta-api-token-value-777" };
  const api = oktaFromEnv(env, fetchFn);
  assert.ok(typeof api !== "string");
  const rs = await runWith(C, api, { env });
  assert.ok(seen.length > 5);
  for (const s of seen) {
    assert.equal(s.init.method, "GET");
    assert.ok(s.url.startsWith(`${BASE}/api/v1/`), s.url);
    assert.equal((s.init.headers as Record<string, string>).authorization, "SSWS 00okta-api-token-value-777");
  }
  assert.ok(!JSON.stringify(rs).includes("00okta-api-token-value-777"));
  for (const r of rs) assert.equal(r.result, "skipped");
});

test("okta.global_session_requires_mfa: a rule that hands the session to app sign-in policies (PASSWORD_IDP_ANY_FACTOR) passes only when they all require 2FA", async () => {
  const handed = { "/api/v1/policies/pg1/rules": ok([{ id: "r1", name: "Default Rule", status: "ACTIVE", actions: { signon: { access: "ALLOW", requireFactor: false, primaryFactor: "PASSWORD_IDP_ANY_FACTOR" } } }]) };
  const pass = of(await runWith(C, fakeRest(BASE, { ...strong(), ...handed })), "okta.global_session_requires_mfa")[0];
  assert.equal(pass.result, "pass", pass.detail);
  assert.match(pass.detail, /PASSWORD_IDP_ANY_FACTOR/);
  const weakApps = of(await runWith(C, fakeRest(BASE, { ...strong(), ...handed, "/api/v1/policies/pa1/rules": ok(aspRule("1FA")) })), "okta.global_session_requires_mfa")[0];
  assert.equal(weakApps.result, "fail", weakApps.detail);
  const classic = of(await runWith(C, fakeRest(BASE, { ...strong(), ...handed, "/api/v1/policies?type=ACCESS_POLICY": res(400, { errorCode: "E0000001", errorSummary: "Api validation failed: type" }) })), "okta.global_session_requires_mfa")[0];
  assert.equal(classic.result, "skipped", classic.detail);
  // A password-only session rule without requireFactor still fails, whatever the app policies say.
  const pwdOnly = { "/api/v1/policies/pg1/rules": ok([{ id: "r1", name: "Default Rule", status: "ACTIVE", actions: { signon: { access: "ALLOW", requireFactor: false, primaryFactor: "PASSWORD_IDP" } } }]) };
  assert.equal(of(await runWith(C, fakeRest(BASE, { ...strong(), ...pwdOnly })), "okta.global_session_requires_mfa")[0].result, "fail");
});

// okta.accounts (soc2-iso-full P17-b, 2026-12-17).
const accountsOf = (rs: Result[]) => { const a = of(rs, ACCOUNTS_CHECK); assert.equal(a.length, 1); return a[0]; };

test("okta: accounts lists users in every status, with roles and the admin flag from the admin-role reads", async () => {
  const calls: string[] = [];
  const r = accountsOf(await runWith(C, fakeRest(BASE, strong(), calls)));
  assert.ok(calls.includes(ALL_USERS), calls.join("\n"));
  assert.match(decodeURIComponent(ALL_USERS), /filter=status eq "ACTIVE" or .*status eq "DEPROVISIONED"$/);
  assert.equal(r.result, "pass", r.detail);
  assert.equal(r.resource, "okta org acme.okta.com");
  assert.equal(r.population?.kind, "accounts");
  assert.equal(r.population?.complete, true);
  assert.equal(r.complete, true);
  assert.equal(r.population?.items.length, ALL_USERS_BODY.length);
  const lines = r.population!.items.map((x) => JSON.parse(x) as Record<string, unknown>);
  assert.deepEqual(lines[0], { id: "00u1", email: "ada.admin@example.com", name: "Ada Admin", roles: ["Super Administrator"], admin: true, status: "active", lastSignIn: r.population!.items[0].match(/\d{4}-\d{2}-\d{2}/)![0] });
  const by = (id: string) => lines.find((l) => l.id === id)!;
  assert.deepEqual(by("00u2"), { id: "00u2", email: "rita.reader@example.com", name: "Rita Reader", roles: ["Read-Only Administrator"], admin: true, status: "active" });
  assert.equal(by("00u3").status, "suspended");
  assert.equal(by("00u4").status, "disabled");
  assert.equal(by("00u5").status, "disabled");
  assert.equal(by("00u6").status, "active");
  assert.deepEqual(by("00u6").roles, []);
  assert.equal(by("00u6").admin, false);
  for (const l of lines) {
    assert.ok(["active", "suspended", "disabled"].includes(l.status as string));
    assert.ok(Array.isArray(l.roles) && typeof l.admin === "boolean");
    if ("lastSignIn" in l) assert.match(l.lastSignIn as string, /^\d{4}-\d{2}-\d{2}$/);
  }
  assert.match(r.detail, /^6 accounts listed for the access review \(2 administrators, 3 suspended or disabled, 1 active with no recorded sign-in\)$/);
});

test("okta: accountStatus follows Okta's documented statuses", () => {
  for (const s of ["ACTIVE", "PROVISIONED", "RECOVERY", "PASSWORD_EXPIRED", "LOCKED_OUT"]) assert.equal(accountStatus(s), "active", s);
  assert.equal(accountStatus("SUSPENDED"), "suspended");
  assert.equal(accountStatus("STAGED"), "disabled");
  assert.equal(accountStatus("DEPROVISIONED"), "disabled");
});

test("okta: the accounts detail never carries an email or a name", async () => {
  const r = accountsOf(await runWith(C, fakeRest(BASE, strong())));
  assert.ok(r.population!.items.some((x) => x.includes("@example.com")));
  assert.doesNotMatch(r.detail, /@|example\.com|Ada|Admin|Rita|00u/);
});

test("okta: accounts is skipped when the user list cannot be read", async () => {
  const r = accountsOf(await runWith(C, fakeRest(BASE, { ...strong(), [ALL_USERS]: res(403, { errorCode: "E0000006", errorSummary: "You do not have permission to perform the requested action" }) })));
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /^account list not sent: users not readable: .*403/);
  assert.equal(r.apiError?.status, 403);
  assert.equal(r.population, undefined);
});

test("okta: accounts travels marked not complete when admin roles cannot be read", async () => {
  const r = accountsOf(await runWith(C, fakeRest(BASE, { ...strong(), "/api/v1/iam/assignees/users": res(403, { errorCode: "E0000006", errorSummary: "You do not have permission" }) })));
  assert.equal(r.result, "pass");
  assert.equal(r.complete, false);
  assert.equal(r.population?.complete, false);
  assert.match(r.detail, /admin role holders not readable/);
});

test("okta: --no-account-lists skips the list and makes no extra read", async () => {
  const calls: string[] = [];
  const r = accountsOf(await runWith(C, fakeRest(BASE, strong(), calls), { opts: { "no-account-lists": true } }));
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /--no-account-lists/);
  assert.ok(!calls.includes(ALL_USERS));
});

test("okta: no client gives a skipped account list", async () => {
  const r = accountsOf(await runWith(C, null));
  assert.equal(r.result, "skipped");
});
