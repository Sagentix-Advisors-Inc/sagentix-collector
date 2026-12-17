// Account and people lists for the access review (soc2-iso-full P17-b, 2026-12-17): the shared line builders in
// src/accounts.ts, and the lists of google_workspace, entra and the HR sources (bamboohr, rippling and gusto share
// hris_common.ts). The other identity sources test their own list beside their other checks. Every line is held to the
// rules sos-app's itemProblem() applies (apps/sos-app/src/reviews/access.ts), copied below so a drift shows here.
import { test } from "node:test";
import assert from "node:assert/strict";
import { accountLine, accountsResult, noArn, personLine, peopleResult, MAX_LIST_LINE } from "../src/accounts.ts";
import { ADMIN_BASE } from "../src/sources/google_workspace.ts";
import { GLOBAL_ADMIN_ROLE, GRAPH_BASE } from "../src/sources/entra.ts";
import { peopleList, reviewStatus, type Person } from "../src/sources/hris_common.ts";
import type { OptionValue, Result } from "../src/types.ts";
import { NOW } from "./helpers.ts";
import { fakeRest, of, res, runWith } from "./rest_fakes.ts";
import { C as GOOGLE, USERS, strong as googleStrong } from "./fixtures/rest/google_workspace.ts";
import { C as ENTRA, page, strong as entraStrong } from "./fixtures/rest/entra.ts";

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}$/, DAY = /^\d{4}-\d{2}-\d{2}$/;
/** sos-app's itemProblem(), restated: null when the Worker takes the line. */
function refused(kind: "accounts" | "people", line: string): string | null {
  if (line.length > MAX_LIST_LINE) return "too long";
  const o = JSON.parse(line) as Record<string, unknown>;
  if (kind === "accounts") {
    if (typeof o.id !== "string" || !o.id.trim() || o.id.length > 200) return "id";
    if (o.email !== undefined && (typeof o.email !== "string" || !EMAIL.test(o.email))) return "email";
    if (o.roles !== undefined && (!Array.isArray(o.roles) || o.roles.length > 50 || o.roles.some((r) => typeof r !== "string" || r.length > 120))) return "roles";
    if (o.admin !== undefined && typeof o.admin !== "boolean") return "admin";
    if (o.status !== undefined && !["active", "suspended", "disabled"].includes(o.status as string)) return "status";
    if (o.lastSignIn !== undefined && (typeof o.lastSignIn !== "string" || !DAY.test(o.lastSignIn))) return "lastSignIn";
    return null;
  }
  if (typeof o.email !== "string" || !EMAIL.test(o.email)) return "email";
  if (!["active", "leave", "terminated"].includes(o.status as string)) return "status";
  if (o.manager !== undefined && (typeof o.manager !== "string" || !EMAIL.test(o.manager))) return "manager";
  if (o.left !== undefined && (typeof o.left !== "string" || !DAY.test(o.left))) return "left";
  return null;
}
const ctx = (opts: Record<string, unknown> = {}) => ({ opts: opts as never, now: NOW });
const lines = (r: Result) => r.population!.items.map((x) => JSON.parse(x) as Record<string, unknown>);

test("accountLine: the form sos-app takes; no id, no line; roles dropped from the end until it fits 1,000 characters", () => {
  const l = accountLine({ id: " 00u1 ", email: "Ana@Example.com", name: "Ana\u0000 Lee", roles: ["Super Admin", "Super Admin", ""], admin: true, status: "active", lastSignIn: "2026-12-15T09:30:00Z" })!;
  assert.deepEqual(JSON.parse(l), { id: "00u1", email: "ana@example.com", name: "Ana Lee", roles: ["Super Admin"], admin: true, status: "active", lastSignIn: "2026-12-15" });
  assert.equal(accountLine({ id: "  ", status: "active" }), null);
  assert.equal(JSON.parse(accountLine({ id: "x", email: "not an address", status: "disabled", lastSignIn: "never" })!).email, undefined);
  const long = accountLine({ id: "x", roles: Array.from({ length: 60 }, (_, i) => `role ${i} ${"r".repeat(100)}`), status: "active" })!;
  assert.ok(long.length <= MAX_LIST_LINE && refused("accounts", long) === null);
  assert.ok((JSON.parse(long).roles as string[]).length < 50);
});

test("personLine: a usable work email is the join key; the manager is an address or nothing", () => {
  assert.deepEqual(JSON.parse(personLine({ email: "Bo@Example.org", status: "terminated", manager: "Ana@example.org", left: "2026-11-30", title: "Analyst" })!),
    { email: "bo@example.org", status: "terminated", manager: "ana@example.org", left: "2026-11-30", title: "Analyst" });
  assert.equal(personLine({ email: undefined, status: "active" }), null);
  assert.equal(JSON.parse(personLine({ email: "c@example.org", status: "active", manager: "emp-9" })!).manager, undefined);
});

test("accountsResult and peopleResult: counts in the detail, never an address; a duplicate id is listed once; --no-account-lists skips", () => {
  const rows = [{ id: "1", email: "a@example.com", name: "Ana", admin: true, roles: ["Owner"], status: "active" as const, lastSignIn: "2026-12-01" },
    { id: "1", email: "a@example.com", status: "active" as const }, { id: "2", email: "b@example.com", status: "suspended" as const }, { id: "", status: "active" as const }];
  const r = accountsResult("x.accounts", "tenant t", rows, { method: "config-read", complete: true }, ctx());
  assert.equal(r.result, "pass");
  assert.equal(r.population!.items.length, 2);
  assert.equal(r.population!.complete, false, "a row with no id makes the list incomplete");
  assert.equal(r.complete, false);
  assert.match(r.detail, /^2 accounts listed for the access review \(1 administrator, 1 suspended or disabled, 0 active with no recorded sign-in\); 1 without an id left out$/);
  assert.doesNotMatch(r.detail, /@|Ana/);
  const p = peopleResult("h.people", "hr", [{ email: "a@example.com", status: "active" }, { email: null, status: "terminated" }], { complete: true }, ctx());
  assert.equal(p.population!.kind, "people");
  assert.equal(p.population!.complete, true, "a person without an email cannot be joined, and is only counted");
  assert.match(p.detail, /^1 person listed .*; 1 without a work email left out$/);
  for (const off of [accountsResult("x.accounts", "t", rows, {}, ctx({ "no-account-lists": true })), peopleResult("h.people", "hr", [], {}, ctx({ "no-account-lists": true }))]) {
    assert.equal(off.result, "skipped");
    assert.equal(off.population, undefined);
    assert.match(off.detail, /--no-account-lists/);
  }
  const cut = accountsResult("x.accounts", "t", rows.slice(0, 1), { complete: false }, ctx());
  assert.equal(cut.population!.complete, false);
  assert.match(cut.detail, /the source was not read in full/);
});

test("google_workspace.accounts: every directory user, admin flags as roles, suspended and archived, the day of the last sign-in", async () => {
  const users = [
    { id: "g1", primaryEmail: "boss@example.com", name: { fullName: "Boss One" }, isAdmin: true, lastLoginTime: "2026-10-12T08:00:00.000Z" },
    { id: "g2", primaryEmail: "help@example.com", isDelegatedAdmin: true, lastLoginTime: "1970-01-01T00:00:00.000Z" },
    { id: "g3", primaryEmail: "gone@example.com", suspended: true },
    { id: "g4", primaryEmail: "old@example.com", archived: true },
  ];
  const rs = await runWith(GOOGLE, fakeRest(ADMIN_BASE, { ...googleStrong(), [USERS]: { status: 200, headers: {}, body: { users } } }));
  const r = of(rs, "google_workspace.accounts")[0];
  assert.equal(r.result, "pass", r.detail);
  assert.equal(r.population!.kind, "accounts");
  assert.equal(r.population!.complete, true);
  assert.deepEqual(lines(r), [
    { id: "g1", email: "boss@example.com", name: "Boss One", roles: ["Super Admin"], admin: true, status: "active", lastSignIn: "2026-10-12" },
    { id: "g2", email: "help@example.com", roles: ["Delegated admin"], admin: true, status: "active" },
    { id: "g3", email: "gone@example.com", roles: [], admin: false, status: "suspended" },
    { id: "g4", email: "old@example.com", roles: [], admin: false, status: "disabled" },
  ]);
  for (const l of r.population!.items) assert.equal(refused("accounts", l), null, l);
  assert.doesNotMatch(r.detail, /@/);
  const denied = of(await runWith(GOOGLE, fakeRest(ADMIN_BASE, { ...googleStrong(), [USERS]: res(403, { error: { message: "Not Authorized to access this resource/api" } }) })), "google_workspace.accounts")[0];
  assert.equal(denied.result, "skipped");
  assert.equal(denied.apiError?.status, 403);
  const off = of(await runWith(GOOGLE, fakeRest(ADMIN_BASE, googleStrong()), { opts: { "no-account-lists": true } }), "google_workspace.accounts")[0];
  assert.equal(off.result, "skipped");
});

test("entra.accounts: users with their tenant-wide roles by name, guests marked, the last successful sign-in; without P1 the users are read again", async () => {
  const users = [
    { id: "u1", displayName: "Ana Admin", mail: "ana@example.com", userPrincipalName: "ana@example.com", accountEnabled: true, userType: "Member", signInActivity: { lastSignInDateTime: "2026-10-14T00:00:00Z", lastSuccessfulSignInDateTime: "2026-10-10T07:00:00Z" } },
    { id: "u2", displayName: "Guest", userPrincipalName: "g_example.org#EXT#@t.onmicrosoft.com", accountEnabled: false, userType: "Guest" },
  ];
  const roles = {
    "/roleManagement/directory/roleDefinitions": page([{ id: GLOBAL_ADMIN_ROLE, displayName: "Global Administrator" }, { id: "r2", displayName: "Global Reader" }]),
    "/roleManagement/directory/roleAssignments": page([{ principalId: "u1", roleDefinitionId: GLOBAL_ADMIN_ROLE, directoryScopeId: "/" },
      { principalId: "u1", roleDefinitionId: "r2", directoryScopeId: "/administrativeUnits/au1" }, { principalId: "u2", roleDefinitionId: "r2", directoryScopeId: "/" }]),
  };
  const run = (usersRoute: unknown, opts: Record<string, OptionValue> = {}) => runWith(ENTRA, fakeRest(GRAPH_BASE, { ...entraStrong(), ...roles, "/users": usersRoute as never }), { opts });
  const r = of(await run((url: string) => (url.includes("signInActivity") ? page(users) : page([]))), "entra.accounts")[0];
  assert.equal(r.result, "pass", r.detail);
  assert.deepEqual(lines(r), [
    { id: "u1", email: "ana@example.com", name: "Ana Admin", roles: ["Global Administrator"], admin: true, status: "active", lastSignIn: "2026-10-10" },
    { id: "u2", email: "g_example.org#ext#@t.onmicrosoft.com", name: "Guest", roles: ["Global Reader", "Guest"], admin: false, status: "disabled" },
  ]);
  for (const l of r.population!.items) assert.equal(refused("accounts", l), null, l);
  assert.doesNotMatch(r.detail, /@|Ana/);
  const calls: string[] = [];
  const free = of(await runWith(ENTRA, fakeRest(GRAPH_BASE, { ...entraStrong(), ...roles,
    "/users": (url: string) => (url.includes("signInActivity") ? res(403, { error: { code: "Authentication_RequestFromNonPremiumTenantOrB2CTenant" } }) : page(users.map(({ signInActivity: _, ...u }) => u))) }, calls)), "entra.accounts")[0];
  assert.equal(free.result, "pass");
  assert.match(free.detail, /last sign-in not readable/);
  assert.ok(lines(free).every((l) => !("lastSignIn" in l)));
  assert.ok(calls.some((c) => c.startsWith("/users?$select=id,accountEnabled,userType,displayName,mail,userPrincipalName&$top=999")));
  const noRoles = of(await runWith(ENTRA, fakeRest(GRAPH_BASE, { ...entraStrong(), "/roleManagement/directory/roleDefinitions": res(403, { error: { message: "Forbidden" } }),
    "/users": (url: string) => (url.includes("signInActivity") ? page(users) : page([])) })), "entra.accounts")[0];
  assert.equal(noRoles.result, "pass");
  assert.match(noRoles.detail, /directory roles not readable/);
  assert.equal(noRoles.complete, false, "accounts without their roles are not a whole list");
  assert.equal(of(await runWith(ENTRA, { get: async () => res(403, { error: { message: "Forbidden" } }) }), "entra.accounts")[0].result, "skipped");
  assert.equal(of(await run((url: string) => (url.includes("signInActivity") ? page(users) : page([])), { "no-account-lists": true }), "entra.accounts")[0].result, "skipped");
});

test("the HR people list: the manager by their own work email, leavers with their last day, never a name", () => {
  const people: Person[] = [
    { id: "1", email: "ceo@acme.example", status: "active", title: "Chief", dates: {} },
    { id: "2", email: "dev@acme.example", status: "active", managerId: "1", title: "Developer", dates: {} },
    { id: "3", email: "left@acme.example", status: "terminated", managerId: "1", left: "2026-09-30", dates: {} },
    { id: "4", status: "active", managerId: "1", dates: {} },
    { id: "5", email: "away@acme.example", status: "leave of absence", managerId: "9", dates: {} },
  ];
  const r = peopleList("bamboohr.people", "bamboohr acme", people, { complete: true }, ctx());
  assert.equal(r.result, "pass");
  assert.deepEqual(lines(r), [
    { email: "ceo@acme.example", status: "active", title: "Chief" },
    { email: "dev@acme.example", status: "active", manager: "ceo@acme.example", title: "Developer" },
    { email: "left@acme.example", status: "terminated", manager: "ceo@acme.example", left: "2026-09-30" },
    { email: "away@acme.example", status: "leave" },
  ]);
  for (const l of r.population!.items) assert.equal(refused("people", l), null, l);
  assert.match(r.detail, /^4 people listed for the access review \(1 left, 1 on leave, 1 active with no manager's email\); 1 without a work email left out$/);
  assert.deepEqual(["active", "terminated", "leave", "hired", "init"].map(reviewStatus), ["active", "terminated", "leave", "active", "active"]);
});

test("noArn: an AccessDenied text loses the role session, which can be a person's email", () => {
  const t = "User: arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_ab12/jane@corp.example is not authorized to perform: identitystore:ListUsers";
  assert.equal(noArn(t), "User: arn:… is not authorized to perform: identitystore:ListUsers");
});
