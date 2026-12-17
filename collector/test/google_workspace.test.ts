// The Google Workspace source against a fake Admin SDK.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, verify } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ADMIN_BASE, GOOGLE_SCOPES, POLICY_BASE, POLICY_SCOPE, driveSharingCheck, googleFromEnv, googlePolicyFromEnv, googleWorkspace, isGoogleTokenUri } from "../src/sources/google_workspace.ts";
import { googleAssertion } from "../src/sources/oauth.ts";
import { contractSuite, daysAgo, fakeRest, of, res, runWith, type Contract, type Routes } from "./rest_fakes.ts";
import { USERS, REPORT, ok, POLICIES, SESSION_POLICIES, session, sharing, user, users, strong, C } from "./fixtures/rest/google_workspace.ts";

contractSuite(C);

test("google_workspace: users are read across nextPageToken pages; suspended users are not judged", async () => {
  const calls: string[] = [];
  const rs = await runWith(C, fakeRest(ADMIN_BASE, strong(), calls));
  assert.ok(calls.includes(`${USERS}&pageToken=tok2`));
  assert.match(of(rs, "google_workspace.two_step_enrolled")[0].detail, /^3 of 3 active/);
  assert.match(of(rs, "google_workspace.inactive_users")[0].detail, /1 suspended or archived not counted/);
});

test("google_workspace: failing details carry Google user ids, never addresses", async () => {
  const rs = await runWith(C, fakeRest(ADMIN_BASE, { ...strong(), ...C.fails.two_step_enrolled }));
  assert.match(of(rs, "google_workspace.two_step_enrolled")[0].detail, /\(2\)/);
  // The account list (google_workspace.accounts, P17-b) carries addresses by design; no other text does.
  assert.doesNotMatch(JSON.stringify(rs.map(({ population: _, ...r }) => r)), /@example\.com/);
});

test("google_workspace: a 403 rateLimitExceeded is retried, a plain 403 is not", async () => {
  const waits: number[] = [];
  const rs = await runWith(C, fakeRest(ADMIN_BASE, { ...strong(),
    [REPORT]: (u, n) => (n === 1 ? res(403, { error: { code: 403, message: "Quota exceeded", errors: [{ reason: "rateLimitExceeded" }] } }) : strong()[REPORT] as ReturnType<typeof res>) }), { waits });
  assert.equal(waits.length, 1);
  assert.equal(of(rs, "google_workspace.audit_reports_available")[0].result, "pass");
  const w2: number[] = [];
  const rs2 = await runWith(C, fakeRest(ADMIN_BASE, { ...strong(), [REPORT]: res(403, { error: { code: 403, message: "Not Authorized to access this resource/api" } }) }), { waits: w2 });
  assert.equal(w2.length, 0);
  assert.equal(of(rs2, "google_workspace.audit_reports_available")[0].result, "skipped");
});

test("google_workspace: the service-account assertion is signed RS256 and acts as the admin with read-only scopes", () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const a = googleAssertion({ client_email: "collector@p.iam.gserviceaccount.com", private_key: pem }, "reader@example.com", GOOGLE_SCOPES, 1_760_000_000);
  const [h, c, s] = a.split(".");
  assert.ok(verify("sha256", Buffer.from(`${h}.${c}`), publicKey, Buffer.from(s, "base64url")));
  const claims = JSON.parse(Buffer.from(c, "base64url").toString());
  assert.equal(JSON.parse(Buffer.from(h, "base64url").toString()).alg, "RS256");
  assert.equal(claims.sub, "reader@example.com");
  assert.equal(claims.aud, "https://oauth2.googleapis.com/token");
  for (const sc of claims.scope.split(" ")) assert.match(sc, /\.readonly$/);
  assert.equal(claims.exp - claims.iat, 3600);
});

test("google_workspace: the fetch client exchanges the assertion once, then only GETs; the token never reaches a result", async () => {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const dir = mkdtempSync(join(tmpdir(), "collector-gws-"));
  const keyFile = join(dir, "sa.json");
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  writeFileSync(keyFile, JSON.stringify({ type: "service_account", client_email: "c@p.iam.gserviceaccount.com", private_key: pem, token_uri: "https://oauth2.googleapis.com/token" }));
  const seen: { url: string; method: string; auth?: string; body?: string }[] = [];
  const fetchFn = (async (url: string, init: RequestInit) => {
    const h = init.headers as Record<string, string>;
    seen.push({ url, method: String(init.method), auth: h.authorization, body: init.body as string | undefined });
    if (url === "https://oauth2.googleapis.com/token") return new Response(JSON.stringify({ access_token: "ya29.google-access-token-0042", expires_in: 3599 }), { status: 200 });
    return new Response(JSON.stringify({ error: { code: 403, message: `Not Authorized (${h.authorization})` } }), { status: 403 });
  }) as unknown as typeof fetch;
  const env = { GOOGLE_SA_KEY_FILE: keyFile, GOOGLE_ADMIN_EMAIL: "reader@example.com" };
  const api = googleFromEnv(env, fetchFn);
  assert.ok(typeof api !== "string", String(api));
  const rs = await runWith(C, api, { env });
  const tok = seen.filter((s) => s.url.endsWith("/token"));
  assert.equal(tok.length, 1);
  assert.equal(tok[0].method, "POST");
  assert.match(tok[0].body!, /grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer/);
  for (const s of seen.filter((x) => !x.url.endsWith("/token"))) {
    assert.equal(s.method, "GET");
    assert.ok(s.url.startsWith(`${ADMIN_BASE}/admin/`), s.url);
  }
  assert.ok(!JSON.stringify(rs).includes("ya29.google-access-token-0042"));
  assert.ok(!JSON.stringify(rs).includes(pem.split("\n")[1]), "no part of the private key");
  for (const r of rs) assert.equal(r.result, "skipped");
});

test("a key file whose token_uri leaves googleapis.com over HTTPS is refused before any request", () => {
  for (const bad of ["https://evil.example/token", "http://oauth2.googleapis.com/token", "https://oauth2.googleapis.com.evil.example/token"]) assert.equal(isGoogleTokenUri(bad), false, bad);
  assert.equal(isGoogleTokenUri("https://oauth2.googleapis.com/token"), true);
});

test("google_workspace: Drive sharing reads every policy page; Google's defaults (ALLOWED, publishing on) count when a field or every policy is absent", async () => {
  const calls: string[] = [];
  const api = fakeRest(ADMIN_BASE, {
    [POLICIES]: ok({ policies: [sharing("root", { external_sharing_mode: "DISALLOWED" }, "SYSTEM")], nextPageToken: "p2" }),
    [`${POLICIES}&pageToken=p2`]: ok({ policies: [sharing("eng", { external_sharing_mode: "ALLOWED", allow_publishing_files: true, allow_non_google_invites: true })] }),
  }, calls);
  const [r] = await driveSharingCheck(api, "my_customer");
  assert.ok(calls.includes(`${POLICIES}&pageToken=p2`));
  assert.equal(r.result, "fail");
  assert.match(r.detail, /2 drive_and_docs\.external_sharing policies \(1 set by an admin\); external_sharing_mode DISALLOWED 1, ALLOWED 1; 1 let users .* \(orgUnits\/eng\); 1 allow sharing with people who have no Google account/);
  const [none] = await driveSharingCheck(fakeRest(ADMIN_BASE, { [POLICIES]: ok({}) }), "my_customer");
  assert.equal(none.result, "fail");
  assert.match(none.detail, /Google's defaults apply/);
  const other: string[] = [];
  await driveSharingCheck(fakeRest(ADMIN_BASE, {}, other), "C0123");
  assert.ok(decodeURIComponent(other[0]).endsWith(`&& customer == "customers/C0123"`), other[0]);
});

test("google_workspace: session length fails a policy over the limit or one that never expires, and --google-max-session-hours moves the limit", async () => {
  const one = async (v: unknown, opts: Record<string, string> = {}) => of(await runWith(C, fakeRest(ADMIN_BASE, { ...strong(), [SESSION_POLICIES]: ok({ policies: [session("root", "43200s"), session("eng", v)] }) }), { opts }), "google_workspace.session_length_limited")[0];
  const long = await one("1209600s");
  assert.equal(long.result, "fail");
  assert.match(long.detail, /orgUnits\/eng 336 h/);
  assert.equal((await one(0)).result, "fail");
  assert.equal((await one("1209600s", { "google-max-session-hours": "400" })).result, "pass");
});

test("google_workspace: a Google SYSTEM default overridden by an admin setting on the same unit is not judged; one standing alone still is", async () => {
  const one = async (policies: unknown[]) => of(await runWith(C, fakeRest(ADMIN_BASE, { ...strong(), [SESSION_POLICIES]: ok({ policies }) })), "google_workspace.session_length_limited")[0];
  const covered = await one([session("root", "43200s"), session("root", "1209600s", "SYSTEM"), session("root", "1209600s", "SYSTEM")]);
  assert.equal(covered.result, "pass", covered.detail);
  assert.match(covered.detail, /2 Google system default\(s\) overridden/);
  const alone = await one([session("root", "43200s"), session("eng", "1209600s", "SYSTEM")]);
  assert.equal(alone.result, "fail");
  assert.match(alone.detail, /orgUnits\/eng 336 h/);
});

test("google_workspace: a policy read refused (scope not delegated, or not a super administrator) skips Drive sharing alone", async () => {
  const rs = await runWith(C, fakeRest(ADMIN_BASE, { ...strong(), [POLICIES]: res(403, { error: { code: 403, message: "The caller does not have permission" } }) }));
  const d = of(rs, "google_workspace.drive_external_sharing_restricted")[0];
  assert.equal(d.result, "skipped");
  assert.match(d.detail, /HTTP 403.*cloud-identity\.policies\.readonly in domain-wide delegation and a super administrator/);
  for (const r of rs.filter((x) => x.check !== d.check)) assert.equal(r.result, "pass", r.check);
  // A client that cannot be built (no key file) skips Drive sharing with the reason.
  const s =await googleWorkspace.run({ opts: {}, env: {}, clients: { google: fakeRest(ADMIN_BASE, strong()), googlePolicy: "GOOGLE_SA_KEY_FILE and GOOGLE_ADMIN_EMAIL are not both set" }, now: new Date(), warn: () => {} });
  assert.equal(of(s, "google_workspace.drive_external_sharing_restricted")[0].result, "skipped");
});

test("google_workspace: the policy token asks for the one read-only Cloud Identity scope, as GOOGLE_POLICY_ADMIN_EMAIL when set, and only GETs", async () => {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const dir = mkdtempSync(join(tmpdir(), "collector-gws-policy-"));
  const keyFile = join(dir, "sa.json");
  writeFileSync(keyFile, JSON.stringify({ type: "service_account", client_email: "c@p.iam.gserviceaccount.com", private_key: privateKey.export({ type: "pkcs8", format: "pem" }).toString() }));
  const seen: { url: string; method: string; body?: string }[] = [];
  const fetchFn = (async (url: string, init: RequestInit) => {
    seen.push({ url, method: String(init.method), body: init.body as string | undefined });
    if (url.endsWith("/token")) return new Response(JSON.stringify({ access_token: "ya29.policy-token-0042", expires_in: 3599 }), { status: 200 });
    return new Response(JSON.stringify({ policies: [] }), { status: 200 });
  }) as unknown as typeof fetch;
  const api = googlePolicyFromEnv({ GOOGLE_SA_KEY_FILE: keyFile, GOOGLE_ADMIN_EMAIL: "reader@example.com", GOOGLE_POLICY_ADMIN_EMAIL: "super@example.com" }, fetchFn);
  assert.ok(typeof api !== "string", String(api));
  await driveSharingCheck(api, "my_customer");
  const claims = JSON.parse(Buffer.from(new URLSearchParams(seen[0].body!).get("assertion")!.split(".")[1], "base64url").toString());
  assert.equal(claims.scope, POLICY_SCOPE);
  assert.equal(claims.sub, "super@example.com");
  assert.equal(seen[1].method, "GET");
  assert.ok(seen[1].url.startsWith(`${POLICY_BASE}/v1/policies?`), seen[1].url);
  // A next-page link to another origin is refused before the token is sent.
  assert.equal((await api.get("https://evil.example/v1/policies")).status, 0);
});
