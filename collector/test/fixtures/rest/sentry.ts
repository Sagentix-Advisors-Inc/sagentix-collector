// Fixtures for the sentry source, shared by test/sentry.test.ts and the end-to-end run. No test organization exists: the
// shapes come from Sentry's OpenAPI file (getsentry/sentry-api-schema, openapi-derefed.json) and its API pages, read
// 2026-12-14. Names and numbers are invented.
import { membersPath, orgPath, projectPath, projectsPath, sentry, SENTRY_BASE } from "../../../src/sources/sentry.ts";
import { res, type Contract, type Routes } from "../../rest_fakes.ts";

export const ok = (b: unknown, headers: Record<string, string> = {}) => res(200, b, headers);
export const ORG = { id: "1", slug: "acme", hasAuthProvider: true, requiresSso: true, require2FA: false, dataScrubber: true, dataScrubberDefaults: true, scrubIPAddresses: true,
  links: { organizationUrl: "https://acme.sentry.io", regionUrl: SENTRY_BASE } };
export const member = (role: string, over: Record<string, unknown> = {}) => ({ id: role + Math.random(), orgRole: role, pending: false, expired: false, flags: { "sso:linked": true, "sso:invalid": false },
  user: { isActive: true, has2fa: true, email: "never@sent.example" }, ...over });
const p2 = `${SENTRY_BASE}${membersPath("acme")}?cursor=0:100:0`;

export const strong = (): Routes => ({
  [orgPath("acme")]: ok(ORG),
  [membersPath("acme")]: ok([member("owner"), member("member")], { link: `<${p2}>; rel="next"; results="true"; cursor="0:100:0"` }),
  [`${membersPath("acme")}?cursor=0:100:0`]: ok([member("manager"), member("member", { pending: true, user: null })], { link: `<${SENTRY_BASE}/x>; rel="next"; results="false"; cursor="0:200:0"` }),
  [projectsPath("acme")]: ok([{ slug: "web" }, { slug: "api" }]),
  [projectPath("acme", "web")]: ok({ slug: "web", dataScrubber: true, dataScrubberDefaults: true, scrubIPAddresses: true }),
  [projectPath("acme", "api")]: ok({ slug: "api", dataScrubber: true, dataScrubberDefaults: true, scrubIPAddresses: true }),
});

export const C: Contract = {
  source: sentry, clientKey: "sentry", base: SENTRY_BASE, prefix: "sentry", strong,
  opts: { "sentry-org": "acme" }, env: { SENTRY_AUTH_TOKEN: "sntrys_0123456789" },
  rateLimited: { path: orgPath("acme"), check: "two_factor_required" },
  fails: {
    sso_required: { [orgPath("acme")]: ok({ ...ORG, hasAuthProvider: true, requiresSso: false }), [membersPath("acme")]: ok([member("owner", { flags: { "sso:linked": true } })]) },
    two_factor_required: { [orgPath("acme")]: ok({ ...ORG, hasAuthProvider: false, requiresSso: false, require2FA: false }) },
    members_strong_sign_in: { [membersPath("acme")]: ok([member("owner"), member("member", { flags: { "sso:linked": false } })]) },
    owners_limited: { [membersPath("acme")]: ok([member("owner"), member("owner"), member("manager"), member("owner")]) },
    data_scrubbing_on: { [orgPath("acme")]: ok({ ...ORG, dataScrubber: false }), [projectPath("acme", "api")]: ok({ slug: "api", dataScrubber: false, dataScrubberDefaults: true, scrubIPAddresses: true }) },
    ip_scrubbing_on: { [orgPath("acme")]: ok({ ...ORG, scrubIPAddresses: false }), [projectPath("acme", "web")]: ok({ slug: "web", dataScrubber: true, dataScrubberDefaults: true, scrubIPAddresses: false }) },
  },
};
