// A Sentry organization over the web API (GET only), with a service-account token that reads the organization, its
// members and its projects, in SENTRY_AUTH_TOKEN (2026-12-14, soc2-iso-full P08).
//
// From Sentry's pages and its OpenAPI file (github.com/getsentry/sentry-api-schema, openapi-derefed.json, last changed
// 2026-11-14), read 2026-12-14:
//   Token. A service account (Organization Settings, Service Accounts; only managers and owners make one) with Organization,
//     Member and Project set to Read: scopes org:read, member:read and project:read. Listing projects needs org:read;
//     project:read alone is not enough. https://docs.sentry.io/organization/service-accounts/ , https://docs.sentry.io/api/permissions/
//     Self-hosted Sentry: an internal integration with the same read scopes. https://docs.sentry.io/api/auth/
//   Region. A US organization answers on sentry.io; an EU one on de.sentry.io. The organization's links.regionUrl names it,
//     and every later call goes there. https://docs.sentry.io/organization/data-storage-location/
//   GET /api/0/organizations/{org}/            hasAuthProvider and require2FA (documented in the GET schema); requiresSso,
//     dataScrubber, dataScrubberDefaults and scrubIPAddresses are documented only on the PUT response, so a missing one is
//     "not shown", never a failure. https://docs.sentry.io/api/organizations/retrieve-an-organization/ , .../update-an-organization/
//   GET /api/0/organizations/{org}/projects/   paged (Link header, rel="next" with results="true").
//   GET /api/0/projects/{org}/{project}/       dataScrubber, dataScrubberDefaults, scrubIPAddresses.
//     "Organization-wide settings … override any project settings": a project is judged only when the organization's is off.
//     https://docs.sentry.io/security-legal-pii/scrubbing/server-side-scrubbing/
//   GET /api/0/organizations/{org}/members/    orgRole (owner, manager, admin, member, billing), pending, expired,
//     user.has2fa, user.isActive, flags["sso:linked"]. https://docs.sentry.io/api/organizations/list-an-organizations-members/
//     "Require 2FA is currently not available with single sign-on": with an auth provider, the second factor is the identity
//     provider's. https://docs.sentry.io/organization/authentication/two-factor-authentication/
//   Rate limits: per caller and endpoint, no published numbers; 429 with X-Sentry-Rate-Limit-Reset (epoch seconds).
//     https://docs.sentry.io/api/ratelimits/
//
// Not read: how long events are kept. No API field gives it; it follows the plan (30 days on Developer, 90 on Team and
// above), so it stays a screenshot of the subscription page. https://docs.sentry.io/security-legal-pii/security/data-retention-periods/
//
// Personal data: a member is counted, never named; a project is named by its slug.

import type { Result, Source, SourceContext } from "../types.ts";
import {
  Emitter, enc, fetchRest, firstIds, getAll, intOpt, isObj, linkNext, listRead, ok, optStr, realSleep, redact, str, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const SENTRY_BASE = "https://sentry.io";
export const SENTRY_ENV = { token: "SENTRY_AUTH_TOKEN" } as const;
export const DEFAULTS = { maxOwners: 3, maxProjects: 200 } as const;
export const SENTRY_CHECKS = ["sso_required", "two_factor_required", "members_strong_sign_in", "owners_limited", "data_scrubbing_on", "ip_scrubbing_on"] as const;
type C = (typeof SENTRY_CHECKS)[number];
export const ORG_SLUG = /^[a-z0-9][a-z0-9_-]{0,49}$/;
/** Sentry's own region hosts (us.sentry.io, de.sentry.io); any other answer keeps the base. */
const REGION = /^https:\/\/[a-z]{2}\.sentry\.io$/;

/** The base address: Sentry's, or a self-hosted one given as https with nothing after the host. */
export function sentryBase(v: unknown): string | undefined {
  const raw = optStr(v);
  if (!raw) return SENTRY_BASE;
  let u: URL;
  try { u = new URL(raw); } catch { return undefined; }
  return u.protocol === "https:" && !u.username && !u.password && !u.search && !u.hash && u.pathname === "/" ? u.origin : undefined;
}

export function sentryFromEnv(env: NodeJS.ProcessEnv, base = SENTRY_BASE, fetchFn: typeof fetch = fetch): RestApi | string {
  const token = env[SENTRY_ENV.token];
  if (!token) return `${SENTRY_ENV.token} is not set`;
  return fetchRest({ base, fetchFn, headers: async () => ({ authorization: `Bearer ${token}` }) });
}

export const orgPath = (org: string) => `/api/0/organizations/${enc(org)}/`;
export const projectsPath = (org: string) => `/api/0/organizations/${enc(org)}/projects/`;
export const projectPath = (org: string, p: string) => `/api/0/projects/${enc(org)}/${enc(p)}/`;
export const membersPath = (org: string) => `/api/0/organizations/${enc(org)}/members/`;

/** Sentry's Link header says results="false" on a next page that holds nothing. */
const next = (r: HttpResponse) => {
  const link = r.headers["link"] ?? "";
  const part = link.split(",").find((p) => /rel="?next"?/.test(p));
  return part && /results="true"/.test(part) ? linkNext({ link: part }) : undefined;
};
const list = (b: unknown) => (Array.isArray(b) ? b : undefined);
const bool = (o: Obj, k: string) => (typeof o[k] === "boolean" ? (o[k] as boolean) : undefined);

export const sentry: Source = {
  name: "sentry",
  options: {
    "sentry-org": { type: "string", help: "Sentry organization slug (the part after /organizations/ in its address)" },
    "sentry-url": { type: "string", help: `address of a self-hosted Sentry, such as https://sentry.example.com (default ${SENTRY_BASE})` },
    "sentry-max-owners": { type: "string", help: `organization owners and managers allowed at most (default ${DEFAULTS.maxOwners})` },
  },
  emits: SENTRY_CHECKS.map((c) => `sentry.${c}`),
  describe: (opts) => `Sentry organization ${optStr(opts["sentry-org"]) ?? "(none)"} at ${sentryBase(opts["sentry-url"]) ?? "(invalid address)"} (web API, GET only)`,
  async run(ctx: SourceContext): Promise<Result[]> {
    const o = ctx.opts, org = optStr(o["sentry-org"]);
    const out = new Emitter<C>("sentry", `sentry organization ${org ?? "(none)"}`);
    if (!org || !ORG_SLUG.test(org)) { out.skipAll(SENTRY_CHECKS, "--sentry-org is not given as the organization slug"); return out.results; }
    const base = sentryBase(o["sentry-url"]);
    if (!base) { out.skipAll(SENTRY_CHECKS, "--sentry-url is not given as an https address such as https://sentry.example.com"); return out.results; }
    const given = ctx.clients.sentry as RestApi | null | undefined;
    const built = given !== undefined ? given : sentryFromEnv(ctx.env, base);
    if (!built || typeof built === "string") { out.skipAll(SENTRY_CHECKS, typeof built === "string" ? built : `${SENTRY_ENV.token} is not set`); return out.results; }
    const sleep = (ctx.clients.sleep as Sleep | undefined) ?? realSleep;
    let api = withRetry(built, sleep);
    const done = () => redact(out.results, [ctx.env[SENTRY_ENV.token]]);

    const r = await api.get(orgPath(org));
    if (!ok(r) || !isObj(r.body)) { for (const c of SENTRY_CHECKS) out.skip(c, r, "the organization"); return done(); }
    const b = r.body;
    // An organization kept in another region answers there; the token is sent only to Sentry's own region hosts.
    const region = isObj(b.links) ? str(b.links.regionUrl) : undefined;
    if (given === undefined && base === SENTRY_BASE && region && REGION.test(region) && region !== base) {
      const moved = sentryFromEnv(ctx.env, region);
      if (typeof moved !== "string") api = withRetry(moved, sleep);
    }

    const provider = bool(b, "hasAuthProvider"), requires = bool(b, "requiresSso");
    if (provider === undefined) out.add("sso_required", "skipped", "hasAuthProvider is not shown");
    else if (!provider) out.add("sso_required", "fail", "hasAuthProvider is false: no single sign-on provider is set up; one required, and required for members");
    else if (requires === undefined) out.add("sso_required", "skipped", "a single sign-on provider is set up, but whether members must use it (requiresSso) is not shown to this token");
    else out.add("sso_required", requires ? "pass" : "fail", `a single sign-on provider is set up and requiresSso is ${requires}; true required`);

    // "Require 2FA is currently not available with single sign-on": when members must use single sign-on nobody signs in
    // with a Sentry password, and the second factor is the identity provider's.
    const twoFa = bool(b, "require2FA");
    if (provider && requires === true) out.add("two_factor_required", "pass", "members must sign in through single sign-on (requiresSso true), so no one signs in with a Sentry password; the second factor is judged at the identity provider");
    else if (twoFa === undefined) out.add("two_factor_required", "skipped", "require2FA is not shown");
    else out.add("two_factor_required", twoFa ? "pass" : "fail", `require2FA is ${twoFa}; true required${provider ? " (with single sign-on set up, Sentry cannot require its own 2FA: require single sign-on instead)" : ""}`);

    const m = await getAll(api, membersPath(org), list, next);
    const maxOwners = intOpt(o["sentry-max-owners"], DEFAULTS.maxOwners);
    if ("error" in m) { out.skip("members_strong_sign_in", m.error, "members"); out.skip("owners_limited", m.error, "members"); }
    else {
      const read = listRead(m);
      const joined = m.items.filter(isObj).filter((x) => x.pending !== true && isObj(x.user) && x.user.isActive !== false);
      const top = joined.filter((x) => x.orgRole === "owner" || x.orgRole === "manager");
      if (!joined.length) out.add("owners_limited", "skipped", "no member who has joined is shown to this token", out.resource, read);
      else out.add("owners_limited", top.length <= maxOwners ? "pass" : "fail", `${top.length} owner(s) and manager(s) among ${joined.length} member(s); at most ${maxOwners} allowed (--sentry-max-owners)`, out.resource, read);
      // With single sign-on, a member is strong when the account is linked to it; without, when it has 2FA on.
      const weak = joined.filter((x) => provider ? !(isObj(x.flags) && x.flags["sso:linked"] === true) : !(isObj(x.user) && x.user.has2fa === true));
      const unknown = joined.filter((x) => provider ? !isObj(x.flags) : !(isObj(x.user) && typeof x.user.has2fa === "boolean"));
      const what = provider ? "linked to single sign-on" : "with 2FA on";
      if (!joined.length) out.add("members_strong_sign_in", "skipped", "no member who has joined is shown to this token", out.resource, read);
      else if (unknown.length) out.add("members_strong_sign_in", "skipped", `${unknown.length} of ${joined.length} member(s) do not show whether they are ${what}`, out.resource, read);
      else out.add("members_strong_sign_in", weak.length ? "fail" : "pass", `${joined.length} member(s), ${weak.length} not ${what}; every one required`, out.resource, read);
    }

    // Scrubbing: the organization's switch overrides every project's, so projects are read only when it is off.
    for (const [check, keys, what] of [
      ["data_scrubbing_on", ["dataScrubber", "dataScrubberDefaults"], "the data scrubber and its default rules"],
      ["ip_scrubbing_on", ["scrubIPAddresses"], "IP address scrubbing"],
    ] as const) {
      const vals = keys.map((k) => bool(b, k));
      if (vals.every((v) => v === true)) { out.add(check, "pass", `${keys.map((k) => `${k} true`).join(" and ")} for the whole organization`); continue; }
      if (vals.some((v) => v === undefined)) { out.add(check, "skipped", `${keys.join(" and ")} not shown for the organization to this token`); continue; }
      const p = await getAll(api, projectsPath(org), list, next);
      if ("error" in p) { out.skip(check, p.error, "projects"); continue; }
      const slugs = p.items.filter(isObj).map((x) => str(x.slug)).filter((s): s is string => !!s).slice(0, DEFAULTS.maxProjects);
      if (!slugs.length) { out.add(check, "skipped", `${what} is off for the organization, and no project is shown to this token`); continue; }
      const off: string[] = [], hidden: string[] = [];
      for (const s of slugs) {
        const pr = await api.get(projectPath(org, s));
        const pv = ok(pr) && isObj(pr.body) ? keys.map((k) => bool(pr.body as Obj, k)) : [undefined];
        if (pv.some((v) => v === undefined)) hidden.push(s); else if (pv.some((v) => !v)) off.push(s);
      }
      const read = { ...listRead(p), complete: !p.truncated && p.items.length <= DEFAULTS.maxProjects };
      if (off.length || !hidden.length) out.add(check, off.length ? "fail" : "pass", `${what} is off for the organization; ${slugs.length} project(s), ${off.length} without it${firstIds(off)}${hidden.length ? `, ${hidden.length} not shown` : ""}; on for every project required`, out.resource, read);
      else out.add(check, "skipped", `${what} is off for the organization, and ${hidden.length} of ${slugs.length} project(s) do not show theirs${firstIds(hidden)}`, out.resource, read);
    }
    return done();
  },
};
