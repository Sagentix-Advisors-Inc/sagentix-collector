// Confluence Cloud: who a space lets in, what protects the spaces marked confidential, and how many people administer the
// site (GET only), with a read-only account's API token in CONFLUENCE_BASE_URL, CONFLUENCE_EMAIL and CONFLUENCE_API_TOKEN
// (2026-12-14, soc2-iso-full P07).
//
// From Atlassian's OpenAPI files (https://dac-static.atlassian.com/cloud/confluence/openapi-v2.v3.json and
// https://developer.atlassian.com/cloud/confluence/swagger.v3.json) and pages, all read 2026-12-14:
//   Token. One with scopes, the narrowest choice, answers only on https://api.atlassian.com/ex/confluence/<cloudId>;
//     CONFLUENCE_BASE_URL stays the site's address and atlassian_site.ts finds the gateway. Basic with the email and the
//     token; expiry of 1 to 365 days.
//     https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/
//   GET /wiki/api/v2/spaces?status=current&limit=250        id, key, type. "Only spaces that the user has permission to view
//     will be returned": a space the account cannot open is not judged.                             read:space:confluence
//   GET /wiki/api/v2/space-role-mode                        PRE_ROLES, ROLES_TRANSITION or ROLES.    read:configuration:confluence
//   GET /wiki/api/v2/space-roles?limit=250                  id, type, name, spacePermissions.        read:space.permission:confluence
//   GET /wiki/api/v2/spaces/{id}/role-assignments?limit=250 principal { principalType USER, GROUP or ACCESS_CLASS, principalId
//     }, roleId. The access classes are anonymous-users, jsm-project-admins, authenticated-users, all-licensed-users and
//     all-product-admins.                                                                            read:space.permission:confluence
//   GET /wiki/api/v2/spaces/{id}/permissions?limit=250      principal { type user, group or role, id }, operation { key,
//     targetType }: a site that does not use roles yet. The page does not say how it lists anonymous access, so on such a
//     site finding none proves nothing and the check is skipped.                                     read:space:confluence
//   GET /wiki/api/v2/spaces/{id}/pages?status=current&limit=250  id, parentId, parentType.             read:page:confluence
//   GET /wiki/api/v2/pages/{id}/restriction-state           OPEN, EDIT_RESTRICTED or VIEW_RESTRICTED, "Inherited restrictions are
//     not represented", so this source follows each page's parents itself.                           read:page:confluence
//   GET /wiki/rest/api/group?accessType=admin|site-admin&start&limit    groups by permission level, not by name; and
//   GET /wiki/rest/api/group/{id}/membersByGroupId?start&limit          accountId, accountType.       read:group:confluence,
//                                                                                                    read:user:confluence
//   Pages: _links.next carries the site's own path, which the gateway does not serve, so only its cursor is used.
//     https://developer.atlassian.com/cloud/confluence/rest/v2/intro/
//
// What no Confluence API shows (2026-12-14): the site's "Use Confluence" switch for people not signed in, and public links
// (https://jira.atlassian.com/browse/CONFCLOUD-71723 is open). Both stay a screenshot of Settings > Security.
//
// Personal data: a space is named by its key and a page by its id; no title, name or email reaches a result.

import type { Result, Source, SourceContext } from "../types.ts";
import { siteOrGateway } from "./atlassian_site.ts";
import {
  Emitter, arr, enc, fetchRest, firstIds, getAll, intOpt, isObj, listRead, ok, optList, optStr, realSleep, redact, str, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const CONFLUENCE_ENV = { base: "CONFLUENCE_BASE_URL", email: "CONFLUENCE_EMAIL", token: "CONFLUENCE_API_TOKEN" } as const;
export const DEFAULTS = { maxAdmins: 5, maxSpaces: 300, maxPages: 500, label: "confidential" } as const;
export const SPACE_CHECKS = ["space_no_anonymous_access", "space_admin_not_everyone"] as const;
export const CONFLUENCE_CHECKS = [...SPACE_CHECKS, "confidential_space_limited", "restricted_space_pages", "admins_limited"] as const;
type C = (typeof CONFLUENCE_CHECKS)[number];

/** The site's origin, or the API gateway's address for one site; https only. */
export function confluenceBase(v: unknown): string | undefined {
  const raw = optStr(v);
  if (!raw) return undefined;
  let u: URL;
  try { u = new URL(raw); } catch { return undefined; }
  if (u.protocol !== "https:" || u.username || u.password || u.search || u.hash) return undefined;
  const path = u.pathname.replace(/\/+$/, "").replace(/^\/wiki$/, "");
  if (u.origin === "https://api.atlassian.com") return /^\/ex\/confluence\/[0-9a-f-]{36}$/i.test(path) ? `${u.origin}${path}` : undefined;
  return path === "" ? u.origin : undefined;
}

export function confluenceFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch): RestApi | string {
  const email = env[CONFLUENCE_ENV.email], token = env[CONFLUENCE_ENV.token];
  if (!env[CONFLUENCE_ENV.base] || !email || !token) return `${CONFLUENCE_ENV.base}, ${CONFLUENCE_ENV.email} and ${CONFLUENCE_ENV.token} are not all set`;
  const base = confluenceBase(env[CONFLUENCE_ENV.base]);
  if (!base) return `${CONFLUENCE_ENV.base} must be https://<site>.atlassian.net or https://api.atlassian.com/ex/confluence/<cloudId>`;
  const basic = `Basic ${Buffer.from(`${email}:${token}`).toString("base64")}`;
  const at = (b: string) => fetchRest({ base: b, fetchFn, headers: async () => ({ authorization: basic }) });
  return { get: siteOrGateway(base, "confluence", fetchFn, (b, path) => at(b).get(path)) };
}

export const V2 = "/wiki/api/v2", V1 = "/wiki/rest/api";
const results = (b: unknown) => (isObj(b) && Array.isArray(b.results) ? b.results : undefined);
/** Every item of a v2 list: only the cursor of _links.next is followed. */
const list = (api: RestApi, path: string, maxPages = 40) => getAll(api, path, results, (r) => {
  const n = isObj(r.body) && isObj(r.body._links) ? str(r.body._links.next) : undefined;
  const c = n ? new URL(n, "https://x.invalid").searchParams.get("cursor") : null;
  return c ? `${path.replace(/([?&])cursor=[^&]*/, "")}&cursor=${enc(c)}` : undefined;
}, maxPages);
/** Every item of a v1 list, by start and limit. */
async function listV1(api: RestApi, path: string): Promise<{ items: unknown[]; truncated: boolean; pages: number } | { error: HttpResponse }> {
  const items: unknown[] = [], limit = 200;
  for (let page = 0; page < 50; page++) {
    const r = await api.get(`${path}${path.includes("?") ? "&" : "?"}start=${items.length}&limit=${limit}`);
    const got = ok(r) ? results(r.body) : undefined;
    if (!got) return { error: r };
    items.push(...got);
    // A short page that names a next one is not the last: the server may cap the limit.
    const more = isObj(r.body) && isObj(r.body._links) && !!str(r.body._links.next);
    if (!got.length || (!more && got.length < limit)) return { items, truncated: false, pages: page + 1 };
  }
  return { items, truncated: true, pages: 50 };
}

/** Access classes that hold every signed-in person. */
const EVERYONE_CLASSES = new Set(["authenticated-users", "all-licensed-users"]);
/** The other documented classes: administrators, who may administer a space. */
const OTHER_CLASSES = new Set(["jsm-project-admins", "all-product-admins"]);
/** Atlassian's default groups for every user of a product (support.atlassian.com/user-management/docs/default-groups-and-permissions/, read 2026-12-14). */
const EVERYONE_GROUP = /^(confluence-users|jira-users|jira-software-users|jira-servicemanagement-users)(-|$)/i;

interface Grant { /** unknown: a group, role or class this account cannot name, so it may hold everyone. */ who: "anonymous" | "everyone" | "other" | "unknown"; name: string; admin: boolean }
interface Access { grants: Grant[]; /** Anonymous access cannot be ruled out: the site does not use roles for every space. */ legacy: boolean }

export const confluence: Source = {
  name: "confluence",
  options: {
    "confluence-space": { type: "string", multiple: true, help: `space key to judge (repeatable; default every current space but personal ones, at most ${DEFAULTS.maxSpaces})` },
    "confluence-everyone-group": { type: "string", multiple: true, help: "name of a group that holds everyone, beside Atlassian's default ones (repeatable)" },
    "confluence-confidential-space": { type: "string", multiple: true, help: "key of a space that holds confidential content (repeatable)" },
    "confluence-confidential-label": { type: "string", help: `space label that marks a confidential space (default ${DEFAULTS.label})` },
    "confluence-restricted-space": { type: "string", multiple: true, help: "key of a space where every page must be restricted to named people or groups (repeatable)" },
    "confluence-max-admins": { type: "string", help: `people who may administer Confluence at most (default ${DEFAULTS.maxAdmins})` },
  },
  emits: CONFLUENCE_CHECKS.map((c) => `confluence.${c}`),
  describe(opts) {
    const s = optList(opts["confluence-space"]);
    return `Confluence Cloud, ${s.length ? `spaces ${s.join(", ")}` : "every space the account can view, but personal ones"} (GET only)`;
  },
  async run(ctx: SourceContext): Promise<Result[]> {
    const D = DEFAULTS, o = ctx.opts;
    const out = new Emitter<C>("confluence", "confluence site");
    const given = ctx.clients.confluence as RestApi | null | undefined;
    const built = given !== undefined ? given : confluenceFromEnv(ctx.env);
    if (!built || typeof built === "string") { out.skipAll(CONFLUENCE_CHECKS, typeof built === "string" ? built : `${CONFLUENCE_ENV.token} is not set`); return out.results; }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const email = ctx.env[CONFLUENCE_ENV.email], token = ctx.env[CONFLUENCE_ENV.token];
    const done = () => redact(out.results, [token, token && email ? Buffer.from(`${email}:${token}`).toString("base64") : undefined]);

    // ── Administrators, found by the permission their group holds, not by its name.
    const admins = new Set<string>();
    let failed: HttpResponse | undefined, short = false, groups = 0;
    for (const type of ["admin", "site-admin"]) {
      const g = await listV1(api, `${V1}/group?accessType=${type}`);
      if ("error" in g) { failed = g.error; break; }
      short ||= g.truncated;
      for (const x of g.items.filter(isObj)) {
        groups++;
        const m = await listV1(api, `${V1}/group/${enc(String(x.id))}/membersByGroupId`);
        if ("error" in m) { failed = m.error; break; }
        short ||= m.truncated;
        for (const p of m.items.filter(isObj)) if (p.accountType === undefined || p.accountType === "atlassian") admins.add(String(p.accountId));
      }
      if (failed) break;
    }
    const maxAdmins = intOpt(o["confluence-max-admins"], D.maxAdmins);
    if (failed) out.skip("admins_limited", failed, "administrator groups");
    else if (!admins.size) out.add("admins_limited", "skipped", `no administrator is shown in the ${groups} administrator group(s)`);
    else out.add("admins_limited", admins.size <= maxAdmins ? "pass" : "fail", `${admins.size} person(s) in ${groups} administrator group(s); at most ${maxAdmins} allowed (--confluence-max-admins)`, out.resource, { method: "config-read", itemsRead: admins.size, complete: !short });

    // ── Spaces, and the words the grants are read with.
    const sp = await list(api, `${V2}/spaces?status=current&limit=250`);
    const spaceChecks = [...SPACE_CHECKS, "confidential_space_limited", "restricted_space_pages"] as const;
    if ("error" in sp) { for (const c of spaceChecks) out.skip(c, sp.error, "spaces"); return done(); }
    const keys = (k: string) => new Set(optList(o[k]).map((x) => x.toUpperCase()));
    const only = keys("confluence-space"), confidential = keys("confluence-confidential-space"), restricted = keys("confluence-restricted-space");
    const all = sp.items.filter(isObj), keyOf = (s: Obj) => String(s.key ?? "?");
    const label = optStr(o["confluence-confidential-label"]) ?? D.label;
    const labelled = await list(api, `${V2}/spaces?status=current&labels=${enc(label)}&limit=250`);
    if (!("error" in labelled)) for (const s of labelled.items.filter(isObj)) confidential.add(keyOf(s).toUpperCase());
    const named = (s: Obj) => confidential.has(keyOf(s).toUpperCase()) || restricted.has(keyOf(s).toUpperCase());
    // Spaces marked confidential or restricted come first, so the cap on spaces never leaves one out.
    const judged = all.filter((s) => (only.size ? only.has(keyOf(s).toUpperCase()) : s.type !== "personal") || named(s)).sort((a, b) => Number(named(b)) - Number(named(a)));
    // A space the customer named and this account cannot see is said, not left out.
    const seen = new Set(all.map((s) => keyOf(s).toUpperCase()));
    const unseen = (c: C, ks: Set<string>) => { for (const k of ks) if (!seen.has(k)) out.add(c, "skipped", "the space is named in the settings, but this account cannot see it: check its key, and give the account permission to view it", `confluence space ${k}`); };
    for (const c of SPACE_CHECKS) unseen(c, only);
    unseen("confidential_space_limited", confidential); unseen("restricted_space_pages", restricted);
    if (!judged.length) { out.skipAll(spaceChecks, "no current space is shown to this account; give it permission to view them"); return done(); }
    if (judged.length > D.maxSpaces || sp.truncated) ctx.warn(`confluence: ${judged.length} spaces; the first ${D.maxSpaces} are judged (name them with --confluence-space)`);

    const md = await api.get(`${V2}/space-role-mode`);
    const mode = ok(md) && isObj(md.body) ? str(md.body.mode) : undefined;
    const roles = new Map<string, { name: string; admin: boolean }>();
    if (mode && mode !== "PRE_ROLES") {
      const rl = await list(api, `${V2}/space-roles?limit=250`);
      if ("error" in rl) { for (const c of spaceChecks.slice(0, 3)) out.skip(c, rl.error, "space roles"); }
      else for (const r of rl.items.filter(isObj)) roles.set(String(r.id), { name: str(r.name) ?? "?", admin: arr(r.spacePermissions).some((p) => /administer/i.test(String(p))) || (r.type === "SYSTEM" && /^admin$/i.test(str(r.name) ?? "")) });
      if ("error" in rl) return done();
    }
    const groupNames = new Map<string, string>();
    const gl = await listV1(api, `${V1}/group`);
    // Without every group's name, a group that holds everyone cannot be told from any other.
    if (!("error" in gl)) for (const g of gl.items.filter(isObj)) groupNames.set(String(g.id), str(g.name) ?? "");
    const extra = new Set(optList(o["confluence-everyone-group"]).map((x) => x.toLowerCase()));
    const groupGrant = (id: string, admin: boolean): Grant => {
      const name = groupNames.get(id);
      const every = !!name && (EVERYONE_GROUP.test(name) || extra.has(name.toLowerCase()));
      return { who: every ? "everyone" : name ? "other" : "unknown", name: name ?? `group ${id}`, admin };
    };

    const accessOf = async (s: Obj): Promise<Access | { error: HttpResponse }> => {
      const id = enc(String(s.id)), grants: Grant[] = [];
      if (mode && mode !== "PRE_ROLES") {
        const l = await list(api, `${V2}/spaces/${id}/role-assignments?limit=250`);
        if ("error" in l) return l;
        for (const a of l.items.filter(isObj)) {
          const p = isObj(a.principal) ? a.principal : {}, pid = String(p.principalId ?? ""), role = roles.get(String(a.roleId)), admin = role?.admin ?? true;   // a role not in the list may be an admin one
          if (p.principalType === "ACCESS_CLASS") grants.push({ who: pid === "anonymous-users" ? "anonymous" : EVERYONE_CLASSES.has(pid) ? (role ? "everyone" : "unknown") : OTHER_CLASSES.has(pid) ? "other" : "unknown", name: pid, admin });
          else if (p.principalType === "GROUP") grants.push(groupGrant(pid, admin));
        }
      }
      if (mode !== "ROLES") {
        const l = await list(api, `${V2}/spaces/${id}/permissions?limit=250`);
        if ("error" in l) return l;
        for (const a of l.items.filter(isObj)) {
          const p = isObj(a.principal) ? a.principal : {}, op = isObj(a.operation) ? a.operation : {}, pid = String(p.id ?? "");
          const admin = op.key === "administer" && op.targetType === "space";
          if (p.type === "group") grants.push(groupGrant(pid, admin));
          // Atlassian does not document the ids a "role" principal carries here, so one that is not recognized is unknown.
          else if (p.type === "role") grants.push({ who: /anonymous/i.test(pid) ? "anonymous" : EVERYONE_CLASSES.has(pid) ? "everyone" : OTHER_CLASSES.has(pid) ? "other" : "unknown", name: pid, admin });
        }
      }
      return { grants, legacy: mode !== "ROLES" };
    };
    const legacyNote = "this site does not use space roles everywhere, and Atlassian's older list does not say how it shows people who are not signed in; check Space settings > Space access > Anonymous access";

    let sawConfidential = false, sawRestricted = false;
    for (const s of judged.slice(0, D.maxSpaces)) {
      const key = keyOf(s), res = `confluence space ${key}`, K = key.toUpperCase(), isConf = confidential.has(K);
      const a = await accessOf(s);
      const mine = [...SPACE_CHECKS, ...(isConf ? ["confidential_space_limited" as const] : [])];
      sawConfidential ||= isConf;
      if ("error" in a) for (const c of mine) out.skip(c, a.error, "space permissions", res);
      else {
        const names = (g: Grant[]) => [...new Set(g.map((x) => x.name))].join(", ");
        const anon = a.grants.filter((g) => g.who === "anonymous"), every = a.grants.filter((g) => g.who === "everyone"), everyAdmin = every.filter((g) => g.admin);
        if (anon.length) out.add("space_no_anonymous_access", "fail", "the space grants access to people who are not signed in; none allowed (the site's own switch can still block them)", res);
        else if (a.legacy) out.add("space_no_anonymous_access", "skipped", `no grant to people who are not signed in was found, but ${legacyNote}`, res);
        else out.add("space_no_anonymous_access", "pass", "no role is assigned to people who are not signed in", res);
        const dark = a.grants.filter((g) => g.who === "unknown"), darkAdmin = dark.filter((g) => g.admin);
        const unsure = (g: Grant[]) => `who holds ${names(g)} is not shown to this account, so it may be everyone`;
        if (!everyAdmin.length && darkAdmin.length) out.add("space_admin_not_everyone", "skipped", unsure(darkAdmin), res);
        else out.add("space_admin_not_everyone", everyAdmin.length ? "fail" : "pass", everyAdmin.length ? `${names(everyAdmin)} can administer the space; only named people or groups allowed` : `${every.length ? `${names(every)} can open the space, but not administer it` : "no grant to everyone"}; only named people or groups may administer it`, res);
        if (isConf) {
          const open = [...anon, ...every];
          if (!open.length && dark.length) out.add("confidential_space_limited", "skipped", unsure(dark), res);
          else out.add("confidential_space_limited", open.length ? "fail" : "pass", open.length ? `a confidential space open to ${names(open)}; only named people or groups allowed` : `a confidential space with no grant to everyone${a.legacy ? `; but ${legacyNote}` : " and none to people who are not signed in"}`, res, a.legacy && !open.length ? { method: "config-read", complete: false } : undefined);
        }
      }
      if (restricted.has(K)) { sawRestricted = true; await pagesRestricted(api, s, res, out); }
    }
    if ("error" in labelled) out.skip("confidential_space_limited", labelled.error, `spaces labelled ${label}`);
    else if (!sawConfidential && !confidential.size) out.add("confidential_space_limited", "skipped", `no space is named with --confluence-confidential-space or labelled ${label}`);
    if (!sawRestricted && !restricted.size) out.add("restricted_space_pages", "skipped", "no space is named with --confluence-restricted-space; which spaces need every page restricted is the organization's choice");
    return done();
  },
};

/** Each page is view-restricted itself, or sits under a page that is. */
async function pagesRestricted(api: RestApi, s: Obj, res: string, out: Emitter<C>): Promise<void> {
  const max = DEFAULTS.maxPages;
  const l = await list(api, `${V2}/spaces/${enc(String(s.id))}/pages?status=current&limit=250`);
  if ("error" in l) return out.skip("restricted_space_pages", l.error, "pages", res);
  const pages = l.items.filter(isObj);
  if (!pages.length) return out.add("restricted_space_pages", "skipped", "no page is shown to this account; nothing to judge", res);
  const byId = new Map(pages.map((p) => [String(p.id), p]));
  // Parents first: a page under a restricted one needs no call of its own, so a tree restricted at its top costs one.
  const depth = (p: Obj, seen = new Set<string>()): number => { const up = byId.get(String(p.parentId)); return !up || seen.has(String(p.id)) ? 0 : 1 + depth(up, seen.add(String(p.id))); };
  const covered = new Set<string>(), open: string[] = [], unsure: string[] = [];
  let calls = 0;
  for (const [p] of pages.map((x) => [x, depth(x)] as const).sort((a, b) => a[1] - b[1])) {
    const id = String(p.id), parent = p.parentId == null ? undefined : String(p.parentId);
    if (parent && covered.has(parent)) { covered.add(id); continue; }
    if (calls++ >= max) { unsure.push(id); continue; }
    const r = await api.get(`${V2}/pages/${enc(id)}/restriction-state`);
    const v = ok(r) && isObj(r.body) ? str(r.body.state) : undefined;
    if (v === "VIEW_RESTRICTED") covered.add(id);
    // A parent the list does not hold (a folder, or a page this account cannot open) may carry the restriction.
    else if (!v || unsure.includes(parent ?? "") || (parent && !byId.has(parent))) unsure.push(id);
    else open.push(id);
  }
  const read = { ...listRead(l), ...(unsure.length ? { complete: false } : {}) };
  if (!open.length && unsure.length) return out.add("restricted_space_pages", "skipped", `${covered.size} of ${pages.length} page(s) restricted to named people or groups; not known for ${unsure.length}${firstIds(unsure)} (a parent this account cannot read, or more than ${max} reads)`, res, read);
  out.add("restricted_space_pages", open.length ? "fail" : "pass", `${pages.length} page(s), ${covered.size} restricted to named people or groups, itself or through a parent, ${open.length} open to everyone in the space${firstIds(open)}${unsure.length ? `, ${unsure.length} not known` : ""}; every page required`, res, read);
}
