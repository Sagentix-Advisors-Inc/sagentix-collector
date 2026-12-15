// A self-hosted Jenkins controller through its JSON remote access API (GET only), with a user's API token in JENKINS_URL,
// JENKINS_USER and JENKINS_API_TOKEN (2026-12-14, soc2-iso-full P07).
//
// Checked 2026-12-14 against live controllers (2.580.3 and 2.541.1), Jenkins' own source at tag jenkins-2.580.3 and
// jenkins.io. The user needs Overall/Read and Job/Read; Overall/SystemRead, off until the Extended Read Permission plugin
// or a startup property turns it on, adds the plugin list. https://www.jenkins.io/doc/book/security/access-control/permissions/
//   GET /api/json?tree=useSecurity,useCrumbs,url            and the X-Jenkins header, the version.        Overall/Read
//   GET /api/json without credentials                        403 when nobody may read without signing in.   none
//   GET /signup without credentials                          404 when self sign-up is off, 200 when on.      none
//   GET /computer/api/json?tree=computer[_class,numExecutors]  the built-in node is Hudson$MasterComputer.   Overall/Read
//     https://www.jenkins.io/doc/book/security/controller-isolation/
//   GET /pluginManager/api/json?tree=plugins[shortName,version,active,hasUpdate]                        Overall/SystemRead
//   GET /job/<name>/api/json?tree=allBuilds[number,timestamp,result,building,actions[causes[_class,userId]]]{0,100}
//     Job/Read. nextBuildNumber and the build numbers show whether builds were deleted. userId is read to see that there is
//     one (it is null for an anonymous person), and goes nowhere. "builds" stops at 100; allBuilds pages. https://www.jenkins.io/doc/book/using/remote-access-api/
//   GET https://updates.jenkins.io/update-center.actual.json  the update centre's public file, no credential: warnings
//     { id, type core or plugin, name, versions: [ { pattern } ] }. Jenkins matches a pattern against the whole version
//     (hudson/model/UpdateSite.java), and so does this source.
//   Agent-to-controller security cannot be turned off since 2.326, so the version answers it.
//     https://www.jenkins.io/doc/book/security/controller-isolation/jep-235/
//
// What the JSON API does not show (live, 2026-12-14): the security realm and the authorization strategy, so single sign-on
// and who holds which permission; the script approval queue; whether jobs keep their secrets in the credentials store.
// They stay a screenshot of Manage Jenkins. Role Strategy's own pages are not part of /api/json and are not read.
//
// Personal data: a build's line says whether a person, another job or a trigger started it, never who.

import type { Result, Source, SourceContext } from "../types.ts";
import { dayOf, line, population, populationDays } from "../population.ts";
import {
  DAY_MS, Emitter, arr, enc, fetchRest, firstIds, intOpt, isObj, ok, optList, realSleep, redact, str, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const JENKINS_ENV = { url: "JENKINS_URL", user: "JENKINS_USER", token: "JENKINS_API_TOKEN" } as const;
export const DEFAULTS = { lookbackDays: 90, populationDays: 365 } as const;
export const JENKINS_CHECKS = [
  "security_enabled", "no_anonymous_access", "signup_closed", "csrf_protection", "https_only", "builtin_node_no_executors",
  "agent_controller_security", "core_no_known_vulnerabilities", "plugins_no_known_vulnerabilities", "audit_plugin_active", "deployments_attributable",
] as const;
type C = (typeof JENKINS_CHECKS)[number];
export const UPDATES = "https://updates.jenkins.io", UPDATE_CENTER = "/update-center.actual.json";
export const ROOT = "/api/json?tree=useSecurity,useCrumbs,url";
export const COMPUTERS = `/computer/api/json?tree=${enc("computer[_class,displayName,numExecutors]")}`;
export const PLUGINS = `/pluginManager/api/json?tree=${enc("plugins[shortName,version,active,hasUpdate]")}`;
const BUILTIN = "hudson.model.Hudson$MasterComputer";
const AUDIT_PLUGINS = ["audit-trail", "audit-log"];
const PER = 100;
export const jobPath = (job: string) => job.split("/").filter(Boolean).map((p) => `/job/${enc(p)}`).join("");
export const buildsPath = (job: string, from: number) =>
  `${jobPath(job)}/api/json?tree=${enc(`nextBuildNumber,allBuilds[number,timestamp,result,building,actions[causes[_class,userId]]]{${from},${from + PER}}`)}`;

const LOCAL = new Set(["localhost", "127.0.0.1", "[::1]"]);
/** The controller's address: a path prefix is kept, a query is not. `safe` is false when a token would travel in clear. */
export function jenkinsUrl(v: string | undefined): { base: string; https: boolean; safe: boolean } | undefined {
  let u: URL;
  try { u = new URL((v ?? "").trim()); } catch { return undefined; }
  if (!/^https?:$/.test(u.protocol) || u.username || u.password || u.search || u.hash) return undefined;
  const https = u.protocol === "https:";
  return { base: `${u.origin}${u.pathname.replace(/\/+$/, "")}`, https, safe: https || LOCAL.has(u.hostname) };
}

export function jenkinsFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch): RestApi | string {
  const user = env[JENKINS_ENV.user], token = env[JENKINS_ENV.token];
  if (!env[JENKINS_ENV.url] || !user || !token) return `${JENKINS_ENV.url}, ${JENKINS_ENV.user} and ${JENKINS_ENV.token} are not all set`;
  const u = jenkinsUrl(env[JENKINS_ENV.url]);
  if (!u) return `${JENKINS_ENV.url} must be the controller's address, such as https://jenkins.example.com`;
  if (!u.safe) return `${JENKINS_ENV.url} is http, so the token would travel in clear: it was not sent. Serve Jenkins over https, or run the collector on the same machine`;
  const basic = `Basic ${Buffer.from(`${user}:${token}`).toString("base64")}`;
  return fetchRest({ base: u.base, fetchFn, headers: async () => ({ authorization: basic }) });
}

const version = (v: string | undefined) => { const m = /^(\d+)\.(\d+)/.exec(v ?? ""); return m ? [Number(m[1]), Number(m[2])] as const : undefined; };

interface Warning { id: string; type: string; name: string; patterns: RegExp[] }
/** The update centre's security warnings. A pattern that is not a valid expression is refused whole, never ignored. */
export function warningsOf(body: unknown): Warning[] | undefined {
  if (!isObj(body) || !Array.isArray(body.warnings)) return undefined;
  try {
    return body.warnings.filter(isObj).map((w) => ({ id: String(w.id), type: String(w.type), name: String(w.name),
      // No version range means every version, as Jenkins reads it.
      patterns: arr(w.versions).filter(isObj).map((v) => new RegExp(`^(?:${String(v.pattern)})$`)) }));
  } catch { return undefined; }
}
const hits = (ws: Warning[], type: string, name: string, v: string) =>
  ws.filter((w) => w.type === type && w.name === name && (!w.patterns.length || w.patterns.some((p) => p.test(v)))).map((w) => w.id);

const REMOTE = "a remote call with a shared token";
/** How a build began: the classes of its causes, in plain words. A remote call with the job's shared token records an IP
 *  address only ("Started by remote host"), so it names nobody (seen live, 2026-12-14). */
function startedBy(b: Obj): string | undefined {
  const all = arr(b.actions).filter(isObj).flatMap((a) => arr(a.causes)).filter(isObj);
  // LegacyCodeCause is Jenkins saying that it does not know; a user cause without an id is an anonymous person.
  const cs = all.map((c) => str(c._class) ?? "").filter((c) => c && !/\$(LegacyCodeCause|UserIdCause|UserCause)$/.test(c));
  const users = all.filter((c) => str(c._class)?.endsWith("$UserIdCause"));
  if (users.some((c) => str(c.userId))) return "a person";
  if (!cs.length) return undefined;
  if (cs.some((c) => c.endsWith("$UpstreamCause"))) return "another job";
  if (cs.some((c) => /Timer/.test(c))) return "a schedule";
  if (cs.some((c) => /SCM|Branch|Push|GitHub|GitLab|Bitbucket/i.test(c))) return "a change in the repository";
  if (cs.every((c) => c.endsWith("$RemoteCause"))) return REMOTE;
  return "a trigger";
}

export const jenkins: Source = {
  name: "jenkins",
  options: {
    "jenkins-deploy-job": { type: "string", multiple: true, help: "full name of a job that deploys to production, folders included, such as platform/deploy-prod (repeatable)" },
    "jenkins-lookback-days": { type: "string", help: `days of deployments judged (default ${DEFAULTS.lookbackDays})` },
    "jenkins-population-days": { type: "string", help: `days of deployments listed for an auditor's sample (default ${DEFAULTS.populationDays})` },
  },
  emits: JENKINS_CHECKS.map((c) => `jenkins.${c}`),
  describe(opts) {
    const j = optList(opts["jenkins-deploy-job"]);
    return `Jenkins controller (JSON API, GET only)${j.length ? `; deployment jobs ${j.join(", ")}` : ""}`;
  },
  async run(ctx: SourceContext): Promise<Result[]> {
    const D = DEFAULTS, o = ctx.opts, now = ctx.now, at = jenkinsUrl(ctx.env[JENKINS_ENV.url]);
    const out = new Emitter<C>("jenkins", `jenkins ${at?.base ?? "controller"}`);
    const given = ctx.clients.jenkins as RestApi | null | undefined;
    const built = given !== undefined ? given : jenkinsFromEnv(ctx.env);
    const rest = (c: C[]) => JENKINS_CHECKS.filter((x) => !c.includes(x));
    if (!built || typeof built === "string") {
      const why_ = typeof built === "string" ? built : `${JENKINS_ENV.token} is not set`;
      // An http address is an answer in itself, and it is had without sending the token.
      if (at && !at.safe) out.add("https_only", "fail", "the controller is reached over http; https required");
      out.skipAll(rest(at && !at.safe ? ["https_only"] : []), why_);
      return out.results;
    }
    const sleep = (ctx.clients.sleep as Sleep | undefined) ?? realSleep;
    const api = withRetry(built, sleep);
    const client = (key: string, base: string) => withRetry((ctx.clients[key] as RestApi | undefined) ?? fetchRest({ base, headers: async () => ({}) }), sleep);
    const anonymous = client("jenkinsAnonymous", at?.base ?? "http://127.0.0.1"), updates = client("jenkinsUpdates", UPDATES);
    const user = ctx.env[JENKINS_ENV.user], token = ctx.env[JENKINS_ENV.token];
    const done = () => redact(out.results, [token, token && user ? Buffer.from(`${user}:${token}`).toString("base64") : undefined]);

    const root = await api.get(ROOT);
    const b = ok(root) && isObj(root.body) ? root.body : undefined, ver = root.headers["x-jenkins"];
    // Without this read there is no proof that the address is a Jenkins at all, so nothing else is judged.
    if (!b) { for (const c of JENKINS_CHECKS) out.skip(c, root, "the controller"); return done(); }

    if (typeof b.useSecurity !== "boolean") out.add("security_enabled", "skipped", "useSecurity is not shown");
    else out.add("security_enabled", b.useSecurity ? "pass" : "fail", `useSecurity is ${b.useSecurity}; true required (false: anyone who reaches the controller runs it)`);
    if (typeof b.useCrumbs !== "boolean") out.add("csrf_protection", "skipped", "useCrumbs is not shown");
    else out.add("csrf_protection", b.useCrumbs ? "pass" : "fail", `useCrumbs is ${b.useCrumbs}; true required`);

    const rootUrl = str(b.url);
    const clear = [at && !at.https ? "the collector reaches it over http" : "", rootUrl && !/^https:/i.test(rootUrl) ? `its Jenkins URL setting is http` : ""].filter(Boolean);
    out.add("https_only", clear.length ? "fail" : "pass", clear.length ? `${clear.join(", and ")}; https required` : `reached over https${rootUrl ? ", and its Jenkins URL setting is https" : "; its Jenkins URL setting is empty"}`);

    // ── What a visitor who has not signed in gets.
    const anon = await anonymous.get("/api/json?tree=useSecurity");
    if (ok(anon) && isObj(anon.body)) out.add("no_anonymous_access", "fail", `HTTP ${anon.status} without credentials: anyone who reaches the controller can read it; HTTP 403 required`);
    else if ((anon.status === 401 || anon.status === 403) && anon.headers["x-jenkins"] !== undefined) out.add("no_anonymous_access", "pass", `HTTP ${anon.status} without credentials`);
    else out.add("no_anonymous_access", "skipped", `HTTP ${anon.status} without credentials, neither a page nor a refusal from Jenkins (a proxy may answer for it)`);
    const su = await anonymous.get("/signup");
    // The sign-up page sends no X-Jenkins header (seen on 2.541.1 and 2.580.3), so its own form tells it from a proxy's page.
    if (su.status === 200 && !/securityRealm\/createAccount/.test(String(su.body))) out.add("signup_closed", "skipped", "HTTP 200 on the sign-up page, but not Jenkins' own form (a proxy may answer for it)");
    else if (su.status === 200) out.add("signup_closed", "fail", "the sign-up page answers: anyone who reaches the controller can make an account");
    else if (su.status === 404) out.add("signup_closed", "pass", "no sign-up page (HTTP 404)");
    else out.add("signup_closed", "skipped", `HTTP ${su.status} on the sign-up page; 404 expected when sign-up is off`);

    // ── Nodes.
    const cp = await api.get(COMPUTERS);
    const nodes = ok(cp) && isObj(cp.body) && Array.isArray(cp.body.computer) ? cp.body.computer.filter(isObj) : undefined;
    const main = nodes?.find((n) => n._class === BUILTIN);
    if (!nodes) out.skip("builtin_node_no_executors", cp, "nodes");
    else if (!main || !Number.isInteger(main.numExecutors)) out.add("builtin_node_no_executors", "skipped", "the built-in node is not shown");
    else out.add("builtin_node_no_executors", main.numExecutors === 0 ? "pass" : "fail", `the built-in node has ${main.numExecutors} executor(s), beside ${nodes.length - 1} agent(s); 0 required, so that no build runs on the controller`);
    const v = version(ver);
    if (!v) out.add("agent_controller_security", "skipped", "the X-Jenkins header does not show the version");
    else out.add("agent_controller_security", v[0] > 2 || (v[0] === 2 && v[1] >= 326) ? "pass" : "fail", `Jenkins ${ver}; 2.326 or later required, where agent-to-controller security cannot be turned off`);

    // ── Published security warnings for the version and the plugins in use.
    const uc = await updates.get(UPDATE_CENTER);
    const warnings = ok(uc) ? warningsOf(uc.body) : undefined;
    const noList: HttpResponse = ok(uc) ? { ...uc, body: { message: "the answer does not hold a readable list of warnings" } } : uc;
    if (!warnings) out.skip("core_no_known_vulnerabilities", noList, `${UPDATES}${UPDATE_CENTER}`);
    else if (!ver) out.add("core_no_known_vulnerabilities", "skipped", "the X-Jenkins header does not show the version");
    else {
      const h = hits(warnings, "core", "core", ver);
      out.add("core_no_known_vulnerabilities", h.length ? "fail" : "pass", `Jenkins ${ver}: ${h.length} published security warning(s)${firstIds(h)}; none required`);
    }
    const pl = await api.get(PLUGINS);
    const plugins = ok(pl) && isObj(pl.body) && Array.isArray(pl.body.plugins) ? pl.body.plugins.filter(isObj).filter((p) => p.active === true) : undefined;
    if (!plugins) { out.skip("plugins_no_known_vulnerabilities", pl, "plugins (Overall/SystemRead)"); out.skip("audit_plugin_active", pl, "plugins (Overall/SystemRead)"); }
    else {
      const read = { method: "config-read" as const, itemsRead: plugins.length };
      if (!warnings) out.skip("plugins_no_known_vulnerabilities", noList, `${UPDATES}${UPDATE_CENTER}`);
      else {
        const bad = plugins.map((p) => ({ p, h: hits(warnings, "plugin", String(p.shortName), String(p.version)) })).filter((x) => x.h.length);
        const pending = plugins.filter((p) => p.hasUpdate === true).length;
        out.add("plugins_no_known_vulnerabilities", bad.length ? "fail" : "pass", `${plugins.length} active plugin(s), ${bad.length} with a published security warning${firstIds(bad.map((x) => `${x.p.shortName} ${x.p.version}`))}, ${pending} with an update pending; no warning allowed`, out.resource, read);
      }
      const audit = plugins.map((p) => String(p.shortName)).filter((n) => AUDIT_PLUGINS.includes(n));
      out.add("audit_plugin_active", audit.length ? "pass" : "fail", audit.length ? `${audit.join(", ")} installed and active; where it writes is not shown` : `neither ${AUDIT_PLUGINS.join(" nor ")} is installed and active; one required`, out.resource, read);
    }

    // ── Deployments: the jobs the client names.
    const jobs = [...new Set(optList(o["jenkins-deploy-job"]))];
    if (!jobs.length) out.add("deployments_attributable", "skipped", "no deployment job is named (--jenkins-deploy-job)");
    const days = intOpt(o["jenkins-lookback-days"], D.lookbackDays), popDays = populationDays(intOpt(o["jenkins-population-days"], D.populationDays), days);
    const since = now.getTime() - days * DAY_MS, popSince = new Date(now.getTime() - popDays * DAY_MS);
    for (const job of jobs) {
      const res = `${out.resource} job ${job}`, all: Obj[] = [];
      let failed: HttpResponse | undefined, whole = false, pages = 0, following: number | undefined;
      for (; pages < 50 && !whole; pages++) {
        const r = await api.get(buildsPath(job, pages * PER));
        const got = ok(r) && isObj(r.body) && Array.isArray(r.body.allBuilds) ? r.body.allBuilds.filter(isObj) : undefined;
        if (!got) { failed = r; break; }
        all.push(...got);
        if (!pages && isObj(r.body) && Number.isInteger(r.body.nextBuildNumber)) following = r.body.nextBuildNumber as number;
        // Newest first, so a page that ends before the period holds the last of it.
        whole = got.length < PER || Number(got[got.length - 1].timestamp) < popSince.getTime();
      }
      if (failed) { out.skip("deployments_attributable", failed, "builds", res); continue; }
      const ended = all.filter((x) => x.building !== true && Number(x.timestamp) >= popSince.getTime() && Number(x.timestamp) <= now.getTime());
      const mine = ended.filter((x) => Number(x.timestamp) >= since), unknown = mine.filter((x) => [undefined, REMOTE].includes(startedBy(x))).map((x) => `#${x.number}`);
      // Jenkins deletes builds under its own retention rules. The numbers show it: from the next one down to #1, or to a build
      // older than the period, none may be missing.
      const held = (from: number) => {
        if (!whole || following === undefined) return false;
        let want = following - 1;
        for (const x of all) { if (x.number !== want) return false; if (Number(x.timestamp) < from) return true; want--; }
        return want === 0;
      };
      const kept = held(since), gone = kept ? "" : "; some builds of the period are no longer held, or their numbers do not show it";
      const read = { method: "log-sample" as const, itemsRead: ended.length, pagesRead: pages, complete: kept };
      if (!mine.length) out.add("deployments_attributable", "skipped", `no build of this job ended in the last ${days} days; nothing to judge`, res, read);
      else out.add("deployments_attributable", unknown.length ? "fail" : "pass", `${mine.length} build(s) in the last ${days} days, ${unknown.length} with no recorded cause, or only a shared token${firstIds(unknown)}; a person, a job or a change required for each${gone}`, res, read);
      Object.assign(out.results[out.results.length - 1], { population: population("deployments", popSince, now,
        ended.map((x) => line(`${job}#${String(x.number)}`, dayOf(Number(x.timestamp)), str(x.result), `started by ${startedBy(x) ?? "an unrecorded cause"}`)), held(popSince.getTime())) });
    }
    return done();
  },
};
