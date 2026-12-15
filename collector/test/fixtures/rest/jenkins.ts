// Fixtures for the jenkins source, shared by test/jenkins.test.ts and the end-to-end run. The shapes are those live
// controllers answered on 2026-12-14 (Jenkins 2.580.3 and 2.541.1 in a local container), cut to the fields asked for.
import { COMPUTERS, jenkins, PLUGINS, ROOT } from "../../../src/sources/jenkins.ts";
import { NOW } from "../../helpers.ts";
import { res, via, type Contract, type Routes } from "../../rest_fakes.ts";

export const BASE = "https://jenkins.example.com";
export const H = { "x-jenkins": "2.580.3" };
export const ok = (b: unknown, h: Record<string, string> = H) => res(200, b, h);
export const root = (over: Record<string, unknown> = {}) => ok({ _class: "hudson.model.Hudson", url: `${BASE}/`, useCrumbs: true, useSecurity: true, ...over });
export const node = (n: number) => ok({ _class: "hudson.model.ComputerSet", computer: [{ _class: "hudson.model.Hudson$MasterComputer", displayName: "Built-In Node", numExecutors: n }, { _class: "hudson.slaves.SlaveComputer", displayName: "agent1", numExecutors: 2 }] });
export const plugin = (shortName: string, version: string, over: Record<string, unknown> = {}) => ({ shortName, version, active: true, hasUpdate: false, ...over });
export const build = (number: number, days: number, cause: string | null = "hudson.model.Cause$UserIdCause") => ({ _class: "hudson.model.FreeStyleBuild", number, building: false, result: "SUCCESS",
  timestamp: NOW.getTime() - days * 86_400_000, actions: [cause ? { _class: "hudson.model.CauseAction", causes: [{ _class: cause, ...(cause.endsWith("$UserIdCause") ? { userId: "someone" } : {}) }] } : {}, {}] });
export const builds = (bs: unknown[], next?: number) => ok({ _class: "hudson.model.FreeStyleProject", nextBuildNumber: next ?? Number((bs[0] as { number?: number } | undefined)?.number ?? 0) + 1, allBuilds: bs });
export const JOB = "/job/platform/job/deploy-prod/api/json";
/** Two real warnings of the update centre, cut to the fields read. */
export const WARNINGS = { warnings: [
  { id: "SECURITY-4266", type: "plugin", name: "git-client", message: "m", url: "u", versions: [{ lastVersion: "6.7.1", pattern: "([1-5]|6[.][0-6]|6[.]7[.][01])(|[.-].+)" }] },
  { id: "core-2_551", type: "core", name: "core", message: "m", url: "u", versions: [{ lastVersion: "2.550", pattern: "(1|2[.][0-9]|2[.][0-9][0-9]|2[.][1-4][0-9][0-9]|2[.]5[0-4][0-9]|2[.]550)(|[.-].+)" }] },
] };
export const SIGNUP = '<!DOCTYPE html><html><body><form method="post" action="/securityRealm/createAccount" class="signup"></form></body></html>';

export const strong = (): Routes => ({
  [ROOT]: root(),
  "anonymous:/api/json": res(403, "<html>Authentication required</html>", H),
  "anonymous:/signup": res(404, "<html>Not Found</html>"),
  "updates:/update-center.actual.json": ok(WARNINGS, {}),
  [COMPUTERS]: node(0),
  [PLUGINS]: ok({ _class: "hudson.LocalPluginManager", plugins: [plugin("git-client", "6.8.0"), plugin("audit-trail", "3.11"), plugin("old", "1", { active: false })] }),
  [JOB]: builds([build(3, 2), build(2, 30, "hudson.model.Cause$UpstreamCause"), build(1, 200, "hudson.triggers.TimerTrigger$TimerTriggerCause")]),
});

export const C: Contract = {
  source: jenkins, clientKey: "jenkins", base: BASE, prefix: "jenkins", strong,
  opts: { "jenkins-deploy-job": "platform/deploy-prod" }, env: { JENKINS_URL: BASE, JENKINS_USER: "collector", JENKINS_API_TOKEN: "11x" },
  extra: (api) => ({ jenkinsAnonymous: via(api, "anonymous:"), jenkinsUpdates: via(api, "updates:") }),
  rateLimited: { path: COMPUTERS, check: "builtin_node_no_executors" },
  fails: {
    security_enabled: { [ROOT]: root({ useSecurity: false }) },
    no_anonymous_access: { "anonymous:/api/json": root() },
    signup_closed: { "anonymous:/signup": res(200, SIGNUP) },
    csrf_protection: { [ROOT]: root({ useCrumbs: false }) },
    https_only: { [ROOT]: root({ url: "http://jenkins.example.com/" }) },
    builtin_node_no_executors: { [COMPUTERS]: node(2) },
    agent_controller_security: { [ROOT]: res(200, { useSecurity: true, useCrumbs: true, url: null }, { "x-jenkins": "2.319.3" }) },
    core_no_known_vulnerabilities: { [ROOT]: res(200, { useSecurity: true, useCrumbs: true, url: null }, { "x-jenkins": "2.541.1" }) },
    plugins_no_known_vulnerabilities: { [PLUGINS]: ok({ plugins: [plugin("git-client", "6.7.1", { hasUpdate: true })] }) },
    audit_plugin_active: { [PLUGINS]: ok({ plugins: [plugin("audit-trail", "3.11", { active: false })] }) },
    deployments_attributable: { [JOB]: builds([build(3, 2, null)]) },
  },
};
