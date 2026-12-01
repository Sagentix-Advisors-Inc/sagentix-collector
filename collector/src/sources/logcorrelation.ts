// Log correlation (format sagentix-log-correlation/1): the daily record a correlation job writes after reading
// several audit logs into one timeline and raising a flag on each pattern that needs a person's explanation. Read
// locally; no network.
//
// Sagentix's own job is apps/sos-app/ops/log_correlation.py (Cloudflare audit log, Workers versions, AWS CloudTrail,
// GitHub, sos-app's audit events); a customer's security information and event management (SIEM) system may write the
// same format from its own correlation. Format (apps/sos-app/docs/LOG_CORRELATION.md, "Record format"):
//   { schema: "sagentix-log-correlation/1", generatedAt, window: { from, to },
//     sources: [ { id, status: "ok" | "unavailable" | "error", reason?, explained? } ],
//     flags:   [ { id, category, severity, at, status: "explained" | "unexplained", ... } ], summary?, timeline? }
// Only counts, source ids and category names reach a result; the timeline, actors, addresses and summaries stay local.

import { basename } from "node:path";
import type { Result, Source, SourceContext } from "../types.ts";
import { isObj, Results } from "./shared-cloud.ts";
import { paths, posNum, readJsonFile, resolveReport } from "./report_files.ts";

export const LOGCORRELATION_CHECKS = ["ran_recently", "no_unexplained_flags"] as const;
type C = (typeof LOGCORRELATION_CHECKS)[number];
export const LOGCORRELATION_SCHEMA = "sagentix-log-correlation/1";
const DEFAULT_MAX_AGE_HOURS = 26;   // a daily job, with two hours of slack for a late wake
const DAILY_RECORD = /^\d{4}-\d{2}-\d{2}\.json$/;
const ID = /[^A-Za-z0-9_.:-]/g;

const clean = (s: unknown, max = 60) => String(s ?? "?").replace(ID, "").slice(0, max) || "?";
const list = (xs: string[], max = 20) => xs.slice(0, max).join(", ") + (xs.length > max ? `, and ${xs.length - max} more` : "");

export const logcorrelation: Source = {
  name: "logcorrelation",
  options: {
    "logcorrelation-report": { type: "string", multiple: true, help: "a correlation record (format sagentix-log-correlation/1), or a folder whose newest YYYY-MM-DD.json is read; repeatable" },
    "logcorrelation-max-age-hours": { type: "string", help: `hours a record stays current (default ${DEFAULT_MAX_AGE_HOURS})` },
  },
  emits: LOGCORRELATION_CHECKS.map((c) => `logcorrelation.${c}`),
  describe(opts) {
    const ps = paths(opts["logcorrelation-report"]);
    return `log correlation records ${ps.length ? ps.map((p) => basename(p)).join(", ") : "(none given)"}`;
  },
  async run(ctx: SourceContext): Promise<Result[]> {
    const out = new Results<C>("logcorrelation");
    const given = paths(ctx.opts["logcorrelation-report"]);
    if (!given.length) {
      out.skipAll(LOGCORRELATION_CHECKS, "logcorrelation", "give --logcorrelation-report <file or folder>; run the correlation job (format sagentix-log-correlation/1) first");
      return out.results;
    }
    const maxHours = posNum(ctx.opts["logcorrelation-max-age-hours"], DEFAULT_MAX_AGE_HOURS);
    for (const g of given) {
      const f = resolveReport(g, DAILY_RECORD, 0);
      if (typeof f !== "string") { out.skipAll(LOGCORRELATION_CHECKS, `logcorrelation ${basename(g)}`, f.error); continue; }
      const resource = `logcorrelation ${basename(f)}`;
      const r = readJsonFile(f);
      if ("error" in r) { out.skipAll(LOGCORRELATION_CHECKS, resource, r.error); continue; }
      const d = r.data;
      if (!isObj(d) || d.schema !== LOGCORRELATION_SCHEMA || !Array.isArray(d.sources) || !Array.isArray(d.flags)) {
        out.skipAll(LOGCORRELATION_CHECKS, resource, `${basename(f)} is not a ${LOGCORRELATION_SCHEMA} record (schema, sources[], flags[])`);
        continue;
      }
      const sources = d.sources.filter(isObj), flags = d.flags.filter(isObj);
      if (sources.length !== d.sources.length || flags.length !== d.flags.length
          || flags.some((x) => x.status !== "explained" && x.status !== "unexplained")) {
        out.skipAll(LOGCORRELATION_CHECKS, resource, `${basename(f)} holds a source or flag that does not follow the format (each flag's status is explained or unexplained)`);
        continue;
      }
      const at = Date.parse(String(d.generatedAt ?? ""));
      if (!Number.isFinite(at)) { out.skipAll(LOGCORRELATION_CHECKS, resource, `${basename(f)} carries no valid generatedAt`); continue; }
      const hours = (ctx.now.getTime() - at) / 3_600_000;
      const when = new Date(at).toISOString().replace(/\.\d{3}Z$/, "Z");
      const fresh = hours <= maxHours && hours >= -1;   // a clock up to an hour ahead is tolerated

      const ok = sources.filter((s) => s.status === "ok");
      const accepted = sources.filter((s) => s.status !== "ok" && s.explained === true);
      const open = sources.filter((s) => s.status !== "ok" && s.explained !== true);
      const srcLine = `${ok.length} of ${sources.length} source(s) ok` + (accepted.length ? `, ${accepted.length} unavailable with a reviewed reason (${list(accepted.map((s) => clean(s.id)))})` : "");
      if (!sources.length) {
        out.add("ran_recently", resource, "fail", `the run of ${when} names no source; a correlation needs at least one`);
      } else if (!fresh) {
        out.add("ran_recently", resource, "fail", `last run ${when}, ${Math.floor(hours)} hours ago; a run within ${maxHours} hours required (${srcLine})`);
      } else if (open.length) {
        out.add("ran_recently", resource, "fail", `run ${when}, but ${open.length} source(s) not read and not explained: ${list(open.map((s) => `${clean(s.id)} ${clean(s.status, 12)}`))}; ${srcLine}`);
      } else {
        out.add("ran_recently", resource, "pass", `run ${when}, ${Math.max(0, Math.floor(hours))} hours ago; ${srcLine}`);
      }

      if (!fresh) {
        out.skip("no_unexplained_flags", resource, `the record of ${when} is older than ${maxHours} hours, so it cannot show today's flags`);
        continue;
      }
      const un = flags.filter((x) => x.status === "unexplained");
      const byCat = new Map<string, number>();
      for (const x of un) byCat.set(clean(x.category, 40), (byCat.get(clean(x.category, 40)) ?? 0) + 1);
      const cats = [...byCat].sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k} ${n}`).join(", ");
      out.add("no_unexplained_flags", resource, un.length ? "fail" : "pass",
        un.length
          ? `${un.length} of ${flags.length} flag(s) unexplained at ${when}; by category: ${cats}; each must be matched to a release, a runbook or a reviewed allowlist entry, or handled as an incident`
          : `${flags.length} flag(s) at ${when}, all explained (a release run, a runbook or a reviewed allowlist entry)`);
    }
    return out.results;
  },
};
