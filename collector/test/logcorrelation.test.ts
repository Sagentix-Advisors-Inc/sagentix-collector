// The logcorrelation source over records written to a temp directory, shaped like the record
// apps/sos-app/ops/log_correlation.py wrote on 2026-11-30 (format sagentix-log-correlation/1). No network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { logcorrelation, LOGCORRELATION_SCHEMA } from "../src/sources/logcorrelation.ts";
import type { OptionValue, Result } from "../src/types.ts";

const NOW = new Date("2026-11-30T12:00:00Z");
const hoursAgo = (h: number) => new Date(NOW.getTime() - h * 3_600_000).toISOString();
const dir = mkdtempSync(join(tmpdir(), "logcorrelation-test-"));
let n = 0;
const file = (body: unknown, name?: string, where = dir) => { const p = join(where, name ?? `r${n++}.json`); writeFileSync(p, typeof body === "string" ? body : JSON.stringify(body)); return p; };
const run = (opts: Record<string, OptionValue>): Promise<Result[]> => logcorrelation.run({ opts, env: {}, clients: {}, now: NOW, warn: () => {} });
const one = (rs: Result[], id: string) => { const m = rs.filter((r) => r.check === id); assert.equal(m.length, 1, JSON.stringify(rs)); return m[0]; };

const record = (over: Record<string, unknown> = {}) => ({
  schema: LOGCORRELATION_SCHEMA, generatedAt: hoursAgo(6), window: { from: hoursAgo(54), to: hoursAgo(6) },
  sources: [{ id: "cloudflare_audit", status: "ok", events: 196 }, { id: "aws_cloudtrail:us-east-1", status: "ok", events: 31 },
    { id: "github_org_audit_log", status: "unavailable", reason: "GitHub Free", explained: true, explanation: "accepted" }],
  flags: [{ id: "a", category: "deploy", severity: "high", at: hoursAgo(20), status: "explained", actor: "sraby@sagentix.ca", ip: "142.184.104.160", summary: "secret summary text" }],
  timeline: [{ at: hoursAgo(20), actor: "someone@example.com", ip: "198.51.100.7", summary: "private" }],
  ...over,
});

function declaredAndQuiet(rs: Result[]) {
  for (const r of rs) {
    assert.ok(logcorrelation.emits.includes(r.check), r.check);
    assert.ok(r.detail.length > 0 && r.detail.length <= 1000);
    for (const leak of ["sraby@sagentix.ca", "142.184.104.160", "secret summary", "someone@example.com", "198.51.100.7", "private"]) {
      assert.ok(!r.detail.includes(leak) && !r.resource.includes(leak), `${leak} leaked into ${r.check}`);
    }
  }
}

test("logcorrelation: a fresh run with every source ok or explained and every flag explained passes both checks", async () => {
  const rs = await run({ "logcorrelation-report": file(record()) });
  declaredAndQuiet(rs);
  assert.equal(one(rs, "logcorrelation.ran_recently").result, "pass");
  assert.match(one(rs, "logcorrelation.ran_recently").detail, /2 of 3 source\(s\) ok, 1 unavailable with a reviewed reason \(github_org_audit_log\)/);
  assert.equal(one(rs, "logcorrelation.no_unexplained_flags").result, "pass");
});

test("logcorrelation: unexplained flags fail with counts by category only", async () => {
  const flags = [{ status: "unexplained", category: "key_rotation" }, { status: "unexplained", category: "key_rotation" },
    { status: "unexplained", category: "token_change", summary: "secret summary text" }, { status: "explained", category: "deploy" }];
  const rs = await run({ "logcorrelation-report": file(record({ flags })) });
  declaredAndQuiet(rs);
  const r = one(rs, "logcorrelation.no_unexplained_flags");
  assert.equal(r.result, "fail");
  assert.match(r.detail, /^3 of 4 flag\(s\) unexplained .*by category: key_rotation 2, token_change 1;/);
});

test("logcorrelation: a run older than 26 hours fails ran_recently and skips the flag check", async () => {
  const rs = await run({ "logcorrelation-report": file(record({ generatedAt: hoursAgo(30) })) });
  assert.equal(one(rs, "logcorrelation.ran_recently").result, "fail");
  assert.match(one(rs, "logcorrelation.ran_recently").detail, /30 hours ago; a run within 26 hours required/);
  assert.equal(one(rs, "logcorrelation.no_unexplained_flags").result, "skipped");
  const longer = await run({ "logcorrelation-report": file(record({ generatedAt: hoursAgo(30) })), "logcorrelation-max-age-hours": "48" });
  assert.equal(one(longer, "logcorrelation.ran_recently").result, "pass");
});

test("logcorrelation: a source not read and not explained fails ran_recently; an empty source list fails too", async () => {
  const sources = [{ id: "cloudflare_audit", status: "ok" }, { id: "sosapp_audit", status: "error", reason: "wrangler failed" },
    { id: "github_org_audit_log", status: "unavailable", explained: false }];
  let r = one(await run({ "logcorrelation-report": file(record({ sources })) }), "logcorrelation.ran_recently");
  assert.equal(r.result, "fail");
  assert.match(r.detail, /2 source\(s\) not read and not explained: sosapp_audit error, github_org_audit_log unavailable/);
  r = one(await run({ "logcorrelation-report": file(record({ sources: [] })) }), "logcorrelation.ran_recently");
  assert.equal(r.result, "fail");
});

test("logcorrelation: a folder gives its newest YYYY-MM-DD.json, never the state files beside it", async () => {
  const folder = mkdtempSync(join(tmpdir(), "logcorrelation-dir-"));
  const old = file(record({ generatedAt: hoursAgo(50) }), "2026-11-28.json", folder);
  file(record(), "2026-11-30.json", folder);
  file({ not: "a record" }, "expected.json", folder);
  mkdirSync(join(folder, "state"));
  file({ org_members: {} }, "2026-12-31.json", join(folder, "state"));
  utimesSync(old, new Date("2026-11-28T06:10:00Z"), new Date("2026-11-28T06:10:00Z"));
  const rs = await run({ "logcorrelation-report": folder });
  assert.equal(one(rs, "logcorrelation.ran_recently").resource, "logcorrelation 2026-11-30.json");
  assert.equal(one(rs, "logcorrelation.ran_recently").result, "pass");
  const empty = mkdtempSync(join(tmpdir(), "logcorrelation-empty-"));
  assert.equal(one(await run({ "logcorrelation-report": empty }), "logcorrelation.ran_recently").result, "skipped");
});

test("logcorrelation: no report, an unreadable file and a file in another format are skipped with the reason", async () => {
  let rs = await run({});
  assert.deepEqual(rs.map((r) => r.result), ["skipped", "skipped"]);
  assert.match(rs[0].detail, /give --logcorrelation-report/);
  rs = await run({ "logcorrelation-report": join(dir, "missing.json") });
  assert.match(one(rs, "logcorrelation.ran_recently").detail, /not readable/);
  rs = await run({ "logcorrelation-report": file("{not json") });
  assert.match(one(rs, "logcorrelation.ran_recently").detail, /not valid JSON/);
  rs = await run({ "logcorrelation-report": file(record({ schema: "other/1" })) });
  assert.match(one(rs, "logcorrelation.no_unexplained_flags").detail, /is not a sagentix-log-correlation\/1 record/);
  rs = await run({ "logcorrelation-report": file(record({ flags: [{ status: "maybe" }] })) });
  assert.match(one(rs, "logcorrelation.ran_recently").detail, /does not follow the format/);
  rs = await run({ "logcorrelation-report": file(record({ generatedAt: "yesterday" })) });
  assert.match(one(rs, "logcorrelation.ran_recently").detail, /no valid generatedAt/);
});

test("logcorrelation: describe names the records", () => {
  assert.equal(logcorrelation.describe!({ "logcorrelation-report": ["/x/2026-11-30.json"] }), "log correlation records 2026-11-30.json");
  assert.equal(logcorrelation.describe!({}), "log correlation records (none given)");
});
