import { test } from "node:test";
import assert from "node:assert/strict";
import { INCIDENTS, MAINTENANCES, statuspage, statuspageUrl } from "../src/sources/statuspage.ts";
import { contractSuite, daysAgo, fakeRest, of, runWith, type Routes } from "./rest_fakes.ts";
import { BASE, C, incident, incidents, maintenance, maintenances, strong } from "./fixtures/rest/statuspage.ts";

contractSuite(C);

const run = (over: Routes = {}, opts = {}) => runWith(C, fakeRest(C.base, { ...strong(), ...over }), { opts });
const one = (rs: Awaited<ReturnType<typeof run>>, c: string) => { const m = of(rs, `statuspage.${c}`); assert.equal(m.length, 1, c); return m[0]; };

test("statuspage: an https address with nothing after it; anything else skips without a call", async () => {
  assert.equal(statuspageUrl(`${BASE}/`), BASE);
  for (const bad of [undefined, "http://status.example.com", `${BASE}/x`, `${BASE}?a=1`, "nope"]) assert.equal(statuspageUrl(bad), undefined);
  assert.ok((await run({}, { "statuspage-url": "http://x" })).every((r) => r.result === "skipped"));
});

test("statuspage: the year's lists are carried by the first check of each, with ids and dates and no words of the page", async () => {
  const rs = await run();
  const i = one(rs, "incidents_updated").population!, m = one(rs, "maintenance_announced").population!;
  assert.equal(i.kind, "incidents"); assert.equal(i.items.length, 3); assert.equal(i.complete, true);
  assert.match(i.items[1], /^inc000000002 \| impact major \| postmortem \| opened [\d-]+ \| resolved [\d-]+$/);
  assert.equal(m.kind, "maintenances"); assert.equal(m.items.length, 2);
  assert.ok(!JSON.stringify(rs).includes("never sent"));
});

test("statuspage: 50 items that all fall in the period make the list incomplete, and the pass with it", async () => {
  const many = Array.from({ length: 50 }, (_, k) => incident(`inc${String(k).padStart(9, "0")}`, 1 + k / 2));
  const r = one(await run({ [INCIDENTS]: incidents(many) }), "incidents_updated");
  assert.equal(r.result, "pass"); assert.equal(r.complete, false); assert.equal(r.population!.complete, false); assert.match(r.detail, /only the 50 most recent are public/);
  // 49, or 50 that reach back past the period, is the whole of it.
  assert.equal(one(await run({ [INCIDENTS]: incidents(many.slice(1)) }), "incidents_updated").population!.complete, true);
  const back = one(await run({ [INCIDENTS]: incidents([...many.slice(1), incident("inc999999999", 100)]) }), "incidents_updated");
  assert.equal(back.complete, true); assert.equal(back.population!.complete, false);
});

test("statuspage: another product on the same path is skipped, and a quiet period is skipped with an empty list", async () => {
  const other = await run({ [INCIDENTS]: incidents([incident("x", 1)], { id: "01JMDK9XYNY6RXSED6SDWW50WY" }) });
  for (const c of ["incidents_updated", "incidents_notified", "major_incident_postmortems"]) { assert.equal(one(other, c).result, "skipped"); assert.match(one(other, c).detail, /not as an Atlassian Statuspage/); }
  const quiet = await run({ [INCIDENTS]: incidents([]), [MAINTENANCES]: maintenances([]) });
  assert.ok(quiet.every((r) => r.result === "skipped"));
  assert.deepEqual(one(quiet, "incidents_updated").population!.items, []); assert.equal(one(quiet, "incidents_updated").population!.complete, true);
});

test("statuspage: an open incident is not faulted for one update; a recent major one has time for its postmortem; notice is adjustable", async () => {
  const rs = await run({ [INCIDENTS]: incidents([incident("inc000000007", 2, { impact: "critical", incident_updates: [{ status: "investigating", deliver_notifications: true, created_at: daysAgo(2) }], resolved_at: null }), incident("inc000000008", 3, { impact: "major" })]),
    [MAINTENANCES]: maintenances([maintenance("mnt000000009", 5, 30)]) }, { "statuspage-notice-hours": "48" });
  assert.equal(one(rs, "incidents_updated").result, "pass"); assert.equal(one(rs, "major_incident_postmortems").result, "skipped"); assert.equal(one(rs, "maintenance_announced").result, "fail");
  assert.equal(statuspage.emits.length, rs.length);
  assert.match(one(await run({}, { "statuspage-postmortem-days": undefined }), "major_incident_postmortems").detail, /your policy/);
});

test("statuspage: the page lists by end time, so one long incident does not make 50 recent ones the whole period", async () => {
  const recent = Array.from({ length: 49 }, (_, k) => incident(`inc${String(k).padStart(9, "0")}`, 1 + k));
  const long = incident("inc999999999", 400, { resolved_at: daysAgo(2) });
  const r = one(await run({ [INCIDENTS]: incidents([long, ...recent]) }), "incidents_updated");
  assert.equal(r.complete, false); assert.equal(r.population!.complete, false);
});

test("statuspage: with only an open incident, nothing is judged; a period of two thousand years is cut to ten", async () => {
  const r = one(await run({ [INCIDENTS]: incidents([incident("inc000000001", 2, { resolved_at: null })]) }, { "statuspage-population-days": "800000" }), "incidents_updated");
  assert.equal(r.result, "skipped"); assert.match(r.population!.from, /^20\d\d-/);
});
