// W4-05 branch coverage for the report readers (vulnscan, stig, grype, scuba) and the web source: the edge cases the
// main tests do not reach, each driven to an outcome and a detail. No network (web runs against the fake client of
// test/fixtures/local/web.ts, or with no proven host so nothing is sent); no subprocess (the cinc spawner is a fake).
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { OptionValue, Result, Source } from "../src/types.ts";
import { judgeBanner, judgeCsp, judgeDmarc, judgeHsts, judgeReferrer, judgeSpf, parseProofs, parseWebUrl, runWeb, web } from "../src/sources/web.ts";
import { attr, elements, parseSla, readInventory, readScan, vulnscan } from "../src/sources/vulnscan.ts";
import { STIG_PROFILES, controlOutcome, parseInspec, parseTarget, reportTime, resourceFor, stig, type CincSpawner } from "../src/sources/stig.ts";
import { grype } from "../src/sources/grype.ts";
import { scubagoggles } from "../src/sources/scuba.ts";
import { NOW as WEB_NOW, HOST, URL_, TOKEN, PRIVACY, NOTICE, GOOD_HEADERS, fake } from "./fixtures/local/web.ts";

const dir = mkdtempSync(join(tmpdir(), "w405-readers-"));
after(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const write = (body: string | Buffer, name = `f${n++}.json`, ageDays?: number, now = new Date()) => {
  const p = join(dir, name);
  writeFileSync(p, body);
  if (ageDays !== undefined) { const t = new Date(now.getTime() - ageDays * 86_400_000); utimesSync(p, t, t); }
  return p;
};
const runSrc = (s: Source, opts: Record<string, OptionValue>, now: Date, clients: Record<string, unknown> = {}, env: NodeJS.ProcessEnv = {}) => {
  const warns: string[] = [];
  return s.run({ opts, env, clients, now, warn: (w) => warns.push(w) }).then((rs) => ({ rs, warns }));
};
const only = (rs: Result[], check: string) => { const m = rs.filter((r) => r.check === check); assert.equal(m.length, 1, `${check}: ${JSON.stringify(rs)}`); return m[0]; };

/** Every report digest announced on the recorder's channel while `fn` runs. */
async function digests<T>(fn: () => Promise<T>): Promise<{ file: string; sha256: string; bytes: number }[]> {
  const seen: { file: string; sha256: string; bytes: number }[] = [];
  const onMsg = (m: unknown) => { seen.push(m as { file: string; sha256: string; bytes: number }); };
  subscribe("sagentix:collector:report", onMsg);
  try { await fn(); } finally { unsubscribe("sagentix:collector:report", onMsg); }
  return seen;
}
const sha = (b: string | Buffer) => createHash("sha256").update(b).digest("hex");

// ── web ──────────────────────────────────────────────────────────────────────────────────────────

const wopts = (over: Partial<Parameters<typeof runWeb>[0]> = {}): Parameters<typeof runWeb>[0] => ({
  urls: [new URL(URL_)], proofs: new Map([[HOST, TOKEN]]), mailDomains: [], skipProof: false, delayMs: 1000, timeoutMs: 5000, certMinDays: 14, privacyUrls: [new URL(PRIVACY)], ...over,
});
const by = (rs: Result[]) => Object.fromEntries(rs.map((r) => [r.check.replace("web.", ""), r]));
const DS = "https://cloudflare-dns.com/dns-query?name=example.ca&type=DS";
const timeoutErr = () => Object.assign(new Error("The operation was aborted due to timeout"), { name: "TimeoutError" });

test("web judges: missing and malformed CSP, Referrer-Policy, HSTS, banner, SPF and DMARC values", () => {
  assert.match(judgeCsp(undefined, undefined).detail, /^no Content-Security-Policy header$/);
  const nonce = judgeCsp("default-src 'self' 'nonce-r4nd0mv4lue' 'unsafe-eval'", undefined);
  assert.equal(nonce.pass, true);
  assert.match(nonce.detail, /scripts from 'self' 'nonce-…' 'unsafe-eval'; note 'unsafe-eval' is allowed/);
  assert.doesNotMatch(nonce.detail, /r4nd0m/);
  assert.equal(judgeCsp("script-src *", undefined).pass, false);

  assert.match(judgeReferrer(undefined).detail, /no Referrer-Policy header/);
  const odd = judgeReferrer("origin-only-please");
  assert.equal(odd.pass, false); assert.match(odd.detail, /names no policy browsers know/);

  assert.deepEqual(judgeHsts(undefined), { pass: false, detail: "no Strict-Transport-Security header on the HTTPS answer" });
  assert.match(judgeHsts("includeSubDomains").detail, /has no max-age/);
  assert.deepEqual(judgeHsts("max-age=31536000"), { pass: true, detail: "max-age 31536000 s (at least 31536000)" });
  assert.equal(judgeHsts('max-age="40000000"; preload').detail, "max-age 40000000 s (at least 31536000); preload");

  assert.deepEqual(judgeBanner(new Headers()), { pass: true, detail: "no version in Server (absent); no X-Powered-By or X-AspNet-Version" });
  const asp = judgeBanner(new Headers({ server: "nginx", "x-aspnet-version": "4.0.30319" }));
  assert.equal(asp.pass, false); assert.match(asp.detail, /^software versions shown: x-aspnet-version: 4\.0\.30319$/);

  assert.match(judgeSpf([]).detail, /no TXT record starting v=spf1/);
  assert.equal(judgeSpf(["v=spf1 include:_spf.example.net"]).result, "fail");
  assert.match(judgeSpf(["v=spf1 include:_spf.example.net"]).detail, /has no "all" term/);
  assert.deepEqual(judgeSpf(["v=spf1 all"]), { result: "fail", detail: "v=spf1 all (ends all: pass for unlisted senders)" });
  assert.match(judgeSpf(["v=spf1 ?all"]).detail, /neutral for unlisted senders/);

  assert.deepEqual(judgeDmarc(undefined, "x.ca"), { pass: false, detail: "no DMARC record at _dmarc of the domain or its parents" });
  const noP = judgeDmarc("v=DMARC1; rua=mailto:d@x.ca", "x.ca");
  assert.equal(noP.pass, false);
  assert.match(noP.detail, /^_dmarc\.x\.ca: p=\(none\) \(no p: treated as none\); the domain gets? none, existing subdomains get none, non-existent subdomains get none; quarantine or reject required$/);
  const test_ = judgeDmarc("v=DMARC1; p=quarantine; sp=reject; t=y", "x.ca");
  assert.equal(test_.pass, false);
  assert.match(test_.detail, /the domain gets? none \(t=y: test mode applies one level lower\)/);
  assert.equal(judgeDmarc("v=DMARC1; p=none; t=y", "x.ca").pass, false);
});

test("web options: a non-URL, a bad mail domain, --web-skip-proof without --dry-run, and describe", () => {
  assert.equal(parseWebUrl("not a url"), "not a url is not a URL");
  assert.ok(typeof parseProofs(["=" + TOKEN]) === "string");
  assert.deepEqual(parseProofs(undefined), new Map());
  assert.match(web.validate!({ "web-mail-domain": ["not_a_domain"] })!, /--web-mail-domain not_a_domain is not a domain name/);
  assert.match(web.validate!({ "web-skip-proof": true })!, /accepted only with --dry-run/);
  assert.match(web.validate!({ "web-url": ["ftp://x.example.ca/"] })!, /only https URLs/);
  assert.equal(web.validate!({ "web-mail-domain": ["Example.CA"] }), undefined);
  assert.equal(web.describe!({}), "URLs (none given)");
  assert.equal(web.describe!({ "web-url": ["https://a.example.ca/x,::bad"] }), "URLs a.example.ca, ?");
});

test("web.run: no URL skips every check; with no proof and no injected client, nothing is sent and all is skipped", async () => {
  const none = await runSrc(web, {}, WEB_NOW);
  assert.equal(none.rs.length, web.emits.length);
  assert.ok(none.rs.every((r) => r.result === "skipped" && /give --web-url/.test(r.detail)));
  // The real client is built, but a host without --web-proof gets no request and the mail domain is not near a proven host.
  const { rs } = await runSrc(web, { "web-url": [URL_] }, WEB_NOW);
  const b = by(rs);
  assert.ok(rs.every((r) => r.result === "skipped"), JSON.stringify(rs.filter((r) => r.result !== "skipped")));
  assert.match(b.hsts.detail, /no --web-proof for app\.example\.ca, so nothing was sent to it/);
  assert.match(b.dmarc.detail, /no proven URL lies under example\.ca/);
  assert.match(b.privacy_notice_published.detail, /give --web-privacy-url/);
  // A malformed --web-proof reaches run (validate would refuse it) as no proof at all.
  const bad = await runSrc(web, { "web-url": [URL_], "web-proof": ["app.example.ca=short"] }, WEB_NOW, { web: fake() });
  assert.ok(bad.rs.every((r) => r.result === "skipped"));
});

test("web.run: --web-delay-ms is at least 200, --web-cert-min-days and --web-privacy-max-age-days are read", async () => {
  const f = fake();
  const { rs } = await runSrc(web, { "web-url": [URL_], "web-privacy-url": [PRIVACY], "web-proof": [`${HOST}=${TOKEN}`], "web-delay-ms": "50", "web-cert-min-days": "100", "web-privacy-max-age-days": "0" }, WEB_NOW, { web: f });
  assert.ok(f.sleeps.length > 0 && f.sleeps.every((ms) => ms === 200), JSON.stringify(f.sleeps));
  const b = by(rs);
  assert.equal(b.certificate_valid.result, "fail");
  assert.match(b.certificate_valid.detail, /issued by Let's Encrypt, verifies for app\.example\.ca; 84 day\(s\) left.*\(more than 100 required\)/);
  assert.equal(b.privacy_notice_dated.result, "fail");
  assert.match(b.privacy_notice_dated.detail, /at most 1 allowed/);
});

test("web proof: a failed TXT lookup and a well-known file without the token, or unreachable, say so", async () => {
  let f = fake({ txt: { [`_sagentix-collector.${HOST}`]: null }, http: { [`https://${HOST}/.well-known/sagentix-collector.txt`]: { status: 200, body: "sagentix-collector-verification=wrong\n" } } });
  let b = by(await runWeb(wopts(), f, WEB_NOW));
  assert.equal(b.csp.result, "skipped");
  assert.match(b.csp.detail, /TXT lookup failed; \/\.well-known\/sagentix-collector\.txt answered 200 without the token/);
  assert.equal(f.tlsCalls.length, 0);
  f = fake({ txt: { [`_sagentix-collector.${HOST}`]: [] }, http: { [`https://${HOST}/.well-known/sagentix-collector.txt`]: timeoutErr() } });
  b = by(await runWeb(wopts(), f, WEB_NOW));
  assert.match(b.privacy_notice_topics.detail, /TXT has no matching record; \/\.well-known\/sagentix-collector\.txt timeout\)/);
});

test("web TLS: no handshake, a legacy handshake with no protocol, a probe lost to the network and an old default all judged", async () => {
  let b = by(await runWeb(wopts(), fake({ tls: { modern: { ok: false, error: "ECONNRESET" } } }), WEB_NOW));
  assert.equal(b.tls_min_version.result, "skipped"); assert.match(b.tls_min_version.detail, /no TLS handshake with app\.example\.ca:443 \(ECONNRESET\)/);
  assert.equal(b.certificate_valid.result, "skipped");
  b = by(await runWeb(wopts(), fake({ tls: { legacy: { ok: true } } }), WEB_NOW));
  assert.equal(b.tls_min_version.result, "fail"); assert.match(b.tls_min_version.detail, /accepted TLS 1\.1 or older/);
  b = by(await runWeb(wopts(), fake({ tls: { legacy: { ok: false, error: "timeout" } } }), WEB_NOW));
  assert.equal(b.tls_min_version.result, "skipped"); assert.match(b.tls_min_version.detail, /could not tell .*\(timeout\); negotiated TLSv1\.3/);
  b = by(await runWeb(wopts(), fake({ tls: { legacy: { ok: false }, modern: { ok: true, protocol: "TLSv1.1", authorized: false, validTo: "Jan 10 12:00:00 2027 GMT" } } }), WEB_NOW));
  assert.equal(b.tls_min_version.result, "fail");
  assert.match(b.tls_min_version.detail, /refused \(handshake failed\); a default handshake negotiated TLSv1\.1/);
  assert.equal(b.certificate_valid.result, "fail");
  assert.equal(b.certificate_valid.detail, "the chain does not verify for app.example.ca: unknown reason");
  b = by(await runWeb(wopts(), fake({ tls: { modern: { ok: true, authorized: true } } }), WEB_NOW));
  assert.equal(b.tls_min_version.result, "fail"); assert.match(b.tls_min_version.detail, /negotiated an unknown version/);
  assert.equal(b.certificate_valid.result, "skipped"); assert.equal(b.certificate_valid.detail, "the certificate's end date did not parse");
});

test("web page: an unreadable http:// form, a bad Location, a redirecting page and an unreadable page", async () => {
  let b = by(await runWeb(wopts(), fake({ http: { [`http://${HOST}/`]: timeoutErr() } }), WEB_NOW));
  assert.equal(b.https_redirect.result, "skipped"); assert.match(b.https_redirect.detail, /could not be read \(timeout\)/);
  b = by(await runWeb(wopts(), fake({ http: { [`http://${HOST}/`]: new Error("socket hang up") } }), WEB_NOW));
  assert.match(b.https_redirect.detail, /could not be read \(socket hang up\)/);
  b = by(await runWeb(wopts(), fake({ http: { [`http://${HOST}/`]: { status: 301, headers: { location: "http://[bad" } } } }), WEB_NOW));
  assert.equal(b.https_redirect.result, "fail"); assert.match(b.https_redirect.detail, /answered 301 to http:\/\/\[bad; a redirect to https:\/\/app\.example\.ca is required/);

  b = by(await runWeb(wopts(), fake({ http: { [URL_]: { status: 302, headers: { location: "/login", "x-frame-options": "deny", "strict-transport-security": "max-age=63072000" } } } }), WEB_NOW));
  const note = /\(headers of the 302 answer; the redirect was not followed\)$/;
  for (const k of ["hsts", "csp", "content_type_options", "frame_protection", "referrer_policy", "no_version_banner"]) assert.match(b[k].detail, note, k);
  assert.equal(b.hsts.result, "pass");
  assert.equal(b.frame_protection.result, "pass"); assert.match(b.frame_protection.detail, /^X-Frame-Options DENY/);
  assert.equal(b.content_type_options.result, "fail"); assert.match(b.content_type_options.detail, /^no X-Content-Type-Options header/);
  assert.equal(b.consent_banner.result, "skipped"); assert.match(b.consent_banner.detail, /answered 302; the page itself is needed/);

  b = by(await runWeb(wopts(), fake({ http: { [URL_]: { status: 200, headers: { "content-security-policy": "frame-ancestors *" } } } }), WEB_NOW));
  assert.equal(b.frame_protection.result, "fail"); assert.match(b.frame_protection.detail, /neither CSP frame-ancestors nor X-Frame-Options/);

  b = by(await runWeb(wopts(), fake({ http: { [URL_]: new Error("ECONNRESET by peer") } }), WEB_NOW));
  for (const k of ["hsts", "csp", "content_type_options", "frame_protection", "referrer_policy", "no_version_banner", "consent_banner"]) {
    assert.equal(b[k].result, "skipped", k); assert.match(b[k].detail, /could not be read \(ECONNRESET by peer\)/);
  }
});

test("web privacy: an unreadable notice fails published, a challenge page skips all four, a future date fails, and no privacy URL skips them", async () => {
  let b = by(await runWeb(wopts(), fake({ http: { [PRIVACY]: timeoutErr() } }), WEB_NOW));
  assert.equal(b.privacy_notice_published.result, "fail"); assert.match(b.privacy_notice_published.detail, /could not be read \(timeout\); a reachable notice is required/);
  for (const k of ["privacy_notice_dated", "privacy_notice_topics", "privacy_request_channel"]) assert.equal(b[k].detail, "the notice could not be read");
  b = by(await runWeb(wopts(), fake({ http: { [PRIVACY]: { status: 403, headers: { "cf-mitigated": " Challenge " }, body: "Just a moment" } } }), WEB_NOW));
  for (const k of ["privacy_notice_published", "privacy_notice_dated", "privacy_notice_topics", "privacy_request_channel"]) {
    assert.equal(b[k].result, "skipped"); assert.match(b[k].detail, /Cloudflare challenge page, not the notice/);
  }
  const future = NOTICE.replace("March 4, 2026", "March 4, 2027");
  b = by(await runWeb(wopts(), fake({ http: { [PRIVACY]: { status: 200, headers: { "content-type": "text/html" }, body: future } } }), WEB_NOW));
  assert.equal(b.privacy_notice_dated.result, "fail"); assert.match(b.privacy_notice_dated.detail, /2027-03-04: in the future/);
  const { privacyUrls: _drop, ...noPrivacy } = wopts();
  b = by(await runWeb(noPrivacy, fake(), WEB_NOW));
  assert.equal(b.privacy_notice_published.result, "skipped");
  assert.equal(b.privacy_notice_published.resource, "web privacy notice");
  assert.equal(b.hsts.result, "pass");
});

test("web domain: DNS over HTTPS refused, erroring or unreachable, and failed or doubled TXT, DMARC and CAA lookups", async () => {
  let b = by(await runWeb(wopts(), fake({ http: { [DS]: { status: 500 } } }), WEB_NOW));
  assert.equal(b.dnssec.result, "skipped"); assert.equal(b.dnssec.detail, "DNS over HTTPS answered 500");
  b = by(await runWeb(wopts(), fake({ http: { [DS]: { status: 200, body: JSON.stringify({ Status: 2 }) } } }), WEB_NOW));
  assert.equal(b.dnssec.detail, "DNS over HTTPS answered status 2");
  b = by(await runWeb(wopts(), fake({ http: { [DS]: timeoutErr() } }), WEB_NOW));
  assert.equal(b.dnssec.result, "skipped"); assert.equal(b.dnssec.detail, "DNS over HTTPS not reachable (TimeoutError)");

  b = by(await runWeb(wopts(), fake({ txt: { "example.ca": null, "_dmarc.example.ca": null } }), WEB_NOW));
  assert.equal(b.spf.result, "skipped"); assert.equal(b.spf.detail, "the TXT lookup for example.ca failed");
  assert.equal(b.dmarc.result, "skipped"); assert.equal(b.dmarc.detail, "a DMARC lookup failed");

  const two = fake({ txt: { "_dmarc.example.ca": ["v=DMARC1; p=reject", "v=DMARC1; p=none"] } });
  two.dns.caa = async () => null;
  const rs = await runWeb(wopts(), two, WEB_NOW);
  assert.equal(rs.filter((r) => r.check === "web.dmarc").length, 1, "one dmarc result, not a skip beside the fail");
  b = by(rs);
  assert.equal(b.dmarc.result, "fail"); assert.equal(b.dmarc.detail, "2 DMARC records at _dmarc.example.ca; there must be one");
  assert.equal(b.caa.result, "skipped"); assert.equal(b.caa.detail, "the CAA lookup for example.ca failed");
});

// ── vulnscan ─────────────────────────────────────────────────────────────────────────────────────

const VNOW = new Date("2026-11-07T12:00:00Z");
const vAgo = (d: number) => new Date(VNOW.getTime() - d * 86_400_000);
const vrun = (opts: Record<string, OptionValue>) => runSrc(vulnscan, opts, VNOW).then((x) => x.rs);
const of = (rs: Result[], c: string) => only(rs, `vulnscan.${c}`);
const NESSUS = (hosts: string) => `<?xml version="1.0" ?><NessusClientData_v2><Report name="r">${hosts}</Report></NessusClientData_v2>`;

test("vulnscan XML reader: an unclosed tag, a look-alike attribute and an unterminated value read as nothing", () => {
  assert.deepEqual(elements(`<HOST id="1"`, "HOST"), []);
  assert.deepEqual(elements(`<HOST>open but never closed`, "HOST"), []);
  assert.equal(attr(` xname="a"`, "name"), undefined);
  assert.equal(attr(` name="a`, "name"), undefined);
  assert.equal(attr(` a="1" name="R&amp;D"`, "name"), "R&D");
});

test("vulnscan nessus: HOST_END without a timestamp, the Credentialed_Scan tag, a nameless tag and a scan-info line without the answer", async () => {
  const hosts = [
    `<ReportHost name="10.0.0.1"><HostProperties><tag name="HOST_END">${vAgo(2).toUTCString()}</tag><tag name="Credentialed_Scan">true</tag><tag>nameless</tag><tag name="netbios-name">WEB1</tag></HostProperties></ReportHost>`,
    `<ReportHost name="10.0.0.2"><HostProperties><tag name="HOST_END">${vAgo(2).toUTCString()}</tag><tag name="Credentialed_Scan">false</tag></HostProperties></ReportHost>`,
    `<ReportHost name="10.0.0.3"><HostProperties><tag name="HOST_END_TIMESTAMP">0</tag><tag name="HOST_END">not a date</tag></HostProperties><ReportItem pluginID="19506" severity="0"><plugin_output>Nessus version : 10.9.0</plugin_output></ReportItem></ReportHost>`,
  ].join("");
  const rs = await vrun({ "vulnscan-report": write("﻿" + NESSUS(hosts), `n${n++}.nessus`), "vulnscan-inventory": write("web1\n10.0.0.2\n10.0.0.3\n", `i${n++}.txt`) });
  const cov = of(rs, "authenticated_coverage");
  assert.equal(cov.result, "fail");
  assert.match(cov.detail, /1 of 3 inventory asset\(s\) \(33\.3%\) scanned with working credentials; 0 not in any scan, 1 scanned without credentials, 1 with no credential record/);
  const age = of(rs, "scan_recent");
  assert.equal(age.result, "fail");
  assert.match(age.detail, /1 not scanned in the last 30 day\(s\) \(10\.0\.0\.3\); oldest scan 2026-11-05/);
  assert.match(of(rs, "findings_within_sla").detail, /a \.nessus file is one scan/);
});

test("vulnscan report digest: the bytes read, BOM included, are announced on the recorder's channel with their SHA-256", async () => {
  const body = Buffer.from("﻿" + NESSUS(`<ReportHost name="10.9.9.9"><HostProperties><tag name="HOST_END_TIMESTAMP">${Math.floor(vAgo(1).getTime() / 1000)}</tag></HostProperties></ReportHost>`), "utf8");
  const p = write(body, `digest${n++}.nessus`);
  let rs: Result[] = [];
  const seen = await digests(async () => { rs = await vrun({ "vulnscan-report": p }); });
  const mine = seen.filter((d) => p.endsWith(d.file));
  assert.equal(mine.length, 1, JSON.stringify(seen));
  assert.deepEqual(mine[0], { file: p.split("/").pop(), sha256: sha(body), bytes: body.byteLength });
  assert.equal(of(rs, "scan_recent").result, "pass");
  assert.ok(!JSON.stringify(seen).includes(dir), "only the base name is announced, never the local path");
});

test("vulnscan tenable vulnerability export: a {vulnerabilities} wrapper, records with no asset key or plugin, and a credential answer that improves", async () => {
  const rec = (o: Record<string, unknown>) => ({ asset: { uuid: "u-1", hostname: "app1", ipv4s: ["10.1.0.1"] }, severity: "info", state: "OPEN", ...o });
  const body = JSON.stringify({ vulnerabilities: [
    rec({ plugin: { id: 19506 }, output: "Credentialed checks : no", last_found: vAgo(9).toISOString() }),
    rec({ plugin: { id: 19506 }, output: "Credentialed checks : yes", last_found: vAgo(3).toISOString() }),
    rec({ plugin: { id: 19506 }, output: "no answer here", last_found: vAgo(20).toISOString() }),
    rec({ plugin: "not an object", severity: "HIGH", state: "reopened", first_found: vAgo(45).toISOString() }),
    rec({ plugin: { id: 22 }, severity: "low", state: "OPEN" }),          // no first_found: not counted
    rec({ plugin: { id: 23 }, severity: "medium", state: "FIXED", first_found: vAgo(400).toISOString() }),
    { asset: {}, plugin: { id: 1 }, severity: "critical", state: "OPEN", first_found: vAgo(400).toISOString() },   // no key: dropped
    { severity: "critical", plugin: { id: 2 } },                          // no asset object: no key, dropped
  ] });
  const rs = await vrun({ "vulnscan-report": write(body), "vulnscan-inventory": write(JSON.stringify(["10.1.0.1"]), `inv${n++}.json`) });
  assert.equal(of(rs, "authenticated_coverage").result, "pass", of(rs, "authenticated_coverage").detail);
  assert.match(of(rs, "scan_recent").detail, /0 not scanned in the last 30 day\(s\); oldest scan 2026-11-04/);
  const sla = of(rs, "findings_within_sla");
  assert.equal(sla.result, "fail");
  assert.match(sla.detail, /^1 open finding\(s\) by severity: high 1; past the window .*: high 1 \(plugin \?\)/);
});

test("vulnscan tenable asset export: a record named only by fqdn, one with no name, one with only an authenticated date, and repeats merged", async () => {
  const body = JSON.stringify([
    { fqdn: "db1.corp.example", last_scan_time: vAgo(40).toISOString(), last_authenticated_scan_date: vAgo(40).toISOString() },
    { fqdn: "db1.corp.example", last_scan_time: vAgo(5).toISOString(), last_authenticated_scan_date: vAgo(5).toISOString() },
    { fqdn: "db1.corp.example", last_scan_time: vAgo(10).toISOString() },
    { last_scan_time: vAgo(1).toISOString() },
    { id: "u-cache", hostname: "cache1", last_authenticated_scan_date: vAgo(2).toISOString() },
  ]);
  const rs = await vrun({ "vulnscan-report": write(body), "vulnscan-inventory": write("db1\ncache1\n", `inv${n++}.txt`) });
  const cov = of(rs, "authenticated_coverage");
  assert.equal(cov.result, "fail");
  // db1's third record has a scan time but no credentialed date: the last record read decides it.
  assert.match(cov.detail, /1 of 2 inventory asset\(s\) \(50%\).*1 scanned without credentials.*\(db1\)/);
  const age = of(rs, "scan_recent");
  assert.equal(age.result, "fail");
  assert.match(age.detail, /1 not scanned in the last 30 day\(s\) \(cache1\); oldest scan 2026-11-02/);
});

test("vulnscan qualys: LAST_SCAN_DATETIME when no VM scan date, NETBIOS names, and detections missing TYPE, SEVERITY, STATUS or QID", async () => {
  const det = (inner: string) => `<DETECTION>${inner}</DETECTION>`;
  const x = `<?xml version="1.0"?><HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>
<HOST><NETBIOS>FILESRV</NETBIOS><LAST_SCAN_DATETIME>${vAgo(3).toISOString()}</LAST_SCAN_DATETIME><DETECTION_LIST>
${det(`<QID>1</QID><SEVERITY>5</SEVERITY><STATUS>Active</STATUS><FIRST_FOUND_DATETIME>${vAgo(100).toISOString()}</FIRST_FOUND_DATETIME>`)}
${det(`<TYPE>Confirmed</TYPE><QID>2</QID><STATUS>Active</STATUS><FIRST_FOUND_DATETIME>${vAgo(100).toISOString()}</FIRST_FOUND_DATETIME>`)}
${det(`<TYPE>Confirmed</TYPE><SEVERITY>1</SEVERITY><FIRST_FOUND_DATETIME>${vAgo(200).toISOString()}</FIRST_FOUND_DATETIME>`)}
${det(`<TYPE>Confirmed</TYPE><QID>4</QID><SEVERITY>3</SEVERITY><STATUS>New</STATUS><FIRST_FOUND_DATETIME>not a date</FIRST_FOUND_DATETIME>`)}
</DETECTION_LIST></HOST>
<HOST><LAST_VM_SCANNED_DATE>${vAgo(1).toISOString()}</LAST_VM_SCANNED_DATE><DETECTION_LIST>${det(`<TYPE>Confirmed</TYPE><QID>5</QID><SEVERITY>4</SEVERITY><STATUS>Active</STATUS><FIRST_FOUND_DATETIME>${vAgo(2).toISOString()}</FIRST_FOUND_DATETIME>`)}</DETECTION_LIST></HOST>
</HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>`;
  const rs = await vrun({ "vulnscan-report": write(x, `q${n++}.xml`), "vulnscan-inventory": write("filesrv\n", `inv${n++}.txt`) });
  const cov = of(rs, "authenticated_coverage");
  assert.equal(cov.result, "fail");
  assert.match(cov.detail, /1 with no credential record .*\(filesrv\)/);
  assert.equal(of(rs, "scan_recent").result, "pass");
  const sla = of(rs, "findings_within_sla");
  assert.equal(sla.result, "fail");
  // Only the confirmed, dated detections with a severity count: QID ? (low, 200 days) is late; QID 5 (high, 2 days) is not.
  assert.match(sla.detail, /^2 open finding\(s\) by severity: high 1, low 1; past the window .*: low 1 \(QID \?\)/);
});

test("vulnscan readScan: invalid JSON, a JSON object or array that is no Tenable export, a directory and a missing file", () => {
  assert.match((readScan(write("{nope")) as { error: string }).error, /is not valid JSON/);
  assert.match((readScan(write(JSON.stringify({ items: [] }))) as { error: string }).error, /is not a Tenable vulnerability or asset export/);
  assert.match((readScan(write(JSON.stringify([{ asset: { uuid: "x" } }, 3]))) as { error: string }).error, /is not a Tenable/);
  const d = join(dir, `dir${n++}.nessus`); mkdirSync(d);
  assert.match((readScan(d) as { error: string }).error, /is not a file$/);
  assert.match((readScan(join(dir, "absent.nessus")) as { error: string }).error, /not readable \(ENOENT\)/);
});

test("vulnscan inventory: invalid JSON, objects without a known column, quoted CSV, comments and an empty file", async () => {
  assert.match((readInventory(write("[nope", `inv${n++}.json`)) as { error: string }).error, /is not valid JSON/);
  assert.deepEqual(readInventory(write(JSON.stringify([{ owner: "ops" }, 7, { hostname: " Web1 " }, "web1"]), `inv${n++}.json`)), ["web1"]);
  assert.deepEqual(readInventory(write(`# exported\n"owner","IP Address"\nops,"10.0.0.5"\nops\n`, `inv${n++}.csv`)), ["10.0.0.5"]);
  assert.deepEqual(readInventory(write("", `inv${n++}.txt`)), []);
  const report = write(NESSUS(`<ReportHost name="10.0.0.5"><HostProperties><tag name="HOST_END_TIMESTAMP">${Math.floor(vAgo(1).getTime() / 1000)}</tag></HostProperties></ReportHost>`), `n${n++}.nessus`);
  const rs = await vrun({ "vulnscan-report": report, "vulnscan-inventory": write("\n", `inv${n++}.txt`) });
  assert.equal(of(rs, "authenticated_coverage").result, "skipped");
  assert.equal(of(rs, "authenticated_coverage").detail, "the inventory file lists no asset");
  assert.match(of(rs, "scan_recent").detail, /^1 scanned host\(s\) \(no inventory given\); 0 not scanned/);
  const badInv = await vrun({ "vulnscan-report": report, "vulnscan-inventory": write("[nope", `inv${n++}.json`) });
  assert.ok(badInv.length === 3 && badInv.every((r) => r.result === "skipped" && /is not valid JSON/.test(r.detail) && r.resource.startsWith("vulnscan inventory ")));
});

test("vulnscan judging: no host and no inventory, hosts seen twice with no time, and a bad --vulnscan-sla falling back to the defaults", async () => {
  const empty = `<?xml version="1.0"?><HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>`;
  let rs = await vrun({ "vulnscan-report": write(empty, `q${n++}.xml`), "vulnscan-sla": "high=0" });
  assert.equal(of(rs, "scan_recent").result, "skipped");
  assert.match(of(rs, "scan_recent").detail, /0 scanned host\(s\); nothing to judge/);
  assert.match(of(rs, "findings_within_sla").detail, /^0 open finding\(s\) by severity: none; past the window \(critical 30 d, high 30 d, medium 90 d, low 180 d\): none/);
  assert.equal(of(rs, "findings_within_sla").result, "pass");

  const h = (name: string, extra = "") => `<ReportHost name="${name}"><HostProperties>${extra}</HostProperties></ReportHost>`;
  const a = write(NESSUS(h("x.corp.example") + h("y.corp.example")), `n${n++}.nessus`);
  const b = write(NESSUS(h("x.corp.example", `<tag name="Credentialed_Scan">false</tag>`) + h("y.corp.example")), `n${n++}.nessus`);
  rs = await vrun({ "vulnscan-report": [a, b], "vulnscan-inventory": write("x\ny\n", `inv${n++}.txt`) });
  assert.match(of(rs, "authenticated_coverage").detail, /0 of 2 .*1 scanned without credentials, 1 with no credential record \(plugin 19506 or LAST_VM_AUTH_SCANNED_DATE\) \(x, y\)/);
  const age = of(rs, "scan_recent");
  assert.equal(age.result, "fail");
  assert.match(age.detail, /2 not scanned in the last 30 day\(s\) \(x, y\)$/);   // no scan time anywhere: no "oldest scan"

  assert.equal(vulnscan.validate!({ "vulnscan-sla": "critical=15,high=30" }), undefined);
  assert.match(parseSla("high") as string, /severity=days pairs/);
  assert.match(parseSla("high=0") as string, /got "high=0"/);
  assert.deepEqual(parseSla(7), { critical: 30, high: 30, medium: 90, low: 180 });
  assert.equal(vulnscan.describe!({ "vulnscan-report": ["/a/b/scan.nessus"], "vulnscan-inventory": "/x/assets.csv" }), "scanner results scan.nessus against assets.csv");
  assert.equal(vulnscan.describe!({}), "scanner results (none given)");
});

// ── stig ─────────────────────────────────────────────────────────────────────────────────────────

const SNOW = new Date("2026-10-15T12:00:00Z");
const catDir = mkdtempSync(join(dir, "catalog-"));
writeFileSync(join(catDir, "stig.json"), JSON.stringify({ source: "stig", checks: [{ id: "stig.rhel9.v-100001" }, { id: "stig.rhel9.v-100002" }, { id: "stig.rhel8.v-200001" }] }));
const KNOWN = new Set(["stig.rhel9.v-100001", "stig.rhel9.v-100002", "stig.rhel8.v-200001"]);
const sctl = (id: string, statuses: (string | undefined)[], extra: Record<string, unknown> = {}) =>
  ({ id, tags: { gid: id.replace(/^S/, ""), severity: "high" }, results: statuses.map((s) => (s === undefined ? {} : { status: s, start_time: new Date(SNOW.getTime() - 86_400_000).toISOString() })), ...extra });

test("stig controlOutcome: waived, not applicable, errored, all skipped, and results without a status", () => {
  assert.deepEqual(controlOutcome({ results: [{ status: "passed" }], waiver_data: { skipped_due_to_waiver: true } }).result, "skipped");
  assert.match(controlOutcome({ results: [], waiver_data: { run: false } }).detail, /^waived in the customer's waiver file; 0 test\(s\)/);
  assert.match(controlOutcome({ status: "not_reviewed", results: [{ status: "passed" }] }).detail, /^InSpec marked it not reviewed/);
  const err = controlOutcome({ tags: "none", results: [{ status: "error" }, { status: "passed" }] });
  assert.equal(err.result, "skipped");
  assert.match(err.detail, /could not run on the host.*2 test\(s\): 1 passed, 0 failed, 0 skipped, 1 errored; severity unknown$/);
  const sk = controlOutcome({ results: [{ status: "skipped" }, {}, { status: "weird" }] });
  assert.equal(sk.result, "skipped");
  assert.match(sk.detail, /InSpec skipped every test.*1 test\(s\): 0 passed, 0 failed, 1 skipped/);
});

test("stig parseInspec and helpers: a nameless profile, an SV- id with no tags, a control with no id, a version note and labels", () => {
  const doc = { profiles: [
    { controls: [sctl("SV-1", ["passed"])] },
    { name: STIG_PROFILES.rhel9.name, version: "2.6.0", controls: [
      { id: "SV-100001r1_rule", results: [{ status: "failed" }] },
      { results: [{ status: "passed" }] },
      sctl("SV-100002", ["passed"]), sctl("SV-100002", ["failed"]),
    ] },
  ] };
  const { results, summary } = parseInspec(doc, "r", KNOWN);
  assert.deepEqual(summary.droppedProfiles, ["?"]);
  assert.deepEqual(summary.versionNotes, [`${STIG_PROFILES.rhel9.name} 2.6.0 (catalogue built from ${STIG_PROFILES.rhel9.version})`]);
  assert.deepEqual(results.map((r) => [r.check, r.result]), [["stig.rhel9.v-100001", "fail"], ["stig.rhel9.v-100002", "pass"]]);
  assert.equal(summary.dropped, 3);   // the nameless profile's control, the id-less control and the repeat
  assert.equal(reportTime({ profiles: [{ controls: [{ results: [{ status: "passed" }, { start_time: "nope" }] }] }] }), undefined);
  assert.equal(resourceFor(undefined, "ops@corp.example"), "stig profile host [email]");
  assert.deepEqual(parseTarget("ssh://host.corp.example/extra"), { uri: "ssh://host.corp.example/extra", label: "host.corp.example" });
  assert.throws(() => parseTarget("ssh://user@"), /is not a host name or address/);
});

test("stig --cinc-report: an unreadable catalogue drops everything; a missing, non-object or undated report", async () => {
  const fresh = { platform: { name: "redhat", release: "9.6" }, profiles: [{ name: STIG_PROFILES.rhel9.name, version: STIG_PROFILES.rhel9.version, controls: [sctl("SV-100001", ["passed"])] }] };
  let r = await runSrc(stig, { "cinc-report": write(JSON.stringify(fresh)), catalog: join(dir, "no-such-catalog") }, SNOW);
  assert.equal(r.rs.length, 0);
  assert.match(r.warns.join("\n"), /1 controls; 0 results; 1 dropped/);

  await assert.rejects(runSrc(stig, { "cinc-report": join(dir, "gone.json"), catalog: catDir }, SNOW), /--cinc-report: gone\.json not readable \(ENOENT\)/);
  await assert.rejects(runSrc(stig, { "cinc-report": write("[1,2]"), catalog: catDir }, SNOW), /is not an InSpec JSON report/);

  // No platform and no test start time: the label falls back to the file name, and the file's own time is judged.
  const undated = { profiles: [{ name: "acme-overlay", controls: [{ id: "SV-100001", tags: { gid: "V-100001" }, results: [{ status: "passed" }] }] }] };
  const old = write(JSON.stringify(undated), `undated${n++}.json`, 45, SNOW);
  r = await runSrc(stig, { "cinc-report": old, catalog: catDir, "stig-profile": "rhel9" }, SNOW);
  const one = only(r.rs, "stig.rhel9.v-100001");
  assert.equal(one.result, "skipped");
  assert.match(one.detail, /^the report file \(no test start time; file time used\) is from .*45 days old/);
  assert.match(one.resource, /^stig rhel9 host unknown target undated/);
  // Without --stig-profile the overlay is not a pinned profile: dropped and named in the warning.
  r = await runSrc(stig, { "cinc-report": write(JSON.stringify(undated), `undated${n++}.json`, 1, SNOW), catalog: catDir }, SNOW);
  assert.equal(r.rs.length, 0);
  assert.match(r.warns.join("\n"), /profiles that are not a pinned STIG profile: acme-overlay \(pass --stig-profile to map one\)/);
  const versioned = { ...fresh, profiles: [{ ...fresh.profiles[0], version: "2.0.0" }] };
  r = await runSrc(stig, { "cinc-report": write(JSON.stringify(versioned)), catalog: catDir }, SNOW);
  assert.equal(only(r.rs, "stig.rhel9.v-100001").result, "pass");
  assert.match(r.warns.join("\n"), /version differs: redhat-enterprise-linux-9-stig-baseline 2\.0\.0/);
});

test("stig scan: no bundled profile in the default folder, and a cinc-auditor that cannot start, both stop the run", async () => {
  // No --stig-profiles-dir and no injected spawner: the default folder is checked first, so nothing is executed.
  await assert.rejects(runSrc(stig, { "stig-target": "local://", "stig-profile": "rhel9", catalog: catDir }, SNOW),
    /the STIG profile \/opt\/sagentix\/stig\/rhel9\.tar\.gz is not there/);
  const profiles = mkdtempSync(join(dir, "profiles-"));
  writeFileSync(join(profiles, "rhel9.tar.gz"), "archive");
  const missing: CincSpawner = async () => { throw Object.assign(new Error("spawn cinc-auditor ENOENT"), { code: "ENOENT" }); };
  await assert.rejects(runSrc(stig, { "stig-target": "local://", "stig-profile": "rhel9", "stig-profiles-dir": profiles, catalog: catDir }, SNOW, { cinc: missing }),
    /cannot run cinc-auditor \(ENOENT\); install Cinc Auditor 7\.2\.1 or pass --cinc-bin/);
  const odd: CincSpawner = async () => { throw "plain string"; };
  await assert.rejects(runSrc(stig, { "stig-target": "local://", "stig-profile": "rhel9", "stig-profiles-dir": profiles, "cinc-bin": "/usr/bin/cinc", catalog: catDir }, SNOW, { cinc: odd }),
    /cannot run \/usr\/bin\/cinc \(plain string\)/);
});

test("stig scan digest: the report cinc-auditor wrote is announced with the SHA-256 of its bytes, then removed", async () => {
  const profiles = mkdtempSync(join(dir, "profiles-"));
  writeFileSync(join(profiles, "rhel9.tar.gz"), "archive");
  const body = JSON.stringify({ platform: { name: "redhat", release: "9.6", target_id: "abc" }, profiles: [{ name: STIG_PROFILES.rhel9.name, version: STIG_PROFILES.rhel9.version, controls: [sctl("SV-100002", ["failed"])] }] });
  let reportPath = "";
  const spawner: CincSpawner = async (_bin, args) => { reportPath = args[args.indexOf("--reporter") + 1].replace(/^json:/, ""); writeFileSync(reportPath, body); return { code: 101, stderr: "" }; };
  let rs: Result[] = [];
  const seen = await digests(async () => { ({ rs } = await runSrc(stig, { "stig-target": "local://", "stig-profile": "rhel9", "stig-profiles-dir": profiles, catalog: catDir }, SNOW, { cinc: spawner })); });
  assert.deepEqual(seen, [{ file: "report.json", sha256: sha(body), bytes: Buffer.byteLength(body) }]);
  assert.equal(only(rs, "stig.rhel9.v-100002").result, "fail");
  assert.equal(only(rs, "stig.rhel9.v-100002").resource, "stig rhel9 host local");
  await assert.rejects(import("node:fs").then((fs) => fs.promises.stat(reportPath)), /ENOENT/);
});

// ── grype ────────────────────────────────────────────────────────────────────────────────────────

const GNOW = new Date("2026-10-15T12:00:00Z");
const G = "grype.no_aged_fixable_critical_high";
const gdoc = (matches: unknown[], source?: unknown, ts: string | null = "2026-10-15T05:00:00Z") =>
  ({ matches, ...(source === undefined ? {} : { source }), descriptor: { name: "grype", ...(ts ? { timestamp: ts } : {}) } });
const grun = (opts: Record<string, OptionValue>) => runSrc(grype, opts, GNOW).then((x) => x.rs);

test("grype: the scanned target is named from a string, userInput, name or path, else ?", async () => {
  const cases: [unknown, string][] = [
    [{ type: "directory", target: "/Users/alice/work/app" }, "grype directory .../work/app"],
    [{ type: "image", target: { name: "registry.example/app:2" } }, "grype image registry.example/app:2"],
    [{ type: "file", target: { path: "sbom.json" } }, "grype file sbom.json"],
    [{ type: "image", target: {} }, "grype image ?"],
    [{ target: 42 }, "grype source ?"],
    [undefined, "grype source ?"],
  ];
  for (const [src, want] of cases) assert.equal(only(await grun({ "grype-report": write(JSON.stringify(gdoc([], src))) }), G).resource, want, JSON.stringify(src));
});

test("grype: no report, an unreadable one, another tool's JSON and an array are skipped; describe names the files", async () => {
  let rs = await grun({});
  assert.equal(only(rs, G).result, "skipped"); assert.match(only(rs, G).detail, /give --grype-report/);
  rs = await grun({ "grype-report": join(dir, "nope.json") });
  assert.match(only(rs, G).detail, /nope\.json not readable \(ENOENT\)/);
  rs = await grun({ "grype-report": write(JSON.stringify({ matches: [], descriptor: { name: "syft" } })) });
  assert.match(only(rs, G).detail, /is not a Grype JSON report/);
  rs = await grun({ "grype-report": write("[]") });
  assert.equal(only(rs, G).result, "skipped");
  assert.equal(grype.describe!({ "grype-report": ["/a/g1.json", "/b/g2.json"] }), "grype reports g1.json, g2.json");
  assert.equal(grype.describe!({}), "grype reports (none given)");
});

test("grype: with no descriptor.timestamp the file's own time is judged", async () => {
  const old = write(JSON.stringify(gdoc([], { type: "image", target: "app" }, null)), `g${n++}.json`, 40, GNOW);
  let r = only(await grun({ "grype-report": old }), G);
  assert.equal(r.result, "skipped");
  assert.match(r.detail, /^the report file \(no descriptor\.timestamp; file time used\) is from .*40 days old/);
  const fresh = write(JSON.stringify(gdoc([], { type: "image", target: "app" }, null)), `g${n++}.json`, 2, GNOW);
  r = only(await grun({ "grype-report": fresh, "grype-max-age-days": "abc" }), G);
  assert.equal(r.result, "pass");
});

test("grype: malformed matches count as Unknown, lowercase severities are read, and a fix without a usable date is aged", async () => {
  const day = (d: number) => new Date(GNOW.getTime() - d * 86_400_000).toISOString().slice(0, 10);
  const rs = await grun({ "grype-report": write(JSON.stringify(gdoc([
    "not a match",
    { vulnerability: "nope" },
    { vulnerability: { id: "CVE-A", severity: "critical", fix: "none" } },
    { vulnerability: { id: "CVE-B", severity: "HIGH", fix: { state: "fixed", available: [{ version: "1" }, "x"] } } },
    { vulnerability: { severity: "High", fix: { state: "fixed", available: [{ date: day(90) }, { date: day(10) }] } } },
    { vulnerability: { id: "CVE-C", severity: "Low", fix: { state: "fixed", available: [{ date: day(900) }] } } },
  ], { type: "image", target: "app" }))) });
  const r = only(rs, G);
  assert.equal(r.result, "fail");
  assert.match(r.detail, /^6 match\(es\) by severity: Critical 1, High 2, Low 1, Unknown 1; critical\/high with a fix: 1 fixed upstream more than 30 days ago, 1 with no fix date \(age unknown\), 0 within 30 days \(\?, CVE-B\); 1 critical\/high without a fix/);
});

// ── scuba ────────────────────────────────────────────────────────────────────────────────────────

const ScNOW = new Date("2026-10-15T12:00:00Z");
const GMAIL11 = "scubagoggles.gws.gmail.1.1v1", GMAIL21 = "scubagoggles.gws.gmail.2.1v1";
const srun = (opts: Record<string, OptionValue>) => runSrc(scubagoggles, opts, ScNOW);
const goggles = (results: unknown, meta: Record<string, unknown> | null = { Tool: "ScubaGoggles", ToolVersion: "0.5.0", TenantId: "T1", TimestampZulu: "2026-10-14T00:00:00Z" }) =>
  JSON.stringify({ ...(meta ? { MetaData: meta } : {}), ...(results === undefined ? {} : { Results: results }) });

test("scubagoggles: a folder with no results file, a results file that is not JSON, one with no MetaData and one with no Results", async () => {
  const empty = mkdtempSync(join(dir, "scuba-empty-"));
  let { rs } = await srun({ "scubagoggles-results": empty });
  assert.ok(rs.length === scubagoggles.emits.length && rs.every((r) => r.result === "skipped" && /no file named like/.test(r.detail)));
  ({ rs } = await srun({ "scubagoggles-results": write("{broken", `ScubaResults_${n++}.json`) }));
  assert.ok(rs.every((r) => r.result === "skipped" && /is not valid JSON/.test(r.detail)));
  const noMeta = write(goggles({ gmail: [] }, null), `ScubaResults_${n++}.json`);
  ({ rs } = await srun({ "scubagoggles-results": noMeta }));
  assert.ok(rs.every((r) => r.result === "skipped" && /the ScubaGoggles run carries no date/.test(r.detail)), rs[0].detail);
  assert.equal(rs[0].resource, `ScubaGoggles ${noMeta.split("/").pop()}`);
  ({ rs } = await srun({ "scubagoggles-results": write(goggles(undefined), `ScubaResults_${n++}.json`) }));
  assert.ok(rs.every((r) => r.result === "skipped" && /has no Results object; not a ScubaResults file/.test(r.detail) && r.resource === "gws tenant T1"));
});

test("scubagoggles: odd groups and rows, the worst of several rows, a missing Result or Criticality, and a file with no GWS policy", async () => {
  const warns: string[] = [];
  const results = { gmail: [
    7,
    { Controls: [
      { "Control ID": "GWS.GMAIL.1.1v1", Result: "N/A" },
      { "Control ID": "GWS.GMAIL.1.1v1", Result: "Pass", Criticality: "Should" },
      { "Control ID": "GWS.GMAIL.2.1v1" },
      { "Control ID": "GWS.GMAIL.2.1v1", Result: "No events found" },
      { "Control ID": "MS.AAD.1.1v1", Result: "Fail" },
      { Result: "Fail" },
      "row",
    ] },
  ] };
  const rs = await scubagoggles.run({ opts: { "scubagoggles-results": write(goggles(results), `ScubaResults_${n++}.json`) }, env: {}, clients: {}, now: ScNOW, warn: (w) => warns.push(w) });
  const g11 = only(rs, GMAIL11), g21 = only(rs, GMAIL21);
  assert.equal(g11.result, "pass");
  assert.equal(g11.detail, "ScubaGoggles 0.5.0 on 2026-10-14: GWS.GMAIL.1.1v1 result N/A / Pass (criticality Should); met");
  assert.equal(g21.result, "skipped");
  assert.equal(g21.detail, "ScubaGoggles 0.5.0 on 2026-10-14: GWS.GMAIL.2.1v1 result (no result) / No events found (criticality -); not judged by the tool");
  assert.ok(!rs.some((r) => /ms\.aad/.test(r.check)));
  assert.equal(warns.length, 0, warns.join(" | "));

  const none = await srun({ "scubagoggles-results": write(goggles({ aad: [{ Controls: [{ "Control ID": "MS.AAD.1.1v1", Result: "Pass" }] }] }), `ScubaResults_${n++}.json`) });
  assert.ok(none.rs.every((r) => r.result === "skipped" && /lists no GWS\.\* policy results/.test(r.detail)));
  assert.equal(scubagoggles.describe!({}), "ScubaGoggles results (none given)");
  assert.equal(scubagoggles.describe!({ "scubagoggles-results": "/x/ScubaResults_a.json" }), "ScubaGoggles results ScubaResults_a.json");
});
