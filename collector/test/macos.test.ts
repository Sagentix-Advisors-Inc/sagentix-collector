// The macOS source against a fake command runner whose outputs are copied from macOS 26.6.2 (25G83), 2026-10-17.
import { test } from "node:test";
import assert from "node:assert/strict";
import { cccHistory, lockSeconds, macos, pendingUpdates, plistBool, runMacos, timeMachine, type MacExec, type Run } from "../src/sources/macos.ts";
import { NOW, ok, SU_NONE, SU_SOME, tmPlist, CCC, DISK, BZ, plist, PMSET_CUSTOM, MOUNT_CONTROLS, fake } from "./fixtures/local/macos.ts";

const byCheck = (rs: Awaited<ReturnType<typeof runMacos>>) => Object.fromEntries(rs.map((r) => [r.check.replace("macos.", ""), r]));
const O = { lockSeconds: 900, xprotectDays: 14, backupDays: 7 };

test("a well-kept Mac passes every check, named by serial only", async () => {
  const rs = await runMacos(fake().exec, O, NOW);
  assert.equal(rs.length, macos.emits.length);
  for (const r of rs) {
    assert.equal(r.result, "pass", `${r.check}: ${r.detail}`);
    assert.equal(r.resource, "mac serial JCF17L6NN4 macOS 26.6.2");
  }
  assert.match(byCheck(rs).screen_lock.detail, /locks after 305 s/);   // screen saver at 300 s, then 5 s
});

test("each check fails on the setting it reads (outputs from a real Mac)", async () => {
  const rs = byCheck(await runMacos(fake({
    "/usr/bin/fdesetup status": ok("FileVault is Off.\n"),
    "/usr/sbin/softwareupdate --list": ok(SU_SOME),
    "/usr/bin/defaults export /Library/Preferences/com.apple.SoftwareUpdate -": ok(plist({ CriticalUpdateInstall: false })),
    "/usr/sbin/spctl --status": ok("assessments disabled\n"),
    "/usr/bin/xprotect version --json": ok('{"xprotect_bundle_version":"5300","xprotect_bundle_install_date":"2026-08-01T00:00:00Z"}'),
    "/usr/bin/csrutil status": ok("System Integrity Protection status: disabled.\n"),
    "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate": ok("Firewall is disabled. (State = 0)\n"),
    "/usr/sbin/sysadminctl -screenLock status": ok("", "x screenLock delay is 28800 seconds\n"),
    "/usr/bin/pmset -g custom": ok(PMSET_CUSTOM(30, 30)),
    "/usr/bin/defaults -currentHost read com.apple.screensaver idleTime": { code: 1, stdout: "", stderr: "does not exist" },
    "/usr/bin/defaults export /Library/Preferences/com.apple.loginwindow -": ok(plist({}).replace("</dict>", "<key>autoLoginUser</key><string>anna</string></dict>")),
    "/usr/bin/defaults export /Library/Preferences/com.apple.TimeMachine -": ok(tmPlist("NotEncrypted", "2026-09-01T00:00:00Z")),
    "/usr/bin/profiles status -type enrollment": ok("Enrolled via DEP: No\nMDM enrollment: No\n"),
  }).exec, O, new Date("2026-10-18T20:00:00Z")));
  for (const [c, r] of Object.entries(rs)) assert.equal(r.result, "fail", `${c}: ${r.detail}`);
  assert.equal(rs.os_updates_installed.detail, "2 update(s) waiting to install: Safari 27.0; macOS Tahoe 26.7.1; a newer macOS is offered, not judged: macOS 27.0.1");
  assert.match(rs.screen_lock.detail, /locks after 30600 s/);
  assert.match(rs.automatic_updates.detail, /CriticalUpdateInstall/);
  assert.ok(!JSON.stringify(rs).includes("anna"), "the auto-login user's name is never sent");
  assert.match(rs.backup_recent.detail, /^Time Machine 47 day\(s\) ago/);
  assert.match(rs.backup_encrypted.detail, /^1 of 1 Time Machine destination\(s\) not encrypted;/);
  assert.ok(!/Anna/.test(JSON.stringify(rs)), "volume names are never sent");
});

test("backups: an away rotation drive is not judged, an unencrypted connected one fails, no tool is skipped", async () => {
  const good = byCheck(await runMacos(fake().exec, O, NOW));
  assert.equal(good.backup_encrypted.detail, "Time Machine (1 destination(s)) encrypted; 1 Carbon Copy Cloner destination(s) encrypted; 1 not connected, not judged; Backblaze's private encryption key is not readable on the Mac, not judged");
  const plain = byCheck(await runMacos(fake({ "/usr/sbin/diskutil info -plist /Volumes/CCC-Anna-B": DISK(false) }).exec, O, NOW));
  assert.equal(plain.backup_encrypted.result, "fail");
  const none = byCheck(await runMacos(fake({
    "/usr/bin/defaults export /Library/Preferences/com.apple.TimeMachine -": { code: 1, stdout: "", stderr: "Domain does not exist" },
    "/Applications/Carbon Copy Cloner.app/Contents/MacOS/ccc -h -c -d": { code: 127, stdout: "", stderr: "", missing: true },
    [`/bin/cat ${BZ}/bzreports/bzstat_lastbackupcompleted.xml`]: { code: 1, stdout: "", stderr: "No such file or directory" },
  }).exec, O, NOW));
  assert.equal(none.backup_recent.result, "skipped");
  assert.equal(none.backup_encrypted.result, "skipped");
});

test("a newer macOS major alone is reported, not failed; unknown output is skipped, never passed", async () => {
  const only27 = SU_SOME.split("* Label: Safari")[0] + "* Label: macOS 27.0.1-26A434\n\tTitle: macOS 27.0.1, Version: 27.0.1, Recommended: YES,\n";
  const rs = byCheck(await runMacos(fake({
    "/usr/sbin/softwareupdate --list": ok(only27),
    "/usr/bin/fdesetup status": { code: 1, stdout: "", stderr: "error" },
    "/usr/bin/xprotect status --json": { code: 1, stdout: "Command needs to be ran as root", stderr: "" },
  }).exec, O, NOW));
  assert.equal(rs.os_updates_installed.result, "pass");
  assert.match(rs.os_updates_installed.detail, /not judged: macOS 27\.0\.1/);
  assert.equal(rs.disk_encryption.result, "skipped");
  assert.equal(rs.malware_protection.result, "skipped");
});

test("screen_lock judges every power source: a laptop on its charger fails when its battery display never sleeps", async () => {
  const noSaver = { "/usr/bin/defaults -currentHost read com.apple.screensaver idleTime": { code: 1, stdout: "", stderr: "does not exist" } };
  // Plain pmset -g on the charger shows only AC (10 min); the battery block says 0, never.
  const plugged = byCheck(await runMacos(fake({ ...noSaver, "/usr/bin/pmset -g custom": ok(PMSET_CUSTOM(0, 10)) }).exec, O, NOW)).screen_lock;
  assert.equal(plugged.result, "fail", plugged.detail);
  assert.match(plugged.detail, /never locks on Battery Power/);
  const longBattery = byCheck(await runMacos(fake({ ...noSaver, "/usr/bin/pmset -g custom": ok(PMSET_CUSTOM(20, 5)) }).exec, O, NOW)).screen_lock;
  assert.equal(longBattery.result, "fail");
  assert.match(longBattery.detail, /locks after 1205 s on Battery Power/);
  // A desktop has only an AC block; a pmset that prints no block falls back to plain -g.
  const desktop = byCheck(await runMacos(fake({ ...noSaver, "/usr/bin/pmset -g custom": ok("AC Power:\n displaysleep         10\n") }).exec, O, NOW)).screen_lock;
  assert.equal(desktop.result, "pass", desktop.detail);
  const fallback = byCheck(await runMacos(fake({ ...noSaver, "/usr/bin/pmset -g custom": { code: 1, stdout: "", stderr: "" } }).exec, O, NOW)).screen_lock;
  assert.equal(fallback.result, "pass", fallback.detail);
});

test("automatic_updates: AutomaticCheckEnabled false is not judged on macOS 27, which has no switch for it; it still fails on 26", async () => {
  const prefs = { "/usr/bin/defaults export /Library/Preferences/com.apple.SoftwareUpdate -": ok(plist({ AutomaticCheckEnabled: false, AutomaticDownload: true })) };
  const on27 = byCheck(await runMacos(fake({ ...prefs, "/usr/bin/sw_vers -productVersion": ok("27.0.1\n") }).exec, O, NOW)).automatic_updates;
  assert.equal(on27.result, "pass", on27.detail);
  assert.match(on27.detail, /AutomaticCheckEnabled not judged on macOS 27/);
  assert.equal(byCheck(await runMacos(fake(prefs).exec, O, NOW)).automatic_updates.result, "fail");
  const dl27 = byCheck(await runMacos(fake({ "/usr/bin/defaults export /Library/Preferences/com.apple.SoftwareUpdate -": ok(plist({ AutomaticDownload: false })), "/usr/bin/sw_vers -productVersion": ok("27.0.1\n") }).exec, O, NOW)).automatic_updates;
  assert.equal(dl27.result, "fail");
});

test("parsers", () => {
  assert.equal(plistBool(plist({ A: false }), "A"), false);
  assert.equal(plistBool(plist({}), "A"), undefined);
  assert.deepEqual(pendingUpdates(SU_NONE, "26.6.2"), { known: true, pending: [], upgrades: [] });
  assert.equal(pendingUpdates("garbage", "26.6.2").known, false);
  assert.equal(lockSeconds("screenLock is off", " displaysleep 10\n", undefined).total, null);
  assert.equal(lockSeconds("screenLock delay is immediate", " displaysleep 0\n", undefined).total, null);   // nothing starts on idle
  assert.equal(lockSeconds("screenLock delay is immediate", " displaysleep 2\n", "0").total, 120);
  const tm = timeMachine(tmPlist("Encrypted", "2026-10-16T23:16:25Z"));   // the nested AttemptDates array does not end the list
  assert.deepEqual(tm, [{ encrypted: true, last: new Date("2026-10-16T23:16:25Z") }]);
  assert.deepEqual(cccHistory(CCC).map((t) => [t.destination, t.last?.toISOString()]), [["CCC-Anna-B", "2026-10-18T06:13:02.000Z"], ["CCC-Anna-A", "2026-10-03T04:00:00.000Z"]]);
});

test("off macOS, every check is skipped", { skip: process.platform === "darwin" && "runs real commands on a Mac" }, async () => {
  const rs = await macos.run({ opts: {}, env: {}, clients: {}, now: NOW, warn: () => {} });
  assert.ok(rs.length === macos.emits.length && rs.every((r) => r.result === "skipped"));
});

test("empty or unexpected command output is skipped, never read as a pass (W4-05)", async () => {
  const rs = byCheck(await runMacos(fake({
    "/usr/bin/sw_vers -productVersion": ok("\n"),
    "/usr/bin/defaults export /Library/Preferences/com.apple.SoftwareUpdate -": ok(""),
    "/usr/bin/defaults export /Library/Preferences/com.apple.loginwindow -": ok(""),
  }).exec, O, NOW));
  assert.equal(rs.automatic_updates.result, "skipped");
  assert.match(rs.automatic_updates.detail, /no property list/);
  assert.equal(rs.auto_login_off.result, "skipped");
  assert.match(rs.auto_login_off.detail, /no property list/);
  assert.ok(!rs.disk_encryption.resource.includes("macOS"), "an empty sw_vers names no version");
  const failed = byCheck(await runMacos(fake({
    "/usr/bin/sw_vers -productVersion": ok("Version introuvable\n"),
    "/usr/bin/defaults export /Library/Preferences/com.apple.loginwindow -": { code: 1, stdout: "", stderr: "Domain does not exist" },
  }).exec, O, NOW));
  assert.equal(failed.auto_login_off.result, "skipped");
  assert.match(failed.auto_login_off.detail, /answered exit 1/);
  assert.equal(failed.disk_encryption.resource, "mac serial JCF17L6NN4");
});

test("removable media: managed but no visible restriction is skipped, never failed (a declaration needs root to read)", async () => {
  const quiet = byCheck(await runMacos(fake({ "/usr/bin/defaults export /Library/Managed Preferences/com.apple.systemuiserver -": { code: 1, stdout: "", stderr: "Domain does not exist" } }).exec, O, NOW));
  assert.equal(quiet.removable_media_restricted.result, "skipped");
  assert.match(quiet.removable_media_restricted.detail, /cannot be read without root/);
  const allowed = byCheck(await runMacos(fake({ "/usr/bin/defaults export /Library/Managed Preferences/com.apple.systemuiserver -": ok(MOUNT_CONTROLS(["authenticate"])) }).exec, O, NOW));
  assert.equal(allowed.removable_media_restricted.result, "skipped");
  const readOnly = byCheck(await runMacos(fake({ "/usr/bin/defaults export /Library/Managed Preferences/com.apple.systemuiserver -": ok(MOUNT_CONTROLS(["read-only"])) }).exec, O, NOW));
  assert.equal(readOnly.removable_media_restricted.result, "pass");
});

test("removable media: Microsoft Defender device control that denies all removable media (an allow-list excluded) passes; feature off does not", async () => {
  const dc = (disable: boolean, deny = true) => ({
    "/usr/bin/defaults export /Library/Managed Preferences/com.apple.systemuiserver -": { code: 1, stdout: "", stderr: "Domain does not exist" },
    "/usr/local/bin/mdatp device-control policy preferences list --output json": ok(JSON.stringify({ features: { removableMedia: { disable } }, global: { defaultEnforcement: "allow" } })),
    "/usr/local/bin/mdatp device-control policy groups list --output json": ok(JSON.stringify([{ id: "g1", query: { $type: "all", clauses: [{ $type: "primaryId", value: "removable_media_devices" }] } }, { id: "g2", query: { $type: "any", clauses: [{ $type: "serialNumber", value: "S1" }] } }])),
    "/usr/local/bin/mdatp device-control policy rules list --output json": ok(JSON.stringify([{ name: "r", includeGroups: ["g1"], excludeGroups: ["g2"], entries: [{ $type: "removableMedia", access: ["read", "write", "execute"], enforcement: { $type: deny ? "deny" : "auditDeny" } }] }])),
  });
  const on = byCheck(await runMacos(fake(dc(false)).exec, O, NOW));
  assert.equal(on.removable_media_restricted.result, "pass", on.removable_media_restricted.detail);
  assert.match(on.removable_media_restricted.detail, /1 rule\(s\) denying write.*1 excluded group/);
  assert.equal(byCheck(await runMacos(fake(dc(true)).exec, O, NOW)).removable_media_restricted.result, "skipped");
  assert.equal(byCheck(await runMacos(fake(dc(false, false)).exec, O, NOW)).removable_media_restricted.result, "skipped");
});

test("an old XProtect passes only when Microsoft Defender's definitions are up to date with real-time protection on (UAT-031)", async () => {
  const OLD = { "/usr/bin/xprotect version --json": ok('{"xprotect_bundle_version":"5377","xprotect_bundle_install_date":"2026-09-20T07:21:47Z"}') };
  const md = (status: string, rtp: string) => ({
    "/usr/local/bin/mdatp health --field definitions_status": ok(`"${status}"\n`),
    "/usr/local/bin/mdatp health --field definitions_updated_minutes_ago": ok("926\n"),
    "/usr/local/bin/mdatp health --field definitions_version": ok('"1.463.646.0"\n'),
    "/usr/local/bin/mdatp health --field real_time_protection_enabled": ok(`${rtp}\n`),
  });
  const covered = byCheck(await runMacos(fake({ ...OLD, ...md("up_to_date", "true") }).exec, O, NOW)).malware_definitions_current;
  assert.equal(covered.result, "pass");
  assert.match(covered.detail, /XProtect 5377 installed \d+ day\(s\) ago \(at most 14\); Microsoft Defender definitions up_to_date \(version 1\.463\.646\.0, updated 0 day\(s\) ago\), real-time protection on/);
  for (const [s, r] of [["updating", "true"], ["unavailable", "true"], ["up_to_date", "false"]] as const) {
    const res = byCheck(await runMacos(fake({ ...OLD, ...md(s, r) }).exec, O, NOW)).malware_definitions_current;
    assert.equal(res.result, "fail", `${s} / ${r}`);
  }
  // No Defender on the Mac: the age alone decides, as before.
  const none = byCheck(await runMacos(fake(OLD).exec, O, NOW)).malware_definitions_current;
  assert.equal(none.result, "fail");
  assert.doesNotMatch(none.detail, /Defender/);
});
