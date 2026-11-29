// Fixtures for the macos source, shared by test/macos.test.ts and the end-to-end run (test/e2e.test.ts).
import { cccHistory, lockSeconds, macos, pendingUpdates, plistBool, runMacos, timeMachine, type MacExec, type Run } from "../../../src/sources/macos.ts";

export const NOW = new Date("2026-10-17T20:00:00Z");
export const ok = (stdout: string, stderr = ""): Run => ({ code: 0, stdout, stderr });
export const SU_NONE = "Software Update Tool\n\nFinding available software\nNo new software available.\n";
export const SU_SOME = `Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: Safari27.0TahoeAuto-27.0
\tTitle: Safari, Version: 27.0, Size: 249465KiB, Recommended: YES, 
* Label: macOS Tahoe 26.7.1-25G241
\tTitle: macOS Tahoe 26.7.1, Version: 26.7.1, Size: 2960823KiB, Recommended: YES, Action: restart, 
* Label: macOS 27.0.1-26A434
\tTitle: macOS 27.0.1, Version: 27.0.1, Size: 11713682KiB, Recommended: YES, Action: restart, 
`;
// Time Machine's plist and CCC's history, trimmed from this Mac (2026-10-18); names kept to show they are never sent.
export const tmPlist = (state: string, last: string) => `<?xml version="1.0"?><plist version="1.0"><dict><key>AutoBackup</key><integer>1</integer>
<key>Destinations</key><array><dict><key>AttemptDates</key><array><date>2026-10-17T21:42:04Z</date></array>
<key>LastKnownEncryptionState</key><string>${state}</string><key>LastKnownVolumeName</key><string>Anna TM</string>
<key>SnapshotDates</key><array><date>2026-02-12T03:07:21Z</date><date>${last}</date></array></dict></array>
<key>LastDestinationID</key><string>x</string><key>SnapshotDates</key><array><date>2024-09-20T17:03:10Z</date></array></dict></plist>`;
export const CCC = `"Clone to CCC-B","Macintosh HD","CCC-Anna-B","1792303982","13:02","111.46 GB","Success","59500"
"Clone to CCC-A","Macintosh HD","CCC-Anna-A","1792303200","","Zero KB","Failed","0"
"Clone to CCC-A","Macintosh HD","CCC-Anna-A","1791000000","13:00","90 GB","Success","1"
`;
export const DISK = (fv: boolean) => ok(`<?xml version="1.0"?><plist version="1.0"><dict><key>FileVault</key><${fv}/></dict></plist>`);
export const BZ = "/Library/Backblaze.bzpkg/bzdata";
export const plist = (keys: Record<string, boolean>) => `<?xml version="1.0"?><plist version="1.0"><dict>${Object.entries(keys).map(([k, v]) => `<key>${k}</key><${v}/>`).join("")}</dict></plist>`;

/** `pmset -g custom` on a laptop, as printed on macOS: one block per power source (display sleep in minutes). */
export const PMSET_CUSTOM = (battery: number, ac: number) =>
  `Battery Power:\n Sleep On Power Button 1\n lowpowermode         0\n standby              1\n displaysleep         ${battery}\n sleep                1\n` +
  `AC Power:\n Sleep On Power Button 1\n lowpowermode         0\n standby              1\n displaysleep         ${ac}\n sleep                1\n`;

/** A managed com.apple.systemuiserver payload (github.com/apple/device-management, mdm/profiles/com.apple.systemuiserver.yaml). */
export const MOUNT_CONTROLS = (ext: string[]) => `<?xml version="1.0"?><plist version="1.0"><dict><key>mount-controls</key><dict><key>harddisk-external</key><array>${ext.map((v) => `<string>${v}</string>`).join("")}</array></dict></dict></plist>`;

export function fake(over: Record<string, Run> = {}): { exec: MacExec; calls: string[] } {
  const calls: string[] = [];
  const base: Record<string, Run> = {
    "/usr/bin/sw_vers -productVersion": ok("26.6.2\n"),
    "/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice": ok('    "IOPlatformSerialNumber" = "JCF17L6NN4"\n    "IOPlatformUUID" = "x"\n'),
    "/usr/bin/fdesetup status": ok("FileVault is On.\n"),
    "/usr/sbin/softwareupdate --list": ok(SU_NONE),
    "/usr/bin/defaults export /Library/Preferences/com.apple.SoftwareUpdate -": ok(plist({ AutomaticDownload: true, CriticalUpdateInstall: true, ConfigDataInstall: true })),
    "/usr/sbin/spctl --status": ok("assessments enabled\n"),
    "/usr/bin/xprotect status --json": ok('{"xprotect_launch_scans":true,"xprotect_background_scans":true}'),
    "/usr/bin/xprotect version --json": ok('{"xprotect_bundle_version":"5367","xprotect_bundle_install_date":"2026-10-14T07:39:52Z"}'),
    "/usr/bin/csrutil status": ok("System Integrity Protection status: enabled.\n"),
    "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate": ok("Firewall is enabled. (State = 1)\n"),
    "/usr/sbin/sysadminctl -screenLock status": ok("", "2026-10-17 20:07:50.653 sysadminctl[6993:1] screenLock delay is 5 seconds\n"),
    "/usr/bin/pmset -g": ok(" sleep                1\n displaysleep         10\n"),
    "/usr/bin/pmset -g custom": ok(PMSET_CUSTOM(2, 10)),
    "/usr/bin/defaults -currentHost read com.apple.screensaver idleTime": ok("300\n"),
    "/usr/bin/defaults export /Library/Preferences/com.apple.loginwindow -": ok(plist({ GuestEnabled: false })),
    // `profiles status -type enrollment` as a non-root user on macOS 27.2.1 (run 2026-11-28 on an unmanaged Mac; "Yes" here).
    "/usr/bin/profiles status -type enrollment": ok("Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)\n"),
    "/usr/bin/defaults export /Library/Managed Preferences/com.apple.systemuiserver -": ok(MOUNT_CONTROLS(["deny", "eject"])),
    "/usr/bin/defaults export /Library/Preferences/com.apple.TimeMachine -": ok(tmPlist("Encrypted", "2026-10-16T23:16:25Z")),
    "/Applications/Carbon Copy Cloner.app/Contents/MacOS/ccc -h -c -d": ok(CCC),
    "/usr/sbin/diskutil info -plist /Volumes/CCC-Anna-B": DISK(true),
    "/usr/sbin/diskutil info -plist /Volumes/CCC-Anna-A": { code: 1, stdout: "", stderr: "Could not find disk" },
    [`/bin/cat ${BZ}/bzreports/bzstat_lastbackupcompleted.xml`]: ok('<contents>\n<lastbackupcompleted gmt_millis="1792345446100" localdatetime="20261018134406" />\n</contents>\n'),
  };
  const table = { ...base, ...over };
  return { calls, exec: async (cmd, args) => { const k = [cmd, ...args].join(" "); calls.push(k); return table[k] ?? { code: 127, stdout: "", stderr: "", missing: true }; } };
}