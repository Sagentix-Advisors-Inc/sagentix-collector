// The Windows release table os_supported judges a build by, kept apart from windows.ts so a refresh is a data change
// (W4-05) and a customer can point --windows-releases at a newer copy without waiting for a collector release.
//
// Source: "Windows 11 release information" (learn.microsoft.com/windows/release-health/windows11-release-information,
// updated 2026-10-13, read 2026-10-26), column "End of updates: Home, Pro, Pro Education, and Pro for Workstations".
// 24H2 (26100) and older already read "End of updates". Refresh this table when Microsoft adds a version.

import { readFileSync } from "node:fs";

export interface WindowsRelease { build: number; version: string; endOfUpdates: string }

/** The day the table above was read from Microsoft's page; a build past every row is newer than that page. */
export const WINDOWS_RELEASES_READ = "2026-10-26";

export const WINDOWS_HOME_PRO_UPDATES: WindowsRelease[] = [
  { build: 26200, version: "25H2", endOfUpdates: "2027-10-12" },
  { build: 26300, version: "26H2", endOfUpdates: "2028-10-10" },
  { build: 28000, version: "26H1", endOfUpdates: "2028-03-14" },
];

/**
 * A release table from a JSON file: an array of {build, version, endOfUpdates} (endOfUpdates YYYY-MM-DD), or an object
 * {read, releases: [...]}. Throws with the reason when the file is not that shape, so a typo never judges a fleet.
 */
export function loadWindowsReleases(path: string): { read: string; releases: WindowsRelease[] } {
  let doc: unknown;
  try { doc = JSON.parse(readFileSync(path, "utf8").replace(/^﻿/, "")); } catch (e) {
    throw new Error(`--windows-releases ${path}: ${(e as NodeJS.ErrnoException).code ?? "not valid JSON"}`);
  }
  const obj = typeof doc === "object" && doc !== null && !Array.isArray(doc) ? doc as Record<string, unknown> : undefined;
  const rows = Array.isArray(doc) ? doc : Array.isArray(obj?.releases) ? obj!.releases as unknown[] : undefined;
  const read = typeof obj?.read === "string" ? obj.read : "the date of that file";
  if (!rows?.length) throw new Error(`--windows-releases ${path}: no release rows (an array of {build, version, endOfUpdates})`);
  const releases = rows.map((r, i) => {
    const x = (typeof r === "object" && r !== null ? r : {}) as Record<string, unknown>;
    const build = Number(x.build), version = String(x.version ?? ""), end = String(x.endOfUpdates ?? "");
    if (!Number.isInteger(build) || build <= 0 || !version || !/^\d{4}-\d{2}-\d{2}$/.test(end)) {
      throw new Error(`--windows-releases ${path}: row ${i + 1} needs an integer build, a version and endOfUpdates as YYYY-MM-DD`);
    }
    return { build, version: version.slice(0, 20), endOfUpdates: end };
  });
  return { read, releases };
}
