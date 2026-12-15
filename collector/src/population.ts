// A list an auditor samples from (2026-12-14): the change tickets, incidents, access requests, maintenances, deployments
// or merged pull requests of a period, carried by the result of the check that judges the same records. One line per item:
// its id, then its type, dates and state. Never a title, a summary or a person's name, so a sampled line names the record
// and the auditor opens it in the system it came from. sos-app keeps the newest list per check and resource
// (src/evidence/collected-population.ts there, which refuses what breaks the limits below); an older sos-app ignores it.

import type { Population } from "./types.ts";

export const MAX_POPULATION_ITEMS = 5000;
export const MAX_POPULATION_LINE = 200;
/** sos-app refuses a list over 1.9 MB of JSON, and the whole push with it. */
export const MAX_POPULATION_BYTES = 1_800_000;
/** The longest period listed: ten years. */
export const MAX_POPULATION_DAYS = 3650;
export const populationDays = (asked: number, atLeast = 0) => Math.min(MAX_POPULATION_DAYS, Math.max(asked, atLeast));

const day = (d: Date) => d.toISOString().slice(0, 10);
/** An ISO time cut to its day; "" when there is none or it does not parse. */
export const dayOf = (v: unknown): string => {
  const t = typeof v === "string" ? Date.parse(v) : typeof v === "number" ? v : NaN;
  return Number.isFinite(t) ? day(new Date(t)) : "";
};

/** One item's line: the non-empty parts joined with " | ", control characters and pipes taken out. */
export const line = (...parts: (string | undefined | false)[]): string =>
  parts.filter((p): p is string => !!p && !!p.trim()).map((p) => p.replace(/[\u0000-\u001f\u007f|]+/g, " ").replace(/\s+/g, " ").trim()).join(" | ").slice(0, MAX_POPULATION_LINE).trim();

/** The population of a period. A list cut short, or with more items than one push may carry, says it is not complete. */
export function population(kind: Population["kind"], since: Date, now: Date, lines: string[], complete: boolean): Population {
  const unique = [...new Set(lines.filter(Boolean))], items: string[] = [];
  let bytes = 2;
  for (const x of unique) {
    bytes += Buffer.byteLength(JSON.stringify(x)) + 1;
    if (items.length >= MAX_POPULATION_ITEMS || bytes > MAX_POPULATION_BYTES) break;
    items.push(x);
  }
  return { kind, from: day(since), to: day(now), items, complete: complete && items.length === unique.length };
}
