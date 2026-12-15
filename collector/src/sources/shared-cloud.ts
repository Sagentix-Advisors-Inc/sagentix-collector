// Helpers shared by the AWS, Azure, GCP, Jira and LMS sources: option lists, retry with backoff on
// throttling, a result builder, and a scrubber that keeps secret values out of every detail.

import type { OptionValue, Outcome, Population, Read, Result } from "../types.ts";
import { TRANSIENT_RETRIES, TRANSIENT_STATUS, announceRetry, optList, redact } from "./readonly_http.ts";

// One definition each, in readonly_http.ts (W4-05); re-exported so the cloud sources keep importing from here.
export { arr, isObj, optStr, str, type Obj } from "./readonly_http.ts";
export const j = (v: unknown): string => JSON.stringify(v);

/** A repeatable or comma-separated option as a list of non-empty strings. */
export const list = (v: OptionValue): string[] => optList(v);

export const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export interface HttpReply { status: number; headers: Record<string, string>; body: string }

export interface RetryOptions {
  /** Attempts in all, the first included (default 5). */
  attempts?: number;
  /** First backoff in ms, doubled each time (default 500). */
  baseMs?: number;
  /** Longest single wait in ms (default 20000). */
  maxMs?: number;
  sleep?: (ms: number) => Promise<void>;
  /** True when this reply means "slow down" (default: 429 or 503). */
  throttled?: (r: HttpReply) => boolean;
  /** Retries after a 502, 503, 504 or a network failure, within the attempts (default TRANSIENT_RETRIES). */
  transient?: number;
  /** The jitter's source of randomness (default Math.random); a computed backoff is spread, a Retry-After is not. */
  random?: () => number;
}

/** Retry-After as seconds or an HTTP date, in ms; undefined when absent or unreadable. */
export function retryAfterMs(headers: Record<string, string>, now = Date.now()): number | undefined {
  const v = headers["retry-after"] ?? headers["Retry-After"];
  if (!v) return undefined;
  if (/^\d+(\.\d+)?$/.test(v.trim())) return Number(v) * 1000;
  const t = Date.parse(v);
  return Number.isFinite(t) ? Math.max(0, t - now) : undefined;
}

/**
 * Calls `send` until it gives a reply that is not throttled, or the attempts run out (then the last
 * throttled reply is returned, and the caller turns it into "skipped"). A transient failure (502 or 504,
 * or a thrown network error or timeout) is tried again up to TRANSIENT_RETRIES times within the same
 * attempts. A thrown error is a reply with status 0.
 */
export async function withRetry(send: () => Promise<HttpReply>, o: RetryOptions = {}): Promise<HttpReply> {
  const attempts = o.attempts ?? 5, base = o.baseMs ?? 500, max = o.maxMs ?? 20_000;
  const sleep = o.sleep ?? realSleep;
  const throttled = o.throttled ?? ((r: HttpReply) => r.status === 429 || r.status === 503);
  const transientMax = o.transient ?? TRANSIENT_RETRIES, random = o.random ?? Math.random;
  let last: HttpReply = { status: 0, headers: {}, body: "" };
  let transient = 0;
  for (let i = 0; i < attempts; i++) {
    let thrown = false;
    try { last = await send(); } catch (e) { last = { status: 0, headers: {}, body: `request failed: ${String(e)}` }; thrown = true; }
    const again = throttled(last) || ((thrown || TRANSIENT_STATUS.has(last.status)) && transient++ < transientMax);
    if (!again) return last;
    if (i < attempts - 1) {
      // Retry-After is the server's own answer and is kept; a computed step gets equal jitter (see retryDelayMs).
      const step = Math.min(max, base * 2 ** i);
      const given = retryAfterMs(last.headers);
      const wait = given !== undefined ? Math.min(max, given) : Math.round(step / 2 + Math.min(Math.max(Number(random()) || 0, 0), 0.999999) * (step / 2));
      announceRetry(last.status, wait, i + 1);
      await sleep(wait);
    }
  }
  return last;
}

/** Collects results for one source; checks are named without the source prefix. */
export class Results<C extends string> {
  readonly results: Result[] = [];
  readonly prefix: string;
  constructor(prefix: string) { this.prefix = prefix; }
  add(check: C, resource: string, result: Outcome, detail: string, extra?: Read & { population?: Population }): void {
    this.results.push({ ...extra, check: `${this.prefix}.${check}`, resource: resource.slice(0, 300), result, detail: detail.slice(0, 1000) });
  }
  skip(check: C, resource: string, detail: string, extra?: Read & { population?: Population }): void { this.add(check, resource, "skipped", detail, extra); }
  skipAll(checks: readonly C[], resource: string, detail: string): void { for (const c of checks) this.skip(c, resource, detail); }
}

/** Every check skipped for one resource and reason (no credentials, scope unknown). */
export const allSkipped = (prefix: string, checks: readonly string[], resource: string, reason: string): Result[] =>
  checks.map((c) => ({ check: `${prefix}.${c}`, resource, result: "skipped" as const, detail: reason }));

/**
 * Replaces every occurrence of a secret (credential values read from the environment) in resources
 * and details with "[redacted]". Values shorter than 8 characters are ignored, so a short common
 * string never blanks out ordinary words.
 */
export function scrub(results: Result[], secrets: (string | undefined)[]): Result[] {
  return redact(results, secrets);   // one implementation: it also cleans format 3's apiError, expected and observed
}

/** Days between an ISO timestamp and now; undefined when it does not parse. */
export function ageDays(iso: string | undefined, now: Date): number | undefined {
  if (!iso) return undefined;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? (now.getTime() - t) / 86_400_000 : undefined;
}

/** Short reason for a refused or failed call, for a "skipped" detail. Never echoes request headers. */
export function httpWhy(r: HttpReply, message?: string): string {
  const hint = r.status === 401 || r.status === 403 ? " (the identity may lack the read permission for this call)" : "";
  const m = (message ?? "").replace(/\s+/g, " ").trim().slice(0, 300);
  return `HTTP ${r.status}${m ? `: ${m}` : ""}${hint}`;
}

/** Whether a port range (inclusive) contains any of the given ports. */
export const rangeHits = (from: number, to: number, ports: readonly number[]) => ports.filter((p) => p >= from && p <= to);
export const ADMIN_PORTS = [22, 3389] as const;
