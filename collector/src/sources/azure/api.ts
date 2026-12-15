// Read-only Azure Resource Manager client. Every call to ARM is a GET to https://management.azure.com;
// the only POST is the OAuth2 token request to login.microsoftonline.com. Tests pass a fake transport,
// so nothing in tests touches the network.
//
// Credentials, in order (the first one present wins):
//   AZURE_ACCESS_TOKEN                                  a bearer token for https://management.azure.com
//                                                       (e.g. `az account get-access-token --query accessToken -o tsv`)
//   AZURE_TENANT_ID + AZURE_CLIENT_ID + AZURE_FEDERATED_TOKEN_FILE   workload identity: the file holds an OIDC
//                                                       token (GitHub Actions, AKS), sent as client_assertion
//   AZURE_TENANT_ID + AZURE_CLIENT_ID + AZURE_CLIENT_SECRET          a service principal secret

import { readFileSync } from "node:fs";
import { isObj, str, withRetry, type HttpReply, type Obj } from "../shared-cloud.ts";

export const ARM = "https://management.azure.com";
export const LOGIN = "https://login.microsoftonline.com";
export const ARM_SCOPE = "https://management.azure.com/.default";
export const CREDENTIAL_ENVS = ["AZURE_ACCESS_TOKEN", "AZURE_CLIENT_SECRET"] as const;

export interface AzureTransport {
  /** GET a full ARM URL (api-version included). */
  get(url: string): Promise<HttpReply>;
  /** Backoff sleep; tests pass one that records the waits. */
  sleep?: (ms: number) => Promise<void>;
}

/** The API versions used, each checked against Microsoft's REST reference (learn.microsoft.com/rest/api). */
export const API = {
  subscriptions: "2022-12-01",
  pricings: "2024-01-01",
  secureScores: "2020-01-01",
  diagnosticSettings: "2021-05-01-preview",
  keyVaults: "2024-11-01",
  storage: "2023-05-01",
  sql: "2021-11-01",
  network: "2023-09-01",
  policy: "2022-06-01",
  disks: "2023-10-02",
  recoveryServices: "2023-04-01",
  backup: "2023-04-01",
  // Backup Jobs - List (learn.microsoft.com/rest/api/backup/backup-jobs/list, updated 2026-11-03, read 2026-11-07).
  backupJobs: "2026-11-01",
  // Workspaces (learn.microsoft.com/rest/api/loganalytics/workspaces, updated 2026-08-10, read 2026-11-07).
  workspaces: "2026-03-01",
  // Resources - List (learn.microsoft.com/rest/api/resources/resources/list, read 2026-10-26).
  resources: "2021-04-01",
  // Virtual Machines - List All and Instance View (learn.microsoft.com/rest/api/compute/virtual-machines/, read 2026-10-26).
  compute: "2026-04-01",
  // Host Pools - List (learn.microsoft.com/rest/api/desktopvirtualization/host-pools/list?view=rest-desktopvirtualization-2026-04-16,
  // read 2026-12-14): 2026-04-16 is the newest generally available version.
  desktopVirtualization: "2026-04-16",
} as const;

const headersOf = (res: Response): Record<string, string> => {
  const h: Record<string, string> = {};
  res.headers.forEach((v, k) => { h[k.toLowerCase()] = v; });
  return h;
};

export type TokenSource = () => Promise<string>;

/** A bearer token from the environment, or undefined when no credential is configured. */
export function tokenFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch): TokenSource | undefined {
  const direct = env.AZURE_ACCESS_TOKEN;
  if (direct) return async () => direct;
  const tenant = env.AZURE_TENANT_ID, client = env.AZURE_CLIENT_ID;
  if (!tenant || !client) return undefined;
  const fileVar = env.AZURE_FEDERATED_TOKEN_FILE, secret = env.AZURE_CLIENT_SECRET;
  if (!fileVar && !secret) return undefined;
  let cached: string | undefined;
  return async () => {
    if (cached) return cached;
    const form = new URLSearchParams({ grant_type: "client_credentials", client_id: client, scope: ARM_SCOPE });
    if (fileVar) {
      form.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
      form.set("client_assertion", readFileSync(fileVar, "utf8").trim());
    } else form.set("client_secret", secret!);
    const res = await fetchFn(`${LOGIN}/${encodeURIComponent(tenant)}/oauth2/v2.0/token`, {
      method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" }, body: form.toString(),
    });
    let body: unknown = null;
    try { body = await res.json(); } catch { body = null; }
    const tok = isObj(body) ? str(body.access_token) : undefined;
    if (!res.ok || !tok) {
      // error_description names the AADSTS code; it never carries the secret or the assertion.
      const why = isObj(body) ? String(body.error ?? "") : "";
      throw new Error(`Azure token request refused (HTTP ${res.status}${why ? ` ${why}` : ""})`);
    }
    cached = tok;
    return tok;
  };
}

/** The real transport: GET only, to management.azure.com only, with the bearer token. */
export function fetchAzure(token: TokenSource, fetchFn: typeof fetch = fetch): AzureTransport {
  return {
    async get(url: string) {
      if (!url.startsWith(`${ARM}/`)) return { status: 0, headers: {}, body: JSON.stringify({ error: { message: `refused a URL outside ${ARM}` } }) };
      let t: string;
      try { t = await token(); } catch (e) { return { status: 401, headers: {}, body: JSON.stringify({ error: { message: (e as Error).message } }) }; }
      const res = await fetchFn(url, { method: "GET", headers: { authorization: `Bearer ${t}`, accept: "application/json" } });
      return { status: res.status, headers: headersOf(res), body: await res.text() };
    },
  };
}

export interface ArmReply { status: number; json: unknown; reply: HttpReply;
  /** Set when the "error" is a list left unfinished rather than a refused call (listAll); used as the skip reason. */
  note?: string }

export const okStatus = (s: number) => s >= 200 && s < 300;

/** One GET with retry on 429/503 (Retry-After honoured). */
export async function armGet(t: AzureTransport, url: string): Promise<ArmReply> {
  const reply = await withRetry(() => t.get(url), { sleep: t.sleep });
  let json: unknown = null;
  try { json = reply.body ? JSON.parse(reply.body) : null; } catch { json = null; }
  return { status: reply.status, json, reply };
}

/** ARM's error message (error.message or error.code), for a "skipped" detail. */
export function armMessage(r: ArmReply): string {
  const e = isObj(r.json) && isObj(r.json.error) ? r.json.error : undefined;
  if (e) return String(e.message ?? e.code ?? "");
  return r.reply.status === 0 ? r.reply.body.slice(0, 300) : "";
}

/** Pages read at most from one ARM list. ARM pages hold up to 1,000 items, so 200 pages is far past any subscription the
 *  collector has met; it was 50 before W4-05. */
export const ARM_MAX_PAGES = 200;

/**
 * Every item of an ARM list, following nextLink (up to maxPages), and whether a nextLink was still left at the end.
 * Returns the first failing reply instead when a page cannot be read. A nextLink off management.azure.com is not
 * followed, and counts as a list left unfinished. A list ends on the page that carries no nextLink.
 */
export async function listPartial(t: AzureTransport, url: string, maxPages = ARM_MAX_PAGES): Promise<{ items: Obj[]; truncated: boolean; pages: number } | { error: ArmReply }> {
  const items: Obj[] = [];
  let next: string | undefined = url, page = 0;
  for (; next && page < maxPages; page++) {
    const r = await armGet(t, next);
    if (!okStatus(r.status) || !isObj(r.json) || !Array.isArray(r.json.value)) return { error: r };
    items.push(...(r.json.value as unknown[]).filter(isObj));
    const n = str(r.json.nextLink);
    if (n && !n.startsWith(`${ARM}/`)) return { items, truncated: true, pages: page + 1 };
    next = n || undefined;
  }
  return { items, truncated: !!next, pages: page };
}

/**
 * Every item of an ARM list, or why not. A list still carrying a nextLink after maxPages is not judged on its first
 * part: it comes back as an error whose `note` says so, and the checks built on it are skipped with that note (before
 * W4-05 the rest of the list was dropped without a word).
 */
export async function listAll(t: AzureTransport, url: string, maxPages = ARM_MAX_PAGES): Promise<{ items: Obj[] } | { error: ArmReply }> {
  const r = await listPartial(t, url, maxPages);
  if ("error" in r || !r.truncated) return r;
  const note = `the list stopped after ${r.pages} page(s) and ${r.items.length} item(s) with a nextLink still left, so it was not judged on a partial list`;
  return { error: { status: 0, json: null, reply: { status: 0, headers: {}, body: note }, note } };
}
/** "<resource group>/<name>" from an ARM id, for result resources. */
export function rgName(id: unknown, name: unknown): string {
  const m = typeof id === "string" ? /\/resourceGroups\/([^/]+)\//i.exec(id) : null;
  return `${m ? `${m[1]}/` : ""}${String(name ?? "?")}`;
}
