// Where an Atlassian Cloud token answers (2026-12-14). A token made with scopes, the narrowest kind, must be used on
// https://api.atlassian.com/ex/<product>/<cloudId>; one made without scopes is used on the site itself
// (https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/). People know their
// site's address and not its cloud id, so when the site refuses the token, the id is read from the site's own
// /_edge/tenant_info, without credentials, and the call is made once more on the gateway. The id is documented at
// https://support.atlassian.com/jira/kb/retrieve-my-atlassian-sites-cloud-id/. All read 2026-12-14.

const CLOUD_ID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
export const GATEWAY = "https://api.atlassian.com";

/** The gateway address of a site, or undefined: only an *.atlassian.net site is asked, and only an id is taken from it. */
export async function gatewayOf(site: string, product: "jira" | "confluence", fetchFn: typeof fetch): Promise<string | undefined> {
  const u = new URL(site);
  if (u.protocol !== "https:" || !u.hostname.endsWith(".atlassian.net")) return undefined;
  try {
    const r = await fetchFn(`${u.origin}/_edge/tenant_info`, { method: "GET", headers: { accept: "application/json" } });
    const b = r.ok ? await r.json() as { cloudId?: unknown } : {};
    return typeof b?.cloudId === "string" && CLOUD_ID.test(b.cloudId) ? `${GATEWAY}/ex/${product}/${b.cloudId}` : undefined;
  } catch { return undefined; }
}

/** A call that answers with the account's own id, or without one when the caller is anonymous. */
const WHOAMI = { jira: "/rest/api/3/myself", confluence: "/wiki/rest/api/user/current" } as const;
const signedIn = (r: { status: number; body: unknown }) => r.status >= 200 && r.status < 300 && /"accountId"\s*:\s*"[^"]+"/.test(typeof r.body === "string" ? r.body : JSON.stringify(r.body ?? ""));

/**
 * Runs `call` on the site or on the gateway, and stays where the token is known. The site may answer a token with scopes
 * as it answers anyone: with what is public, and HTTP 200. So an answer from the site is kept only when the site also says
 * whose token it is; otherwise the same call is made on the gateway and kept when it is accepted there.
 */
export function siteOrGateway<R extends { status: number; body: unknown }>(site: string, product: "jira" | "confluence", fetchFn: typeof fetch, call: (base: string, path: string) => Promise<R>): (path: string) => Promise<R> {
  let settled: string | undefined = site.startsWith(`${GATEWAY}/`) ? site : undefined;
  return async (path) => {
    if (settled) return call(settled, path);
    const r = await call(site, path), good = r.status >= 200 && r.status < 300;
    if (!good && r.status !== 401 && r.status !== 403) return r;
    if (good && signedIn(await call(site, WHOAMI[product]))) { settled = site; return r; }
    const gw = await gatewayOf(site, product, fetchFn);
    const g = gw ? await call(gw, path) : undefined;
    if (gw && g && g.status >= 200 && g.status < 300) { settled = gw; return g; }
    // Neither place knows the token. What the site shows to anyone is not what the account can see, so it is not an answer.
    if (good) return { ...r, status: 401, body: "the site did not recognize the token; check the email and the token" } as R;
    return r;
  };
}
