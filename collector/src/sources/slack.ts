// A Slack workspace over the Web API (GET only), with a user token of a workspace admin that carries read scopes only,
// in SLACK_TOKEN (2026-12-14, soc2-iso-full P08).
//
// From Slack's pages, read 2026-12-14 (docs.slack.dev/reference/methods/<method> unless named):
//   users.list          users:read (+ users:read.email for profile.email), Tier 2. deleted, is_admin, is_owner,
//     is_primary_owner, is_bot, is_app_user, has_2fa. has_2fa is "Only visible if the user executing the call is an
//     admin" (docs.slack.dev/reference/objects/user-object), so the token must be an admin's user token (xoxp-).
//   conversations.list  channels:read and groups:read, Tier 2. is_ext_shared marks a channel shared with another
//     organization (Slack Connect); is_pending_ext_shared one waiting for the other side.
//   users.lookupByEmail users:read.email: the leaver lookup (directory.ts).
//   Paging: cursor = response_metadata.next_cursor until it is empty; limit 200 as Slack advises.
//     https://docs.slack.dev/apis/web-api/pagination . A 429 carries Retry-After. https://docs.slack.dev/apis/web-api/rate-limits
//   An error answers HTTP 200 with {"ok": false, "error": "<code>"}; it is read as an error, never as an empty list.
//
// Not read, and why. Whether single sign-on or 2FA is REQUIRED, the session duration, app approval and retention have no
// read method on the Free, Pro and Business+ plans (team.info and team.preferences.list show neither); on Enterprise they
// sit in the Admin API and the Audit Logs API, which need an org-wide install by the Org Owner. The legacy "admin" scope
// (team.accessLogs, team.integrationLogs) is never asked for: it administers the workspace. Those settings stay a
// screenshot; the 2FA requirement is judged by its effect, every member's has_2fa.
//
// Personal data: a member is counted, never named; a channel is named, since channel names belong to the company.

import type { Result, Source, SourceContext } from "../types.ts";
import {
  Emitter, enc, fetchRest, firstIds, getAll, intOpt, isObj, listRead, optList, realSleep, redact, str, withRetry,
  type HttpResponse, type Obj, type RestApi, type Sleep,
} from "./readonly_http.ts";

export const SLACK_BASE = "https://slack.com/api";
export const SLACK_ENV = { token: "SLACK_TOKEN" } as const;
export const DEFAULTS = { maxAdmins: 5 } as const;
export const SLACK_CHECKS = ["members_2fa", "admins_limited", "external_channels_approved"] as const;
type C = (typeof SLACK_CHECKS)[number];

export function slackFromEnv(env: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch): RestApi | string {
  const token = env[SLACK_ENV.token];
  if (!token) return `${SLACK_ENV.token} is not set`;
  return fetchRest({ base: SLACK_BASE, fetchFn, headers: async () => ({ authorization: `Bearer ${token}` }) });
}

export const usersPath = "/users.list?limit=200";
export const channelsPath = "/conversations.list?limit=200&exclude_archived=true&types=public_channel,private_channel";

/** Slack answers errors with 200 and ok false. */
export const slackOk = (b: unknown) => isObj(b) && b.ok === true;
const items = (key: string) => (b: unknown) => (slackOk(b) && Array.isArray((b as Obj)[key]) ? (b as Obj)[key] as unknown[] : undefined);
export function slackNext(path: string) {
  return (r: HttpResponse) => {
    const c = isObj(r.body) && isObj(r.body.response_metadata) ? str(r.body.response_metadata.next_cursor) : undefined;
    return c ? `${path}&cursor=${enc(c)}` : undefined;
  };
}
/** People: not deleted, not a bot or an app, not Slackbot. */
export const person = (u: Obj) => u.deleted !== true && u.is_bot !== true && u.is_app_user !== true && u.id !== "USLACKBOT";

export const slack: Source = {
  name: "slack",
  options: {
    "slack-max-admins": { type: "string", help: `workspace owners and admins allowed at most (default ${DEFAULTS.maxAdmins})` },
    "slack-sso": { type: "boolean", help: "members sign in through single sign-on: their second factor is judged at the identity provider, so has_2fa is not judged" },
    "slack-external-channel": { type: "string", multiple: true, help: "name of a channel shared with another organization on purpose (repeatable)" },
  },
  emits: SLACK_CHECKS.map((c) => `slack.${c}`),
  describe: () => "Slack workspace (Web API, a workspace admin's user token with read scopes, GET only)",
  async run(ctx: SourceContext): Promise<Result[]> {
    const o = ctx.opts;
    const out = new Emitter<C>("slack", "slack workspace");
    const given = ctx.clients.slack as RestApi | null | undefined;
    const built = given !== undefined ? given : slackFromEnv(ctx.env);
    if (!built || typeof built === "string") { out.skipAll(SLACK_CHECKS, typeof built === "string" ? built : `${SLACK_ENV.token} is not set`); return out.results; }
    const api = withRetry(built, (ctx.clients.sleep as Sleep | undefined) ?? realSleep);
    const done = () => redact(out.results, [ctx.env[SLACK_ENV.token]]);

    const u = await getAll(api, usersPath, items("members"), slackNext(usersPath));
    if ("error" in u) { out.skip("members_2fa", u.error, "members"); out.skip("admins_limited", u.error, "members"); }
    else {
      const read = listRead(u), people = u.items.filter(isObj).filter(person);
      const max = intOpt(o["slack-max-admins"], DEFAULTS.maxAdmins);
      const admins = people.filter((p) => p.is_admin === true || p.is_owner === true);
      if (!people.length) out.add("admins_limited", "skipped", "no member is shown to this token", out.resource, read);
      else out.add("admins_limited", admins.length <= max ? "pass" : "fail", `${admins.length} owner(s) and admin(s) among ${people.length} member(s); at most ${max} allowed (--slack-max-admins)`, out.resource, read);
      const shown = people.filter((p) => typeof p.has_2fa === "boolean"), off = shown.filter((p) => p.has_2fa === false);
      if (o["slack-sso"] === true) out.add("members_2fa", "skipped", "members sign in through single sign-on (--slack-sso): the second factor is judged at the identity provider", out.resource, read);
      else if (!people.length) out.add("members_2fa", "skipped", "no member is shown to this token", out.resource, read);
      else if (shown.length < people.length) out.add("members_2fa", "skipped", `has_2fa is not shown for ${people.length - shown.length} of ${people.length} member(s): Slack shows it only to a workspace admin's user token`, out.resource, read);
      else out.add("members_2fa", off.length ? "fail" : "pass", `${people.length} member(s), ${off.length} without two-factor authentication; every one required; give --slack-sso when people sign in through single sign-on`, out.resource, read);
    }

    const ch = await getAll(api, channelsPath, items("channels"), slackNext(channelsPath));
    if ("error" in ch) out.skip("external_channels_approved", ch.error, "channels");
    else {
      const allowed = new Set(optList(o["slack-external-channel"]).map((n) => n.replace(/^#/, "").toLowerCase()));
      const ext = ch.items.filter(isObj).filter((c) => c.is_ext_shared === true || c.is_pending_ext_shared === true);
      const name = (c: Obj) => str(c.name) ?? str(c.id) ?? "?";
      const bad = ext.filter((c) => !allowed.has(name(c).toLowerCase())).map(name);
      if (!ch.items.length) out.add("external_channels_approved", "skipped", "no channel is shown to this token; nothing to judge", out.resource, listRead(ch));
      else out.add("external_channels_approved", bad.length ? "fail" : "pass", `${ch.items.length} channel(s) the token can see, ${ext.length} shared with another organization, ${bad.length} not named as approved${firstIds(bad)} (--slack-external-channel); private channels the token's owner is not in are not seen`, out.resource, listRead(ch));
    }
    return done();
  },
};
