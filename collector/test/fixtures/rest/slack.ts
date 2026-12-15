// Fixtures for the slack source, shared by test/slack.test.ts and the end-to-end run. No test workspace exists: the shapes
// come from Slack's method and user-object pages (docs.slack.dev), read 2026-12-14. Names are invented.
import { channelsPath, slack, SLACK_BASE, usersPath } from "../../../src/sources/slack.ts";
import { res, type Contract, type Routes } from "../../rest_fakes.ts";

export const ok = (b: Record<string, unknown>) => res(200, { ok: true, ...b });
export const user = (id: string, over: Record<string, unknown> = {}) => ({ id, deleted: false, is_bot: false, is_app_user: false, is_admin: false, is_owner: false, has_2fa: true,
  profile: { email: "never@sent.example" }, ...over });
export const channel = (name: string, over: Record<string, unknown> = {}) => ({ id: `C${name}`, name, is_ext_shared: false, is_pending_ext_shared: false, ...over });

export const strong = (): Routes => ({
  [usersPath]: ok({ members: [user("U1", { is_owner: true, is_admin: true }), user("U2"), user("USLACKBOT", { has_2fa: undefined }), user("B1", { is_bot: true, has_2fa: false })],
    response_metadata: { next_cursor: "dXNlcjpVMDYxTkZUVDI=" } }),
  [`${usersPath}&cursor=dXNlcjpVMDYxTkZUVDI%3D`]: ok({ members: [user("U3", { deleted: true, has_2fa: false })], response_metadata: { next_cursor: "" } }),
  [channelsPath]: ok({ channels: [channel("general"), channel("acme-partner", { is_ext_shared: true })], response_metadata: { next_cursor: "" } }),
});

export const C: Contract = {
  source: slack, clientKey: "slack", base: SLACK_BASE, prefix: "slack", strong,
  opts: { "slack-external-channel": "#acme-partner" }, env: { SLACK_TOKEN: "xoxp-0123456789" },
  rateLimited: { path: channelsPath, check: "external_channels_approved" },
  fails: {
    members_2fa: { [usersPath]: ok({ members: [user("U1", { is_owner: true }), user("U2", { has_2fa: false })] }) },
    admins_limited: { [usersPath]: ok({ members: Array.from({ length: 6 }, (_, i) => user(`U${i}`, { is_admin: true })) }) },
    external_channels_approved: { [channelsPath]: ok({ channels: [channel("vendor-x", { is_pending_ext_shared: true })] }) },
  },
};
