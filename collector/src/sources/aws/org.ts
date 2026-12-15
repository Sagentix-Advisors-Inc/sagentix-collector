// Every account of an AWS Organization (2026-12-14): the list comes from Organizations, and each
// account is read through one read-only role of the same name, assumed with the collector's own credentials.
//
// AWS Organizations API Reference, read 2026-12-14 (docs.aws.amazon.com/organizations/latest/APIReference/):
//   API_ListAccounts.html           "You can only call this operation from the management account or a member account that
//                                   is a delegated administrator"; MaxResults 1 to 20, NextToken until it is null
//   API_Account.html                State PENDING_ACTIVATION | ACTIVE | SUSPENDED | PENDING_CLOSURE | CLOSED; the older
//                                   Status "will be retired on September 9, 2026", so it is read only when State is absent
//   API_ListTagsForResource.html    the account's tags, by its 12-digit id
// Account names and e-mail addresses are in the reply and are dropped: results name an account by its id only.
// A role assumed from a role lasts one hour at most ("Role chaining limits your … role session to a maximum of one hour",
// docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html, read 2026-12-14), which is what assumeRole asks for.

import type { Environment } from "../../types.ts";
import { str } from "../shared-cloud.ts";
import type { Aws } from "./api.ts";
import { environmentTag } from "./environments.ts";
import { jsonList, objs } from "./read.ts";

export interface OrgAccount { id: string; environment?: Environment }

export async function orgAccounts(aws: Aws, tagKey: string): Promise<{ accounts: OrgAccount[]; closed: number } | { error: string }> {
  const r = await jsonList(aws, "organizations", "us-east-1", "ListAccounts", "Accounts", { MaxResults: 20 });
  if ("error" in r) return { error: `the organization's accounts are not listable: ${r.error}; run from the management account or a delegated administrator` };
  if (!r.whole) return { error: "the organization's account list did not end" };
  const accounts: OrgAccount[] = [];
  let closed = 0;
  for (const a of objs(r)) {
    const id = str(a.Id);
    if (!id || !/^\d{12}$/.test(id)) continue;
    if ((str(a.State) ?? str(a.Status)) !== "ACTIVE") { closed++; continue; }
    const t = await jsonList(aws, "organizations", "us-east-1", "ListTagsForResource", "Tags", { ResourceId: id });
    const environment = "error" in t ? undefined : environmentTag(t.items, tagKey);
    accounts.push({ id, ...(environment ? { environment } : {}) });
  }
  return { accounts: accounts.sort((a, b) => a.id.localeCompare(b.id)), closed };
}
