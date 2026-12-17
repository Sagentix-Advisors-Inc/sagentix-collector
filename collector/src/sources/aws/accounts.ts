// The AWS account lists for the access review (soc2-iso-full P17-b, 2026-12-17): check aws.accounts, two results.
//
// 1. IAM users of the account, resource "aws account <id>", built from the credential report the user checks already read
//    (checks.ts credentialReport; no second read). The root user is left out: aws.root_mfa and aws.root_no_access_keys
//    cover it. Each line: id = the user's ARN (column arn), name = the user name (column user), no roles and admin false:
//    the user's groups and policies are not read today, and the detail says so. IAM User Guide, "Generate credential
//    reports for your AWS account" (docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html, read
//    2026-12-17): password_enabled and access_key_N_active are TRUE or FALSE; password_last_used is a date, or
//    no_information or N/A; access_key_N_last_used_date is a date or N/A.
//    Status: active when the password is enabled or an access key is active (the user can sign in or call the API);
//    disabled when neither (IAM has no suspended state). lastSignIn: the latest of password_last_used and the two
//    access_key_N_last_used_date values that are dates.
//
// 2. IAM Identity Center users, resource "identity center <IdentityStoreId>", from the instance's identity store, with
//    their account assignments as roles "<permission set name> @ <account id>". Read only where the instance's permission
//    sets are readable (the management account or a delegated administrator), once per instance however many regions or
//    accounts are read. Calls, each with its IAM action (all in SecurityAudit v96, edited 2026-12-09,
//    docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html, read 2026-12-17; the action names from
//    docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentitystore.html and list_awsiamidentitycenter.html,
//    read 2026-12-17). ViewOnlyAccess v50 grants none of the identitystore or assignment actions:
//      identitystore ListUsers (IdentityStoreId, MaxResults 1-100, NextToken)       identitystore:ListUsers
//        docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_ListUsers.html and API_User.html
//      identitystore ListGroupMemberships (IdentityStoreId, GroupId, MaxResults)    identitystore:ListGroupMemberships
//        .../IdentityStoreAPIReference/API_ListGroupMemberships.html (MemberId.UserId)
//      sso ListManagedPoliciesInPermissionSet (AttachedManagedPolicies Arn, Name)   sso:ListManagedPoliciesInPermissionSet
//      sso ListAccountsForProvisionedPermissionSet (AccountIds)                     sso:ListAccountsForProvisionedPermissionSet
//      sso ListAccountAssignments (AccountId, PermissionSetArn; PrincipalType       sso:ListAccountAssignments
//        USER or GROUP, PrincipalId)
//        docs.aws.amazon.com/singlesignon/latest/APIReference/API_ListManagedPoliciesInPermissionSet.html,
//        API_ListAccountsForProvisionedPermissionSet.html, API_ListAccountAssignments.html (MaxResults 1-100, NextToken)
//    The Identity Store answers at identitystore.<region>.amazonaws.com (docs.aws.amazon.com/general/latest/gr/sso.html,
//    read 2026-12-17) with X-Amz-Target AWSIdentityStore.<Action> (targetPrefix of AWS's published service model,
//    botocore 1.45.2, read 2026-12-17).
//    Each line: id = UserName (UserId when absent), email = the primary of Emails (else the first), name = DisplayName
//    (else Name.Formatted, else given and family names). Status: UserStatus ENABLED is active, DISABLED is disabled
//    (API_User.html); a user with no UserStatus is read as enabled, the field being optional. admin = an assignment of a
//    permission set named AdministratorAccess or with the AWS managed policy AdministratorAccess attached. No last
//    sign-in: these APIs give none, and the detail says so.
//    The assignment reads stop at MAX_ASSIGNMENT_CALLS calls; a list cut there is sent marked not complete. When any
//    assignment read is refused, every line goes without roles rather than with some of them, and the detail says why.

import { type AccountRow, accountsResult, listSkipped, noArn } from "../../accounts.ts";
import type { Result, SourceContext } from "../../types.ts";
import { listRead } from "../readonly_http.ts";
import { arr, isObj, str } from "../shared-cloud.ts";
import { awsWhy, jsonReq, type Aws } from "./api.ts";
import { MAX_PAGES, jsonList, objs, type Obj } from "./read.ts";

export const ACCOUNTS_CHECK = "aws.accounts";
/** Calls the Identity Center assignment reads may make for one instance. */
export const MAX_ASSIGNMENT_CALLS = 300;
const ADMIN_POLICY = "AdministratorAccess";

export type ListCtx = Pick<SourceContext, "opts" | "now">;

const yes = (v: string | undefined) => /^true$/i.test(v ?? "");
/** A credential report date, or undefined for N/A, no_information and anything else that is not one. */
const when = (v: string | undefined): string | undefined => (v && /^\d{4}-/.test(v) && Number.isFinite(Date.parse(v)) ? v : undefined);

/** The IAM users' list from the credential report rows already read, or why it could not be read. */
export function iamAccounts(rep: { rows: Record<string, string>[] } | { error: string }, acct: string, ctx: ListCtx): Result {
  if ("error" in rep) return listSkipped(ACCOUNTS_CHECK, acct, `IAM users not listed: ${noArn(rep.error)}`);
  const users = rep.rows.filter((r) => r.user !== "<root_account>");
  const rows: AccountRow[] = users.map((u) => {
    const keys = ["1", "2"].filter((n) => yes(u[`access_key_${n}_active`]));
    const used = [u.password_last_used, u.access_key_1_last_used_date, u.access_key_2_last_used_date].map(when).filter((d): d is string => !!d)
      .sort((a, b) => Date.parse(b) - Date.parse(a));
    return { id: u.arn || u.user, name: u.user, status: yes(u.password_enabled) || keys.length ? "active" : "disabled", lastSignIn: used[0] };
  });
  return accountsResult(ACCOUNTS_CHECK, acct, rows, listRead({ items: users, truncated: false }), ctx,
    "the root user is left out; IAM users' groups and policies are not read, so no IAM user is marked administrator");
}

type Budget = { left: number; cut: boolean };

/** Every page of a JSON list call, each page taken from the budget; a list cut by the budget says so. */
async function budgetList(aws: Aws, service: string, region: string, action: string, key: string, payload: Obj, b: Budget): Promise<{ items: unknown[] } | { error: string }> {
  const items: unknown[] = [];
  let next: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    if (b.left <= 0) { b.cut = true; return { items }; }
    b.left--;
    const r = await aws.json(jsonReq(service, region, action, { ...payload, MaxResults: 100, ...(next ? { NextToken: next } : {}) }));
    if (!r.ok) return { error: `${action}: ${awsWhy(r.r)}` };
    items.push(...arr(r.o[key]));
    next = str(r.o.NextToken) || undefined;
    if (!next) return { items };
  }
  b.cut = true;
  return { items };
}

export interface IcInstance { instanceArn: string; storeId: string; own: boolean }

/**
 * The Identity Center users' list of one instance, or null when nothing should be said from this account (the
 * instance belongs to another account and this one may not read its users). `sets` are the instance's permission
 * sets, already listed and described by identityCenter (services.ts): ARN to name.
 */
export async function identityCenterAccounts(aws: Aws, region: string, inst: IcInstance, sets: Map<string, string>, ctx: ListCtx): Promise<Result | null> {
  const resource = `identity center ${inst.storeId}`;
  const users = await jsonList(aws, "identitystore", region, "ListUsers", "Users", { IdentityStoreId: inst.storeId, MaxResults: 100 });
  if ("error" in users) return inst.own ? listSkipped(ACCOUNTS_CHECK, resource, `Identity Center users not listable: ${noArn(users.error)}`) : null;

  const b: Budget = { left: MAX_ASSIGNMENT_CALLS, cut: false };
  const roles = new Map<string, Set<string>>(), admins = new Set<string>();
  let refused: string | undefined;
  const give = (userId: string, role: string, admin: boolean) => {
    if (!roles.has(userId)) roles.set(userId, new Set());
    roles.get(userId)!.add(role);
    if (admin) admins.add(userId);
  };
  const groups = new Map<string, { role: string; admin: boolean }[]>();
  for (const [setArn, setName] of sets) {
    if (refused || b.cut) break;
    const pol = await budgetList(aws, "sso", region, "ListManagedPoliciesInPermissionSet", "AttachedManagedPolicies", { InstanceArn: inst.instanceArn, PermissionSetArn: setArn }, b);
    if ("error" in pol) { refused = pol.error; break; }
    const admin = setName === ADMIN_POLICY || pol.items.filter(isObj).some((p) => p.Name === ADMIN_POLICY || str(p.Arn)?.endsWith(`:policy/${ADMIN_POLICY}`));
    const accts = await budgetList(aws, "sso", region, "ListAccountsForProvisionedPermissionSet", "AccountIds", { InstanceArn: inst.instanceArn, PermissionSetArn: setArn }, b);
    if ("error" in accts) { refused = accts.error; break; }
    for (const accountId of accts.items.map(String)) {
      const asg = await budgetList(aws, "sso", region, "ListAccountAssignments", "AccountAssignments", { InstanceArn: inst.instanceArn, AccountId: accountId, PermissionSetArn: setArn }, b);
      if ("error" in asg) { refused = asg.error; break; }
      const role = `${setName} @ ${accountId}`;
      for (const a of asg.items.filter(isObj)) {
        const id = str(a.PrincipalId);
        if (!id) continue;
        if (a.PrincipalType === "USER") give(id, role, admin);
        else if (a.PrincipalType === "GROUP") groups.set(id, [...(groups.get(id) ?? []), { role, admin }]);
      }
      if (b.cut) break;
    }
  }
  for (const [groupId, given] of groups) {
    if (refused || b.cut) break;
    const m = await budgetList(aws, "identitystore", region, "ListGroupMemberships", "GroupMemberships", { IdentityStoreId: inst.storeId, GroupId: groupId }, b);
    if ("error" in m) { refused = m.error; break; }
    for (const x of m.items.filter(isObj)) {
      const userId = isObj(x.MemberId) ? str(x.MemberId.UserId) : undefined;
      if (userId) for (const g of given) give(userId, g.role, g.admin);
    }
  }

  const rows: AccountRow[] = objs(users).map((u) => {
    const userId = str(u.UserId) ?? "";
    const emails = arr(u.Emails).filter(isObj);
    const email = str((emails.find((e) => e.Primary === true) ?? emails[0])?.Value);
    const n = isObj(u.Name) ? u.Name : {};
    const name = str(u.DisplayName) ?? str(n.Formatted) ?? ([str(n.GivenName), str(n.FamilyName)].filter(Boolean).join(" ") || undefined);
    return {
      id: str(u.UserName) ?? userId, email, name, status: u.UserStatus === "DISABLED" ? "disabled" : "active",
      ...(refused ? {} : { roles: [...(roles.get(userId) ?? [])].sort(), admin: admins.has(userId) }),
    };
  });
  const note = ["Identity Center gives no last sign-in through these APIs",
    refused ? `account assignments not readable (${noArn(refused).slice(0, 200)}), so roles are left out` : "",
    b.cut ? `account assignments cut at ${MAX_ASSIGNMENT_CALLS} calls` : ""].filter(Boolean).join("; ");
  const read = listRead({ items: rows, truncated: !users.whole || b.cut || !!refused });   // no roles is not a whole list
  return accountsResult(ACCOUNTS_CHECK, resource, rows, read, ctx, note);
}
