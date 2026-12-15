// The environment a result came from (production, staging, test or other; P06 of soc2-iso-full, 2026-12-14). A client
// says it at setup, in either of two ways:
//   --aws-environments 111122223333=production,444455556666=staging    one environment per AWS account
//   a tag on the account (AWS Organizations) or on the resource        key --aws-environment-tag, default "Environment"
// The account list wins over the account's tag, and a resource's own tag wins over its account. Nothing is guessed: an
// account or resource nobody named carries no environment.
//
// Resource tags: Resource Groups Tagging API, GetResources (docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/
// API_GetResources.html, read 2026-12-14): TagFilters [{ Key }], ResourcesPerPage up to 100, PaginationToken until it is
// empty, ResourceTagMappingList[] with ResourceARN and Tags[{ Key, Value }]. tag:GetResources is in SecurityAudit.

import type { Environment, Result } from "../../types.ts";
import { isObj, str } from "../shared-cloud.ts";
import type { Aws } from "./api.ts";
import { jsonList, objs } from "./read.ts";

export const DEFAULT_ENVIRONMENT_TAG = "Environment";

const WORDS: [Environment, RegExp][] = [
  ["staging", /^(staging|stage|stg|uat|pre-?prod(uction)?|acceptance)$/],
  ["production", /^(production|prod|prd|live)$/],
  ["test", /^(test|testing|tst|qa|dev|develop|development|sandbox|sbx|load-?test|perf|pentest|demo|ci)$/],
];

/** The environment a tag's value or an option names; a word not listed is "other", never a guess at production. */
export function environmentOf(value: string | undefined): Environment | undefined {
  const v = (value ?? "").trim().toLowerCase();
  if (!v) return undefined;
  return WORDS.find(([, re]) => re.test(v))?.[0] ?? "other";
}

/** "111122223333=production" entries; an entry that is not an account id, "=" and a word is returned as a problem. */
export function parseEnvironments(entries: string[]): { accounts: Map<string, Environment>; bad: string[] } {
  const accounts = new Map<string, Environment>(), bad: string[] = [];
  for (const e of entries) {
    const m = /^(\d{12})\s*=\s*([A-Za-z-]+)$/.exec(e.trim());
    const env = m ? environmentOf(m[2]) : undefined;
    if (m && env) accounts.set(m[1], env); else bad.push(e);
  }
  return { accounts, bad };
}

/** The environment named by a list of { Key, Value } tags (the key matches without regard to case). */
export function environmentTag(tags: unknown[], key: string): Environment | undefined {
  const t = tags.filter(isObj).find((x) => (str(x.Key) ?? "").toLowerCase() === key.toLowerCase());
  return t ? environmentOf(str(t.Value)) : undefined;
}

/** Which environment each tagged resource of a region is in, by ARN; empty when the tags cannot be read. */
export async function taggedResources(aws: Aws, region: string, key: string): Promise<{ byArn: Map<string, Environment>; error?: string }> {
  const byArn = new Map<string, Environment>();
  // The filter is case-sensitive, and people write Environment, environment and ENVIRONMENT; each spelling is asked for.
  for (const Key of new Set([key, key.toLowerCase(), key.toUpperCase(), key[0].toUpperCase() + key.slice(1).toLowerCase()])) {
    const r = await jsonList(aws, "tagging", region, "GetResources", "ResourceTagMappingList", { TagFilters: [{ Key }], ResourcesPerPage: 100 }, { send: "PaginationToken" });
    if ("error" in r) return { byArn, error: r.error };
    if (!r.whole) return { byArn, error: "the list of tagged resources did not end" };
    for (const m of objs(r)) {
      const env = environmentTag(Array.isArray(m.Tags) ? m.Tags : [], key), arn = str(m.ResourceARN);
      if (env && arn) byArn.set(arn, env);
    }
  }
  return { byArn };
}

/** The ARN behind a result's resource. The checks written before 2026-12-14 name some resources in their own words, and
 *  those names are kept, because sos-app follows a resource from one day to the next by its name. */
export function arnOf(resource: string, account: string): string {
  const arn = /\b(arn:aws\S*)$/.exec(resource)?.[1];
  if (arn) return arn;
  const m = /^(vpc|security group|ec2 instance|rds instance) ([a-z0-9-]+)\/(\S+)$/.exec(resource);
  if (m) return m[1] === "rds instance" ? `arn:aws:rds:${m[2]}:${account}:db:${m[3]}` : `arn:aws:ec2:${m[2]}:${account}:${{ vpc: "vpc", "security group": "security-group", "ec2 instance": "instance" }[m[1]]}/${m[3]}`;
  const b = /^s3 bucket (\S+)$/.exec(resource);
  return b ? `arn:aws:s3:::${b[1]}` : resource;
}

/** What one account's checks know of environments: its own, its resources', and every other account's that was named. */
export class Environments {
  readonly id: string;
  readonly account: Environment | undefined;
  readonly accounts: ReadonlyMap<string, Environment>;
  /** The environment each tagged resource names, by ARN. */
  readonly byArn = new Map<string, Environment>();
  /** Why a region's resource tags could not be read, when they could not. */
  unread: string | undefined;
  constructor(id: string, accounts: ReadonlyMap<string, Environment>) { this.id = id; this.account = accounts.get(id); this.accounts = accounts; }

  /** A resource's own tag, else its account's environment (which an account-wide result always takes). */
  of(resource: string): Environment | undefined {
    const arn = arnOf(resource, this.id);
    // A Cognito app client cannot be tagged: it belongs to its user pool (found on a live pool, 2026-12-14).
    return this.byArn.get(arn) ?? this.byArn.get(arn.replace(/(:userpool\/[^/]+)\/client\/.+$/, "$1")) ?? this.account;
  }
  /** Takes a region's tagged resources. */
  learn(r: { byArn: Map<string, Environment>; error?: string }): void { for (const [arn, e] of r.byArn) this.byArn.set(arn, e); this.unread ??= r.error; }
  /** Why nothing is known, for a skipped result. */
  get unnamed(): string { return `no environment is named${this.unread ? ` (resource tags not readable: ${this.unread})` : ""}: give --aws-environments, or tag the accounts or resources`; }
  stamp(results: Result[]): Result[] {
    return results.map((r) => { const environment = this.of(r.resource); return environment ? { ...r, environment } : r; });
  }
}
