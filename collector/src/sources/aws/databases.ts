// Amazon RDS beyond the first three checks (checks.ts: encryption, public access, backups), and where production data may
// go (2026-12-14). Every page below was read on 2026-12-14. IAM actions, all in SecurityAudit:
// rds:DescribeDBInstances, rds:DescribeDBClusters, rds:DescribeDBParameters, rds:DescribeDBClusterParameters,
// rds:DescribeDBSnapshots, rds:DescribeDBClusterSnapshots and their …SnapshotAttributes.

import type { Environment } from "../../types.ts";
import type { Results } from "../shared-cloud.ts";
import { awsWhy, queryReq, type Aws } from "./api.ts";
import type { AwsCheck } from "./checks.ts";
import type { Environments } from "./environments.ts";
import { queryList } from "./read.ts";
import { deep, kidText, kids, path, type XNode } from "./xml.ts";

type Out = Results<AwsCheck>;

const RDS_V = "2014-10-31";
export const RDS_MORE = ["rds_deletion_protection", "rds_minor_upgrades", "rds_password_managed", "rds_tls_required", "rds_multi_az"] as const;
/** RDS engines. DescribeDBInstances also lists Amazon Neptune and Amazon DocumentDB, which have other settings. */
const ENGINE = /^(mysql|mariadb|postgres|aurora|oracle|sqlserver|custom-|db2)/;
const IAM_ENGINE = /^(mysql|mariadb|postgres|aurora)/;
/** At most this many manual snapshots are read per region; a longer list is said to be incomplete. */
export const MAX_SNAPSHOTS = 200;

const yes = (n: XNode, tag: string) => kidText(n, tag) === "true";
const managed = (n: XNode) => { const s = kidText(path(n, "MasterUserSecret"), "SecretStatus"); return s !== undefined && s !== "impaired"; };

/** Which parameter makes the engine refuse a connection without TLS, and the version from which AWS's page says it is on by
 *  default. With no `onFrom`, a parameter that is not set says nothing the collector can judge. */
export function tlsParameter(engine: string): { name: string; onFrom?: number } | undefined {
  if (engine === "mysql") return { name: "require_secure_transport", onFrom: 9 };
  if (engine === "mariadb") return { name: "require_secure_transport", onFrom: 11.8 };
  if (/^aurora(-mysql)?$/.test(engine)) return { name: "require_secure_transport", onFrom: 8.4 };
  if (engine === "postgres") return { name: "rds.force_ssl", onFrom: 15 };
  if (/^sqlserver/.test(engine)) return { name: "rds.force_ssl", onFrom: Infinity };   // off by default (SQLServer.Concepts.General.SSL.Using.html)
  if (engine === "aurora-postgresql") return { name: "rds.force_ssl" };
  return undefined;   // Oracle and Db2 set it in an option group or a listener: not judged
}

// AmazonRDS/latest/APIReference/: API_DBInstance.html and API_DBCluster.html (DeletionProtection, AutoMinorVersionUpgrade,
// IAMDatabaseAuthenticationEnabled, MasterUserSecret, MultiAZ, ReadReplicaSourceDBInstanceIdentifier), API_DescribeDBParameters.html
// and API_DescribeDBClusterParameters.html ("The only supported filter is parameter-name"). Judged as Security Hub CSPM does
// (securityhub/latest/userguide/rds-controls.html): [RDS.5], [RDS.7], [RDS.8], [RDS.10], [RDS.13], [RDS.38], [RDS.39].
// Passwords: UserGuide/rds-secrets-manager.html: RDS "rotates the secret every seven days by default", so a master password
// RDS manages passes [RDS.10]'s purpose as well as IAM authentication does. TLS: UserGuide/mysql-ssl-connections.require-ssl.html
// (require_secure_transport, off by default in MySQL 8.4 and lower, on in 9.7), mariadb-ssl-connections.require-ssl.html,
// AuroraUserGuide/AuroraMySQL.Security.html (on in Aurora MySQL 8.4, off in versions 2 and 3) and UserGuide/
// PostgreSQL.Concepts.General.SSL.html (rds.force_ssl, on by default from version 15).
export async function rdsMore(aws: Aws, out: Out, rr: string, region: string, instances: XNode[], env: Environments): Promise<void> {
  const cl = await queryList(aws, "rds", region, "DescribeDBClusters", RDS_V, "DBClusters", "DBCluster", { MaxRecords: "100" });
  if ("error" in cl) out.skipAll(["rds_deletion_protection", "rds_password_managed", "rds_tls_required"], `${rr} (clusters)`, `DB clusters not readable: ${cl.error}`);
  const clusters = new Map("error" in cl ? [] : cl.items.filter((c) => ENGINE.test(kidText(c, "Engine") ?? "")).map((c) => [kidText(c, "DBClusterIdentifier") ?? "?", c]));
  const groups = new Map<string, string>();   // parameter group -> its value, or "?" and why
  const tls = async (arn: string, kind: "DB" | "DBCluster", engine: string, version: string, group: string | undefined, applied: (string | undefined)[]) => {
    const p = tlsParameter(engine);
    if (!p) return;
    if (!group) return out.skip("rds_tls_required", arn, "no parameter group named");
    const key = `${kind}|${group}|${p.name}`;
    if (!groups.has(key)) {
      const r = await queryList(aws, "rds", region, `Describe${kind}Parameters`, RDS_V, "Parameters", "Parameter",
        { [`${kind}ParameterGroupName`]: group, "Filters.Filter.1.Name": "parameter-name", "Filters.Filter.1.Values.Value.1": p.name, MaxRecords: "100" });
      groups.set(key, "error" in r ? `?${r.error}` : kidText(r.items.find((x) => kidText(x, "ParameterName") === p.name), "ParameterValue") ?? "");
    }
    const v = groups.get(key)!, release = Number.parseFloat(version), waiting = applied.find((x) => x && x !== "in-sync");
    if (v.startsWith("?")) return out.skip("rds_tls_required", arn, `parameter group ${group} not readable: ${v.slice(1)}`);
    if (v === "" && p.onFrom === undefined) return out.skip("rds_tls_required", arn, `${p.name} is not set in parameter group ${group}, and the default of ${engine} ${version} is not documented: set it to 1`);
    const on = v === "" ? release >= p.onFrom! : /^(1|on|true)$/i.test(v);
    const how = `${p.name} is ${v || `not set (the default of ${engine} ${version} is ${on ? "on" : "off"})`} in parameter group ${group}`;
    // A group that waits for a reboot is not in force yet: the database still runs with the old setting.
    if (on && waiting) return out.add("rds_tls_required", arn, "fail", `${how}, but the group is ${waiting}, so the database does not enforce it yet; in-sync required`);
    out.add("rds_tls_required", arn, on ? "pass" : "fail", `${how}; 1 (on) required`);
  };

  for (const [id, c] of clusters) {
    const arn = kidText(c, "DBClusterArn") ?? `rds cluster ${region}/${id}`, engine = kidText(c, "Engine") ?? "";
    out.add("rds_deletion_protection", arn, yes(c, "DeletionProtection") ? "pass" : "fail", `cluster ${id}: DeletionProtection is ${yes(c, "DeletionProtection")}; true required`);
    if (IAM_ENGINE.test(engine)) password(out, arn, c);
    await tls(arn, "DBCluster", engine, kidText(c, "EngineVersion") ?? "", kidText(c, "DBClusterParameterGroup"),
      kids(path(c, "DBClusterMembers"), "DBClusterMember").map((m) => kidText(m, "DBClusterParameterGroupStatus")));
  }
  for (const d of instances) {
    const engine = kidText(d, "Engine") ?? "";
    if (!ENGINE.test(engine)) continue;
    const id = kidText(d, "DBInstanceIdentifier") ?? "?", arn = kidText(d, "DBInstanceArn") ?? `rds instance ${region}/${id}`;
    const inCluster = !!kidText(d, "DBClusterIdentifier"), replica = !!kidText(d, "ReadReplicaSourceDBInstanceIdentifier");
    const up = yes(d, "AutoMinorVersionUpgrade");
    out.add("rds_minor_upgrades", arn, up ? "pass" : "fail", `AutoMinorVersionUpgrade is ${up}; true required`);
    if (inCluster) continue;   // the cluster carries the rest
    const del = yes(d, "DeletionProtection");
    out.add("rds_deletion_protection", arn, del ? "pass" : "fail", `DeletionProtection is ${del}; true required`);
    if (!replica) password(out, arn, d);   // a read replica takes its source's passwords
    const pg = kids(path(d, "DBParameterGroups"), "DBParameterGroup")[0];
    await tls(arn, "DB", engine, kidText(d, "EngineVersion") ?? "", kidText(pg, "DBParameterGroupName"), [kidText(pg, "ParameterApplyStatus")]);
    const az = yes(d, "MultiAZ"), where = env.of(arn);
    if (replica) continue;
    if (!az && nonProduction(where)) out.skip("rds_multi_az", arn, `MultiAZ is false, in a ${where} environment; a second Availability Zone is expected of production databases`);
    else out.add("rds_multi_az", arn, az ? "pass" : "fail", `MultiAZ is ${az}; true required${where === "production" ? "" : " (name this account's environment with --aws-environments if it is not production)"}`);
  }
}

function password(out: Out, arn: string, n: XNode): void {
  const iam = yes(n, "IAMDatabaseAuthenticationEnabled"), kept = managed(n);
  out.add("rds_password_managed", arn, iam || kept ? "pass" : "fail",
    `IAM database authentication ${iam ? "on" : "off"}, master password ${kept ? "kept and rotated by RDS in Secrets Manager" : "not managed by RDS"}; one of the two required`);
}

// ── Environments ────────────────────────────────────────────────────────────────────────────────

// Where production snapshots may be restored. AmazonRDS/latest/APIReference/API_DescribeDBSnapshotAttributes.html: the
// "restore" attribute lists the accounts "authorized to copy or restore the manual DB snapshot. If all is included …
// the manual DB snapshot is public". Automated snapshots cannot be shared (UserGuide/USER_ShareSnapshot.html), so only
// manual ones are read. Copies made another way (a dump, replication, an export to S3) are not seen.
export async function productionSnapshots(aws: Aws, out: Out, rr: string, region: string, env: Environments): Promise<void> {
  const check = "prod_snapshots_stay" as const;
  const known = [...env.accounts.values(), ...env.byArn.values(), ...(env.account ? [env.account] : [])];
  if (!known.length) return out.skip(check, rr, env.unnamed);
  const shares: { id: string; to: string[] }[] = [];
  let read = 0, total = 0, whole = true;
  for (const kind of ["DB", "DBCluster"] as const) {
    const l = await queryList(aws, "rds", region, `Describe${kind}Snapshots`, RDS_V, `${kind}Snapshots`, `${kind}Snapshot`, { SnapshotType: "manual", MaxRecords: "100" });
    if ("error" in l) return out.skip(check, rr, `manual snapshots not listable: ${l.error}`);
    whole &&= l.whole;
    const mine = l.items.filter((s) => sourceEnvironment(s, kind, region, env) === "production");
    total += mine.length;
    for (const s of mine) {
      if (read >= MAX_SNAPSHOTS) { whole = false; break; }
      const id = kidText(s, `${kind}SnapshotIdentifier`) ?? "?";
      const a = await aws.xml(queryReq("rds", region, `Describe${kind}SnapshotAttributes`, RDS_V, { [`${kind}SnapshotIdentifier`]: id }));
      if (!a.ok) return out.skip(check, rr, `snapshot attributes not readable: ${awsWhy(a.r)}`);
      read++;
      const attr = kids(deep(a.x, `${kind}SnapshotAttributes`), `${kind}SnapshotAttribute`).find((x) => kidText(x, "AttributeName") === "restore");
      const to = kids(path(attr, "AttributeValues"), "AttributeValue").map((v) => v.text);
      if (to.length) shares.push({ id, to });
    }
  }
  if (!total) return out.skip(check, rr, "no manual snapshot of a production database in the region");
  const bad = shares.flatMap((s) => s.to.filter((t) => t === "all" || nonProduction(env.accounts.get(t))).map((t) => `${s.id} to ${t === "all" ? "every AWS account" : `${t} (${env.accounts.get(t)})`}`));
  const unknown = [...new Set(shares.flatMap((s) => s.to.filter((t) => t !== "all" && (env.accounts.get(t) ?? "other") === "other")))];
  if (bad.length) return out.add(check, rr, "fail", `${bad.slice(0, 8).join("; ")}; no share of a production snapshot outside production required`);
  if (unknown.length) return out.skip(check, rr, `production snapshots are shared with account(s) ${unknown.slice(0, 8).join(", ")}, whose environment is not named as production, staging or test; name them with --aws-environments, or accept a backup account with a reason`);
  if (!whole) return out.skip(check, rr, `${read} of ${total} or more manual production snapshots read, none shared outside production; the rest were not read`);
  out.add(check, rr, "pass", `${total} manual snapshot(s) of production databases, none shared with a non-production account or made public`);
}

/** Staging and test are not production. "other" is a word the collector does not know (a backup account, "prod-ca"), so it proves nothing. */
const nonProduction = (e: Environment | undefined) => e === "staging" || e === "test";

/** A snapshot's environment: its own tag, its database's tag, else the account's. */
function sourceEnvironment(s: XNode, kind: "DB" | "DBCluster", region: string, env: Environments): Environment | undefined {
  const arn = kidText(s, `${kind}SnapshotArn`) ?? "", account = arn.split(":")[4] ?? "";
  const source = kind === "DB" ? kidText(s, "DBInstanceIdentifier") : kidText(s, "DBClusterIdentifier");
  return env.byArn.get(arn) ?? env.byArn.get(`arn:aws:rds:${region}:${account}:${kind === "DB" ? "db" : "cluster"}:${source}`) ?? env.account;
}

// wellarchitected/latest/security-pillar/sec_securely_operate_multi_accounts.html (SEC01-BP01): accounts isolate
// "environments into separate accounts". Judged only where the client named environments: a resource tagged for another
// environment in a production account (or tagged production in another account) is a mix. Naming one account and nothing
// else shows no separation, so that is skipped.
export function productionAccount(out: Out, acct: string, env: Environments): void {
  const counts = new Map<Environment, number>();
  for (const e of env.byArn.values()) counts.set(e, (counts.get(e) ?? 0) + 1);
  const said = [...counts].sort().map(([e, n]) => `${n} resource(s) tagged ${e}`);
  const seen = new Set<Environment>([...counts.keys(), ...(env.account ? [env.account] : [])]);
  if (!seen.size) return out.skip("prod_own_account", acct, env.unnamed);
  const detail = [env.account ? `the account is named ${env.account}` : "the account itself has no environment", ...said].join("; ");
  if (seen.has("production") && [...seen].some(nonProduction)) return out.add("prod_own_account", acct, "fail", `${detail}; production in an account of its own required`);
  if (env.unread) return out.skip("prod_own_account", acct, `${detail}; resource tags not readable, so a mix would not show: ${env.unread}`);
  if (seen.has("production") && seen.has("other")) return out.skip("prod_own_account", acct, `${detail}: "other" is a word that is none of production, staging or test; use one of those so that a mix can be told`);
  const others = env.account !== undefined && [...env.accounts.values()].some((e) => (env.account === "production" ? nonProduction(e) : e === "production"));
  if (!counts.size && !others) return out.skip("prod_own_account", acct, `${detail}, but no resource is tagged and no account is named for the other side, so a mix would not show`);
  out.add("prod_own_account", acct, "pass", `${detail}; no mix of production with another environment`);
}
