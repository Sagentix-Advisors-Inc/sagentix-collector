// One copy-pasteable command per refused permission (W1-03, 2026-11-24), for the providers whose grants a CLI makes:
// AWS (an IAM managed policy), Azure (a role on the subscription), Google Cloud (a project role), and the Microsoft
// application permissions of Entra, Intune and Defender for Endpoint. Google Workspace's domain-wide delegation has no
// CLI, so its remedy is the exact OAuth scope to paste into the Admin console. Every other source's fix already names
// the exact permission in words (src/doctor.ts), and its vendor offers no command to grant it.
//
// The commands only grant read permissions, and only to the collector's own identity. No secret goes into them: an app's
// client ID, a role name, a project or a subscription is shown, never a key. A value the doctor cannot know comes out
// as a placeholder in <ANGLE_BRACKETS>, the same names the one-paste setup uses (sagentix-collector-readonly and so on).
//
// Sources, read 2026-11-24:
//   https://learn.microsoft.com/en-us/cli/azure/ad/app/permission  (add --api --api-permissions {id}=Role; admin-consent)
//   https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp  (the WindowsDefenderATP API)
//   https://docs.aws.amazon.com/cli/latest/reference/iam/attach-role-policy.html
//   https://docs.cloud.google.com/sdk/gcloud/reference/projects/add-iam-policy-binding
//   https://learn.microsoft.com/en-us/cli/azure/role/assignment
//   https://knowledge.workspace.google.com/admin/apps/control-api-access-with-domain-wide-delegation  (client ID, OAuth scopes)

import { readFileSync } from "node:fs";

/** The Microsoft Graph application's ID, the same in every tenant (Microsoft's first-party app). */
export const GRAPH_APP = "00000003-0000-0000-c000-000000000000";
const DWD_PAGE = "https://admin.google.com/ac/owl/domainwidedelegation";

/** "the application permission Policy.Read.All (Conditional Access needs Entra ID P1)" -> "Policy.Read.All". */
export function graphPermission(text: string): string | undefined {
  return /\b([A-Z][A-Za-z]+(?:\.[A-Z][A-Za-z]+)+)\b/.exec(text)?.[1];
}

/** "the scope https://www.googleapis.com/auth/x.readonly in domain-wide delegation" -> the scope URL. */
export function oauthScope(text: string): string | undefined {
  return /\bhttps:\/\/www\.googleapis\.com\/auth\/[a-z0-9._-]+/i.exec(text)?.[0];
}

/** A role name from AWS_ROLE_ARN ("arn:aws:iam::123456789012:role/path/name" -> "name"). */
export function roleName(arn: string | undefined): string | undefined {
  const m = /^arn:aws[a-z-]*:iam::\d{12}:role\/(?:[\w+=,.@-]+\/)*([\w+=,.@-]{1,64})$/.exec(arn ?? "");
  return m?.[1];
}

/** The service account's address: GCP_SERVICE_ACCOUNT, the key file's client_email, or the one the setup makes. */
function gcpAccount(env: NodeJS.ProcessEnv, project: string): string {
  const named = env.GCP_SERVICE_ACCOUNT;
  if (named && /^[a-z0-9-]+@[a-z0-9.-]+\.iam\.gserviceaccount\.com$/.test(named)) return named;
  const file = env.GCP_SA_KEY_FILE;
  if (file) {
    try {
      const email = (JSON.parse(readFileSync(file, "utf8")) as { client_email?: unknown }).client_email;
      if (typeof email === "string" && /^[a-z0-9-]+@[a-z0-9.-]+$/.test(email)) return email;
    } catch { /* fall through to the setup's own name */ }
  }
  return `sagentix-collector@${project}.iam.gserviceaccount.com`;
}

/** Only an ID-shaped value goes into a command; anything else becomes the placeholder. */
const safe = (v: string | undefined, placeholder: string, shape = /^[A-Za-z0-9._@:\/-]{1,200}$/) => (v && shape.test(v) ? v : placeholder);
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The Microsoft client ID the source signs in with: its own variable, else Entra's (the sources fall back to ENTRA_*). */
function msClient(source: string, env: NodeJS.ProcessEnv): string {
  const own = ({ intune: "INTUNE_CLIENT_ID", defender_endpoint: "DEFENDER_CLIENT_ID" } as Record<string, string>)[source];
  return safe((own && env[own]) || env.ENTRA_CLIENT_ID, "<CLIENT_ID>", GUID);
}

/** `az` grants one application permission by its name (looked up in the tenant, so no ID is typed), then admin consent. */
function msGrant(client: string, api: string, permission: string): string {
  return `APP=${client}; API=${api}; az ad app permission add --id "$APP" --api "$API" --api-permissions "$(az ad sp show --id "$API" --query "appRoles[?value=='${permission}'].id | [0]" -o tsv)=Role" && az ad app permission admin-consent --id "$APP"`;
}

export interface RemedyAt {
  /** The permission in the doctor's words (src/doctor.ts). */
  permission: string;
  env?: NodeJS.ProcessEnv;
  /** Google Cloud project, or Azure subscription, the refused call named. */
  project?: string;
  subscription?: string;
}

/**
 * The one command (or, for Google Workspace, the one scope to paste) that grants what a refused call lacked, or
 * undefined when the provider has no CLI for it. Read-only grants only, to the collector's own identity.
 */
export function remedyFor(source: string, at: RemedyAt): string | undefined {
  const env = at.env ?? {};
  switch (source) {
    case "entra": case "intune": {
      const p = graphPermission(at.permission);
      return p ? msGrant(msClient(source, env), GRAPH_APP, p) : undefined;
    }
    case "defender_endpoint": {
      const p = graphPermission(at.permission);
      if (!p) return undefined;
      const client = msClient(source, env);
      return `APP=${client}; API=$(az ad sp list --display-name WindowsDefenderATP --query "[0].appId" -o tsv); az ad app permission add --id "$APP" --api "$API" --api-permissions "$(az ad sp show --id "$API" --query "appRoles[?value=='${p}'].id | [0]" -o tsv)=Role" && az ad app permission admin-consent --id "$APP"`;
    }
    case "aws": {
      const role = roleName(env.AWS_ROLE_ARN);
      return role ? `aws iam attach-role-policy --role-name ${role} --policy-arn arn:aws:iam::aws:policy/SecurityAudit`
        : env.AWS_ACCESS_KEY_ID ? "aws iam attach-user-policy --user-name sagentix-collector --policy-arn arn:aws:iam::aws:policy/SecurityAudit"
        : "aws iam attach-role-policy --role-name sagentix-collector-readonly --policy-arn arn:aws:iam::aws:policy/SecurityAudit";
    }
    case "azure": {
      const client = safe(env.AZURE_CLIENT_ID, "<CLIENT_ID>", GUID);
      const sub = safe(at.subscription, "<SUBSCRIPTION_ID>", GUID);
      return `for R in Reader "Security Reader"; do az role assignment create --assignee ${client} --role "$R" --scope /subscriptions/${sub}; done`;
    }
    case "gcp": {
      const project = safe(at.project, "<PROJECT_ID>", /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/);
      const sa = gcpAccount(env, project);
      return `for R in roles/iam.securityReviewer roles/viewer; do gcloud projects add-iam-policy-binding ${project} --member=serviceAccount:${sa} --role=$R --condition=None; done`;
    }
    case "google_workspace": case "google_endpoints": {
      const scope = oauthScope(at.permission);
      return scope ? `${scope}   (add it to the service account's client ID at ${DWD_PAGE})` : undefined;
    }
    default: return undefined;
  }
}
