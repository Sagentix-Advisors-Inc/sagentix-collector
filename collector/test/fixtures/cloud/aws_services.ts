// Fixtures for the AWS checks of 2026-12-14 (src/sources/aws/services.ts and databases.ts), written from the response
// syntax of each API Reference page named in those files (read 2026-12-14). No test bed holds these services, so they are
// not recorded replies, apart from the shapes checked against Sagentix's own account that day: Route 53's zones, DNSSEC
// status and domains, CloudFormation's stacks, the RDS parameter reads and the load balancer TLS policies.
// Names are made up. A client secret and a RADIUS shared secret are here on purpose: a test proves neither reaches a result.
import type { AwsRequest } from "../../../src/sources/aws/api.ts";
import type { HttpReply } from "../../../src/sources/shared-cloud.ts";
import { inDays } from "../../helpers.ts";

type Route = HttpReply | ((req: AwsRequest) => HttpReply);
const ACCT = "111122223333", R = "us-east-1";
const xml = (body: string, status = 200): HttpReply => ({ status, headers: { "content-type": "text/xml" }, body: `<?xml version="1.0" encoding="UTF-8"?>${body}` });
const json = (o: unknown, status = 200): HttpReply => ({ status, headers: { "content-type": "application/x-amz-json-1.1" }, body: JSON.stringify(o) });
/** `<ActionResponse><ActionResult>…`, the shape of every query-protocol reply. */
export const reply = (action: string, body: string) => xml(`<${action}Response><${action}Result>${body}</${action}Result><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></${action}Response>`);

export const CLIENT_SECRET = "1example23456789cognitoclientsecret", RADIUS_SECRET = "radius-shared-secret-value", ENV_SECRET = "hunter2-in-plain-text";
export const POOL = `arn:aws:cognito-idp:${R}:${ACCT}:userpool/us-east-1_AbC`;
export const TASKDEF = `arn:aws:ecs:${R}:${ACCT}:task-definition/web:7`;
export const ALB = `arn:aws:elasticloadbalancing:${R}:${ACCT}:loadbalancer/app/web/50dc6c495c0c9188`;
export const IDC = "arn:aws:sso:::instance/ssoins-1234567890abcdef";
export const STACK = `arn:aws:cloudformation:${R}:${ACCT}:stack/network/1a2b`;

export const permissionSet = (duration?: string) => json({ PermissionSet: { Name: "Admin", PermissionSetArn: "arn:aws:sso:::permissionSet/ssoins-1/ps-1", ...(duration ? { SessionDuration: duration } : {}) } });
export const userPool = (over: Record<string, unknown> = {}) => json({ UserPool: { Id: "us-east-1_AbC", Name: "customers", MfaConfiguration: "ON", DeletionProtection: "ACTIVE", UserPoolTier: "PLUS",
  Policies: { PasswordPolicy: { MinimumLength: 14, RequireLowercase: true, RequireNumbers: true, RequireSymbols: true, RequireUppercase: true, TemporaryPasswordValidityDays: 3 }, SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } },
  UserPoolAddOns: { AdvancedSecurityMode: "ENFORCED" }, ...over } });
export const poolClient = (over: Record<string, unknown> = {}) => json({ UserPoolClient: { ClientId: "c1", ClientName: "web", ClientSecret: CLIENT_SECRET, AccessTokenValidity: 60, IdTokenValidity: 60, RefreshTokenValidity: 7,
  TokenValidityUnits: { AccessToken: "minutes", IdToken: "minutes", RefreshToken: "days" }, EnableTokenRevocation: true, ...over } });
export const taskDef = (container: Record<string, unknown> = {}, task: Record<string, unknown> = {}) => json({ taskDefinition: { taskDefinitionArn: TASKDEF, family: "web", revision: 7, networkMode: "awsvpc", requiresCompatibilities: ["FARGATE"],
  containerDefinitions: [{ name: "app", image: "app:1", privileged: false, user: "10001:10001", readonlyRootFilesystem: true, environment: [{ name: "LOG_LEVEL", value: "info" }],
    secrets: [{ name: "DB_PASSWORD", valueFrom: `arn:aws:secretsmanager:${R}:${ACCT}:secret:db` }], logConfiguration: { logDriver: "awslogs", options: {} }, ...container }], ...task } });
export const ecsService = (assignPublicIp: string) => json({ failures: [], services: [{ serviceArn: `arn:aws:ecs:${R}:${ACCT}:service/prod/web`, serviceName: "web", taskDefinition: TASKDEF, launchType: "FARGATE",
  networkConfiguration: { awsvpcConfiguration: { subnets: ["subnet-1"], securityGroups: ["sg-1"], assignPublicIp } } }] });

export const REDIRECT = "<member><Type>redirect</Type><RedirectConfig><Protocol>HTTPS</Protocol><Port>443</Port><StatusCode>HTTP_301</StatusCode></RedirectConfig></member>";
export const FORWARD = "<member><Type>forward</Type><TargetGroupArn>tg</TargetGroupArn></member>";
export const rules = (...actions: string[]) => reply("DescribeRules", `<Rules>${actions.map((a, i) => `<member><RuleArn>rule/${i}</RuleArn><Priority>${i}</Priority><Actions>${a}</Actions></member>`).join("")}</Rules>`);
export const listeners = (policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09") => reply("DescribeListeners", `<Listeners><member><ListenerArn>listener/80</ListenerArn><Protocol>HTTP</Protocol><Port>80</Port><DefaultActions>${REDIRECT}</DefaultActions></member><member><ListenerArn>listener/443</ListenerArn><Protocol>HTTPS</Protocol><Port>443</Port><SslPolicy>${policy}</SslPolicy><DefaultActions>${FORWARD}</DefaultActions></member></Listeners>`);
export const lbAttributes = (logs: boolean, del: boolean) => reply("DescribeLoadBalancerAttributes", `<Attributes><member><Key>access_logs.s3.enabled</Key><Value>${logs}</Value></member><member><Key>deletion_protection.enabled</Key><Value>${del}</Value></member></Attributes>`);
export const lbs = (type = "application", arn = ALB) => reply("DescribeLoadBalancers", `<LoadBalancers><member><LoadBalancerArn>${arn}</LoadBalancerArn><Scheme>internet-facing</Scheme><Type>${type}</Type><State><Code>active</Code></State></member></LoadBalancers>`);

export const dnssec = (s: string) => xml(`<GetDNSSECResponse><Status><ServeSignature>${s}</ServeSignature></Status><KeySigningKeys/></GetDNSSECResponse>`);
export const domains = (...d: { DomainName: string; AutoRenew: boolean; TransferLock: boolean }[]) => json({ Domains: d });
export const stack = (protect: boolean, drift: string, checked?: string, more = "") => reply("DescribeStacks", `<Stacks><member><StackName>network</StackName><StackId>${STACK}</StackId><StackStatus>CREATE_COMPLETE</StackStatus><EnableTerminationProtection>${protect}</EnableTerminationProtection>${more}<DriftInformation><StackDriftStatus>${drift}</StackDriftStatus>${checked ? `<LastCheckTimestamp>${checked}</LastCheckTimestamp>` : ""}</DriftInformation></member></Stacks>`);

export const workspace = (root: boolean, user: boolean) => json({ Workspaces: [{ WorkspaceId: "ws-1", DirectoryId: "d-1", UserName: "jane.doe", State: "AVAILABLE", RootVolumeEncryptionEnabled: root, UserVolumeEncryptionEnabled: user }] });
export const wsDirectory = (over: Record<string, unknown> = {}) => json({ Directories: [{ DirectoryId: "d-1", DirectoryType: "AD_CONNECTOR", State: "REGISTERED", CustomerUserName: "svc.join", ipGroupIds: ["wsipg-1"],
  WorkspaceCreationProperties: { EnableMaintenanceMode: true }, SamlProperties: { Status: "DISABLED" }, ...over }] });
export const directory = (radius?: string) => json({ DirectoryDescriptions: [{ DirectoryId: "d-1", Type: "ADConnector", ...(radius ? { RadiusStatus: radius, RadiusSettings: { SharedSecret: RADIUS_SECRET } } : {}) }] });

export const parameter = (name: string, value?: string) => reply("DescribeDBParameters", `<Parameters><Parameter><ParameterName>${name}</ParameterName>${value === undefined ? "" : `<ParameterValue>${value}</ParameterValue>`}</Parameter></Parameters>`);
export const snapshots = (...ids: string[]) => reply("DescribeDBSnapshots", `<DBSnapshots>${ids.map((id) => `<DBSnapshot><DBSnapshotIdentifier>${id}</DBSnapshotIdentifier><DBInstanceIdentifier>db1</DBInstanceIdentifier><SnapshotType>manual</SnapshotType><DBSnapshotArn>arn:aws:rds:${R}:${ACCT}:snapshot:${id}</DBSnapshotArn></DBSnapshot>`).join("")}</DBSnapshots>`);
export const restorableBy = (...accounts: string[]) => reply("DescribeDBSnapshotAttributes", `<DBSnapshotAttributesResult><DBSnapshotIdentifier>s1</DBSnapshotIdentifier><DBSnapshotAttributes><DBSnapshotAttribute><AttributeName>restore</AttributeName><AttributeValues>${accounts.map((a) => `<AttributeValue>${a}</AttributeValue>`).join("")}</AttributeValues></DBSnapshotAttribute></DBSnapshotAttributes></DBSnapshotAttributesResult>`);
export const tagged = (o: Record<string, string>) => json({ PaginationToken: "", ResourceTagMappingList: Object.entries(o).map(([arn, v]) => ({ ResourceARN: arn, Tags: [{ Key: "Environment", Value: v }] })) });

// The filter patterns AWS prescribes (securityhub/latest/userguide/cloudwatch-controls.html, read 2026-12-14).
const IAM_NAMES = ["DeleteGroupPolicy", "DeleteRolePolicy", "DeleteUserPolicy", "PutGroupPolicy", "PutRolePolicy", "PutUserPolicy", "CreatePolicy", "DeletePolicy", "CreatePolicyVersion", "DeletePolicyVersion",
  "AttachRolePolicy", "DetachRolePolicy", "AttachUserPolicy", "DetachUserPolicy", "AttachGroupPolicy", "DetachGroupPolicy"];
export const PATTERNS: Record<string, string> = {
  RootUse: '{$.userIdentity.type="Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !="AwsServiceEvent"}',
  IamChanges: `{($.eventSource=iam.amazonaws.com) && (${IAM_NAMES.map((n) => `($.eventName=${n})`).join(" || ")})}`,
  SigninFailures: '{($.eventName=ConsoleLogin) && ($.errorMessage="Failed authentication")}',
};
export const metricFilters = (p: Record<string, string> = PATTERNS) => json({ metricFilters: Object.entries(p).map(([n, filterPattern]) => ({ filterName: n, filterPattern, logGroupName: "trail", metricTransformations: [{ metricName: n, metricNamespace: "LogMetrics", metricValue: "1" }] })) });
export const TOPIC = `arn:aws:sns:${R}:${ACCT}:security`;
export const alarms = (names: string[] = Object.keys(PATTERNS), o: { enabled?: boolean; math?: boolean } = {}) => reply("DescribeAlarms", `<MetricAlarms>${names.map((n) => `<member><AlarmName>${n}</AlarmName><ActionsEnabled>${o.enabled ?? true}</ActionsEnabled><AlarmActions><member>${TOPIC}</member></AlarmActions>${o.math
  ? `<Metrics><member><Id>m1</Id><MetricStat><Metric><Namespace>LogMetrics</Namespace><MetricName>${n}</MetricName></Metric></MetricStat></member></Metrics>` : `<MetricName>${n}</MetricName><Namespace>LogMetrics</Namespace>`}</member>`).join("")}</MetricAlarms>`);
export const topic = (confirmed: number) => reply("GetTopicAttributes", `<Attributes><entry><key>SubscriptionsConfirmed</key><value>${confirmed}</value></entry><entry><key>TopicArn</key><value>${TOPIC}</value></entry></Attributes>`);

// aws.accounts (2026-12-17): Identity Center users and assignments. Shapes from the response syntax and samples of
// docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_ListUsers.html, API_User.html and
// API_ListGroupMemberships.html, and docs.aws.amazon.com/singlesignon/latest/APIReference/API_ListAccountAssignments.html,
// API_ListAccountsForProvisionedPermissionSet.html and API_ListManagedPoliciesInPermissionSet.html, read 2026-12-17.
export const PS_ADMIN = "arn:aws:sso:::permissionSet/ssoins-1/ps-1", IC_USER_1 = "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111", IC_USER_2 = "a1b2c3d4-5678-90ab-cdef-EXAMPLE55555";
export const IC_GROUP = "a1b2c3d4-5678-90ab-cdef-EXAMPLE22222", MEMBER_ACCT = "444455556666";
export const icUser = (id: string, userName: string, email: string, display: string, status?: "ENABLED" | "DISABLED") => ({
  IdentityStoreId: "d-9", UserId: id, UserArn: `arn:aws:identitystore:::user/${id}`, Revision: "1699564800000", UserName: userName, DisplayName: display,
  Name: { GivenName: display.split(" ")[0], FamilyName: display.split(" ")[1] }, Emails: [{ Value: email, Type: "work", Primary: true }], ...(status ? { UserStatus: status } : {}) });
export const IC_USERS = [icUser(IC_USER_1, "john_doe", "john.doe@example.com", "John Doe", "ENABLED"), icUser(IC_USER_2, "mary_major", "mary.major@example.org", "Mary Major", "DISABLED")];

/** One of each service, configured so that every check passes. Keyed "<service> <action>" like strong(). */
export function serviceRoutes(): Record<string, Route> {
  return {
    "sso ListInstances": json({ Instances: [{ InstanceArn: IDC, IdentityStoreId: "d-9", OwnerAccountId: ACCT, Status: "ACTIVE" }] }),
    "sso ListPermissionSets": json({ PermissionSets: ["arn:aws:sso:::permissionSet/ssoins-1/ps-1"] }),
    "sso DescribePermissionSet": permissionSet("PT4H"),
    "identitystore ListUsers": json({ Users: IC_USERS }),
    "sso ListManagedPoliciesInPermissionSet": json({ AttachedManagedPolicies: [{ Arn: "arn:aws:iam::aws:policy/AdministratorAccess", Name: "AdministratorAccess" }] }),
    "sso ListAccountsForProvisionedPermissionSet": json({ AccountIds: [ACCT, MEMBER_ACCT] }),
    "sso ListAccountAssignments": (req) => json({ AccountAssignments: JSON.parse(req.body).AccountId === ACCT
      ? [{ AccountId: ACCT, PermissionSetArn: PS_ADMIN, PrincipalType: "USER", PrincipalId: IC_USER_1 }]
      : [{ AccountId: MEMBER_ACCT, PermissionSetArn: PS_ADMIN, PrincipalType: "GROUP", PrincipalId: IC_GROUP }] }),
    "identitystore ListGroupMemberships": json({ GroupMemberships: [{ IdentityStoreId: "d-9", MembershipId: "a1b2c3d4-5678-90ab-cdef-EXAMPLE33333", GroupId: IC_GROUP, MemberId: { UserId: IC_USER_2 } }] }),
    "cognito-idp ListUserPools": json({ UserPools: [{ Id: "us-east-1_AbC", Name: "customers" }] }),
    "cognito-idp DescribeUserPool": userPool(),
    "cognito-idp ListUserPoolClients": json({ UserPoolClients: [{ ClientId: "c1", ClientName: "web", UserPoolId: "us-east-1_AbC" }] }),
    "cognito-idp DescribeUserPoolClient": poolClient(),
    "ecs ListClusters": json({ clusterArns: [`arn:aws:ecs:${R}:${ACCT}:cluster/prod`] }),
    "ecs ListServices": json({ serviceArns: [`arn:aws:ecs:${R}:${ACCT}:service/prod/web`] }),
    "ecs DescribeServices": ecsService("DISABLED"),
    "ecs ListTasks": json({ taskArns: [] }),
    "ecs DescribeTaskDefinition": taskDef(),
    "elasticloadbalancing DescribeLoadBalancers": lbs(),
    "elasticloadbalancing DescribeLoadBalancerAttributes": lbAttributes(true, true),
    "elasticloadbalancing DescribeListeners": listeners(),
    "elasticloadbalancing DescribeRules": rules(REDIRECT),
    "elasticloadbalancing DescribeSSLPolicies": reply("DescribeSSLPolicies", `<SslPolicies><member><Name>ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09</Name><SslProtocols><member>TLSv1.2</member><member>TLSv1.3</member></SslProtocols></member><member><Name>ELBSecurityPolicy-2016-08</Name><SslProtocols><member>TLSv1</member><member>TLSv1.1</member><member>TLSv1.2</member></SslProtocols></member></SslPolicies>`),
    "route53 GET /2013-04-01/hostedzone": xml(`<ListHostedZonesResponse><HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone><HostedZone><Id>/hostedzone/Z2</Id><Name>internal.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone></HostedZones><IsTruncated>false</IsTruncated><MaxItems>100</MaxItems></ListHostedZonesResponse>`),
    "route53 GET /2013-04-01/hostedzone/Z1/dnssec": dnssec("SIGNING"),
    "route53 GET /2013-04-01/queryloggingconfig": xml(`<ListQueryLoggingConfigsResponse><QueryLoggingConfigs><QueryLoggingConfig><Id>q1</Id><HostedZoneId>Z1</HostedZoneId><CloudWatchLogsLogGroupArn>arn:aws:logs:us-east-1:${ACCT}:log-group:dns:*</CloudWatchLogsLogGroupArn></QueryLoggingConfig></QueryLoggingConfigs></ListQueryLoggingConfigsResponse>`),
    "route53domains ListDomains": domains({ DomainName: "example.com", AutoRenew: true, TransferLock: true }),
    "cloudformation DescribeStacks": stack(true, "IN_SYNC", inDays(-10)),
    "workspaces DescribeWorkspaces": workspace(true, true),
    "workspaces DescribeWorkspaceDirectories": wsDirectory(),
    "ds DescribeDirectories": directory("Completed"),
    "rds DescribeDBClusters": reply("DescribeDBClusters", "<DBClusters/>"),
    "rds DescribeDBParameters": parameter("require_secure_transport", "1"),
    "rds DescribeDBSnapshots": snapshots("s1"),
    "rds DescribeDBClusterSnapshots": reply("DescribeDBClusterSnapshots", "<DBClusterSnapshots/>"),
    "rds DescribeDBSnapshotAttributes": restorableBy(),
    "tagging GetResources": tagged({ [`arn:aws:rds:${R}:${ACCT}:db:db1`]: "production" }),
    "logs DescribeMetricFilters": metricFilters(),
    "monitoring DescribeAlarms": alarms(),
    "sns GetTopicAttributes": topic(1),
  };
}
