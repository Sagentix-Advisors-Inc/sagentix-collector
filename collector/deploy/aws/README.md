# Run the collector inside your own AWS account

Two AWS CloudFormation templates put the collector in an Amazon Web Services (AWS) account you own. It runs once a day on AWS Fargate, reads settings with a read-only role you control, signs the results and sends them out over Hypertext Transfer Protocol Secure (HTTPS). Plan for 30 minutes. You need collector 0.7.0 or later.

| Template | Where | What it makes |
|---|---|---|
| `sagentix-collector.yaml` | one account: the only one, or the organization's management or delegated administrator account | the read-only role, the daily task, its log, an empty secret for the signing key, a security group |
| `member-role.yaml` | every other account of the organization, if you have one | the read-only role the collector assumes there |

## Set it up

1. **Make the signing key** on your own computer, with Node.js 24 or later: `npx @sagentix-inc/evidence-collector keygen --out sagentix-collector.pem`. In Sagentix Comply, open **Connect your environment**, register the public key it prints, and note the key's ID.
2. **Create the stack.** In the CloudFormation console, choose "Create stack", upload `sagentix-collector.yaml`, and fill in the address of your Sagentix Comply, the key ID, a network and the regions to read. Tick the box that lets CloudFormation create Identity and Access Management (IAM) roles.
3. **Pick a network with a way out.** Use private subnets behind a network address translation (NAT) gateway and leave the public address off. With public subnets only, set "Give the task a public address" to ENABLED; nothing can connect in either way, since the security group has no inbound rule.
4. **Put the private key in the secret**, then delete the file:

   ```sh
   aws secretsmanager put-secret-value --secret-id <SigningKeySecret> --secret-string file://sagentix-collector.pem
   rm sagentix-collector.pem
   ```

   `<SigningKeySecret>` is in the stack's outputs. A task started before this step fails, because the secret is still empty.
5. **Run it once.** Paste the stack's `RunNow` output into AWS CloudShell. The log group in the outputs shows what the run does, and the results reach Sagentix Comply when it ends.

## Say which account is production

An auditor wants to know which environment a result came from. Name each account in "What each account is for" (`111122223333=production,444455556666=staging`), or tag accounts and resources with `Environment`. A resource's own tag wins over its account, and the list wins over an account's tag. The collector keeps four words: production, staging, test and other. Development, quality assurance and load-test names count as test.

Two checks use them. `aws.prod_own_account` fails when production shares an account with another environment; `aws.prod_snapshots_stay` fails when a production database snapshot is shared with a non-production account or made public.

## Read a whole organization

1. Create the stack in the management account or a delegated administrator: only those may list the accounts. Give "Role to use in every account of the organization" the name `sagentix-collector-readonly`.
2. In the CloudFormation console, choose "StackSets", "Create StackSet", "Service-managed permissions", and upload `member-role.yaml`. Give it the `ReadRoleArn` output. Deploy to the organization, in one region (IAM roles have none), with automatic deployment on, so that a new account gets the role too.
3. CloudFormation never deploys a StackSet to the management account, so do one thing more if the collector runs in a delegated administrator account: create an ordinary stack from `member-role.yaml` in the management account. If the collector runs in the management account, it reads that one with its own role.

An account without the role comes back as skipped, with the reason, and the others are still read.

## Every permission, and why

| Role | Permission | Why |
|---|---|---|
| Read role (the collector holds it) | `SecurityAudit`, AWS's managed policy for auditors | every read the checks make, but one |
| | `ViewOnlyAccess`, AWS's managed read-only policy | `backup:ListRestoreJobs`, which `SecurityAudit` lacks: the check that a restore was tested |
| | `sts:AssumeRole` on one role name | only with an organization: the read-only role in each account |
| Start role (Amazon Elastic Container Service (ECS) holds it; the container never does) | `logs:CreateLogStream`, `logs:PutLogEvents` on one log group | the collector's own log |
| | `secretsmanager:GetSecretValue` on one secret | hands the signing key to the container when it starts |
| Schedule role (EventBridge Scheduler holds it) | `ecs:RunTask` on this task, in this cluster | the daily run |
| | `iam:PassRole` on the two roles above, to ECS only | ECS needs them to start the task |

Neither managed policy can read an object in a bucket, a secret or a database row (AWS Managed Policy Reference, versions v96 and v50, edited 2026-12-09, read 2026-12-14). `SecurityAudit` is wider than the collector needs: it can, for one, download a database's log files. The collector never asks for them. It refuses, in its own code, any call whose name does not start with Get, List or Describe, apart from the three named in `src/sources/aws/api.ts`.

The task runs as user 10001 with a read-only root file system and no Linux capability. It can write two folders, both gone when it ends.

## Update it, or take it away

Update the stack with the new image digest from Sagentix Comply. The image is named by digest, so it never changes on its own; `collector/RELEASING.md` shows how to check its signature first.

To stop, revoke the key in Sagentix Comply, delete the StackSet if you made one, then delete the stack.

Because the task keeps nothing between runs, a connector's last state is not carried from one run to the next. The run report in Sagentix Comply still names every refused call.

## Check the templates yourself

```sh
pip install --require-hashes -r ci-tools.lock.txt
cfn-lint *.yaml && python test_templates.py
```

Sources, all read 2026-12-14: the AWS CloudFormation Template Reference for each resource; Amazon ECS Developer Guide, "Amazon ECS task IAM role", "Use bind mounts with Amazon ECS" and "Amazon ECS task networking options for Fargate"; EventBridge Scheduler User Guide, "Confused deputy prevention"; CloudFormation User Guide, "Create CloudFormation StackSets with service-managed permissions".
