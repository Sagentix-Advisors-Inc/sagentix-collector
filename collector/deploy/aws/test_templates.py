#!/usr/bin/env python3
"""What the AWS deployment kit promises, held against its two templates: the collector reads and cannot write, nothing
connects in, no secret sits in a template, and the task passes the checks the collector itself makes of other people's
tasks (aws.ecs_*). cfn-lint checks the grammar; this checks the promises. Run: python3 collector/deploy/aws/test_templates.py"""
import json
import re
import unittest
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
COLLECTOR = HERE.parents[1]


class Loader(yaml.SafeLoader):
    """CloudFormation's short tags (!Ref, !Sub, …) as {"Ref": …}, {"Sub": …}."""


def _tag(loader, suffix, node):
    v = loader.construct_scalar(node) if isinstance(node, yaml.ScalarNode) else \
        loader.construct_sequence(node, deep=True) if isinstance(node, yaml.SequenceNode) else loader.construct_mapping(node, deep=True)
    return {suffix: v}


Loader.add_multi_constructor("!", _tag)
KIT, MEMBER = (yaml.load((HERE / f).read_text(), Loader) for f in ("sagentix-collector.yaml", "member-role.yaml"))
R = KIT["Resources"]
CONTAINER = R["Task"]["Properties"]["ContainerDefinitions"][0]


def statements(role):
    out = []
    for p in role["Properties"].get("Policies", []):
        p = p["If"][1] if "If" in p else p
        out += p["PolicyDocument"]["Statement"]
    return out


def actions(role):
    return sorted(a for s in statements(role) for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"]))


class Reads(unittest.TestCase):
    def test_the_collectors_role_holds_two_read_only_policies_and_can_only_assume_its_own_role_elsewhere(self):
        for role in (R["ReadRole"], MEMBER["Resources"]["ReadRole"]):
            self.assertEqual([a["Sub"].split("policy/")[1] for a in role["Properties"]["ManagedPolicyArns"]], ["SecurityAudit", "job-function/ViewOnlyAccess"])
        self.assertEqual(actions(R["ReadRole"]), ["sts:AssumeRole"])
        self.assertTrue(statements(R["ReadRole"])[0]["Resource"]["Sub"].endswith(":iam::*:role/${OrganizationRoleName}"))
        self.assertEqual(actions(MEMBER["Resources"]["ReadRole"]), [])

    def test_every_other_permission_is_one_of_five(self):
        self.assertEqual(actions(R["StartRole"]), ["logs:CreateLogStream", "logs:PutLogEvents", "secretsmanager:GetSecretValue"])
        self.assertEqual(actions(R["ScheduleRole"]), ["ecs:RunTask", "iam:PassRole"])
        for name in ("StartRole", "ScheduleRole"):
            for s in statements(R[name]):
                self.assertNotIn("*", json.dumps(s["Resource"]), name)

    def test_nobody_outside_the_account_can_take_a_role(self):
        for name in ("ReadRole", "StartRole", "ScheduleRole"):
            trust = R[name]["Properties"]["AssumeRolePolicyDocument"]["Statement"]
            self.assertEqual(len(trust), 1)
            self.assertEqual(trust[0]["Condition"]["StringEquals"]["aws:SourceAccount"], {"Ref": "AWS::AccountId"}, name)
        self.assertEqual(MEMBER["Resources"]["ReadRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Principal"], {"AWS": {"Ref": "CollectorRoleArn"}})


class Network(unittest.TestCase):
    def test_https_out_and_nothing_in(self):
        g = R["OutboundOnly"]["Properties"]
        self.assertNotIn("SecurityGroupIngress", g)
        self.assertEqual({(e["IpProtocol"], e["FromPort"], e["ToPort"]) for e in g["SecurityGroupEgress"]}, {("tcp", 443, 443)})
        self.assertFalse([k for k, v in R.items() if "Ingress" in v["Type"]])
        self.assertNotIn("PortMappings", CONTAINER)

    def test_the_task_has_no_public_address_unless_asked(self):
        self.assertEqual(KIT["Parameters"]["AssignPublicIp"]["Default"], "DISABLED")


class Task(unittest.TestCase):
    def test_it_passes_the_checks_the_collector_makes_of_other_tasks(self):
        t = R["Task"]["Properties"]
        self.assertFalse(CONTAINER.get("Privileged"))
        self.assertEqual(CONTAINER["User"], "10001:10001")
        self.assertIs(CONTAINER["ReadonlyRootFilesystem"], True)
        self.assertEqual(CONTAINER["LinuxParameters"]["Capabilities"], {"Drop": ["ALL"]})
        self.assertEqual(CONTAINER["LogConfiguration"]["LogDriver"], "awslogs")
        self.assertEqual((t["NetworkMode"], t.get("PidMode"), t.get("IpcMode")), ("awsvpc", None, None))

    def test_it_writes_only_where_the_image_declares_a_volume(self):
        declared = json.loads(re.search(r"^VOLUME (\[.*\])$", (COLLECTOR / "runner/Dockerfile").read_text(), re.M).group(1))
        self.assertEqual(sorted(m["ContainerPath"] for m in CONTAINER["MountPoints"]), sorted(declared))
        self.assertIn(CONTAINER["WorkingDirectory"], declared)

    def test_the_command_uses_options_the_collector_has(self):
        src = (COLLECTOR / "src/sources/aws.ts").read_text()
        flags = set(re.findall(r"--(aws-[a-z-]+)=", json.dumps(CONTAINER["Command"])))
        self.assertEqual(flags, {"aws-regions", "aws-environment-tag", "aws-environments", "aws-org-role"})
        for f in flags:
            self.assertIn(f'"{f}": {{', src)


class Secrets(unittest.TestCase):
    def test_the_signing_key_is_in_neither_the_template_nor_its_parameters(self):
        self.assertEqual(set(R["SigningKey"]["Properties"]), {"Description"})
        self.assertEqual(CONTAINER["Secrets"], [{"Name": "SAGENTIX_COLLECTOR_KEY", "ValueFrom": {"Ref": "SigningKey"}}])
        self.assertEqual([e["Name"] for e in CONTAINER["Environment"]], ["HOME"])
        for p in KIT["Parameters"]:
            self.assertNotRegex(p, r"(?i)secret|password|token|private")


class Image(unittest.TestCase):
    def test_it_is_named_by_digest(self):
        p = KIT["Parameters"]["CollectorImage"]
        good = "ghcr.io/sagentix-advisors-inc/sagentix-collector-runner@sha256:" + "a" * 64
        self.assertRegex(good, p["AllowedPattern"])
        self.assertNotRegex(good.split("@")[0] + ":latest", p["AllowedPattern"])
        self.assertNotRegex(good.replace("sagentix-advisors-inc", "someone"), p["AllowedPattern"])
        if "Default" in p:
            self.assertRegex(p["Default"], p["AllowedPattern"])


if __name__ == "__main__":
    unittest.main()
