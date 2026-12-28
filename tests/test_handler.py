"""Tests for the Lambda entry point, with a stand-in for boto3 so nothing touches AWS."""
import importlib
import json
import sys
import types

import pytest

from mapping import MappingError
from test_notifier import FakeDynamo, FakeSNS
from test_reconciler import FakeIdentityStore, FakeSSO

TARGET = "111122223333"
TOPIC = "arn:aws:sns:eu-north-1:111122223333:henz-iga-reconciler-alerts"
RO = "arn:aws:iam::aws:policy/ReadOnlyAccess"


class HandlerSSO(FakeSSO):
    def list_instances(self):
        return {"Instances": [{"InstanceArn": "arn:aws:sso:::instance/ssoins-1", "IdentityStoreId": "d-1"}]}


class FakeSTS:
    def get_caller_identity(self):
        return {"Account": "999999999999"}


def write_config(tmp_path, policy=RO, group="AWS-IT-ReadOnly"):
    mapping = tmp_path / "mapping.json"
    allow = tmp_path / "allow.json"
    mapping.write_text(json.dumps({
        "version": 1, "managed_tag": {"key": "managed-by", "value": "henz-iga"},
        "mappings": [{"group": group, "permission_set": {
            "name": "Henz-IT-ReadOnly", "session_duration": "PT8H", "managed_policies": [policy]}}],
    }))
    allow.write_text(json.dumps({"version": 1, "policies": {
        RO: {"tier": "standard", "max_session_duration": "PT8H", "reason": "View only access"}}}))
    return mapping, allow


@pytest.fixture
def aws(monkeypatch, tmp_path):
    clients = {"sso-admin": HandlerSSO(), "identitystore": FakeIdentityStore({"AWS-IT-ReadOnly": "grp-1"}),
               "sns": FakeSNS(), "dynamodb": FakeDynamo(), "sts": FakeSTS()}
    created = []
    fake_boto3 = types.ModuleType("boto3")

    def client(name, *a, **k):
        created.append(name)
        return clients[name]

    fake_boto3.client = client
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)
    sys.modules.pop("handler", None)
    handler = importlib.import_module("handler")

    mapping, allow = write_config(tmp_path)
    for key, value in {"DRY_RUN": "false", "TARGET_ACCOUNT_ID": TARGET, "MAPPING_PATH": str(mapping),
                       "ALLOWLIST_PATH": str(allow), "ALERT_TOPIC_ARN": TOPIC,
                       "ALERT_TABLE": "henz-iga-alerts", "ALERT_REMINDER_HOURS": "24"}.items():
        monkeypatch.setenv(key, value)
    yield types.SimpleNamespace(handler=handler, clients=clients, created=created, tmp=tmp_path, mp=monkeypatch)
    sys.modules.pop("handler", None)


def test_happy_path_creates_access_and_sends_one_email(aws):
    summary = aws.handler.handler({}, None)
    assert summary["errors"] == 0 and summary["groups_in_mapping"] == 1
    assert len(aws.clients["sso-admin"].assignments) == 1
    (mail,) = aws.clients["sns"].published
    assert "1 access granted" in mail["Subject"] and "Henz-IT-ReadOnly" in mail["Message"]


def test_second_run_sends_nothing(aws):
    aws.handler.handler({}, None)
    aws.handler.handler({}, None)
    assert len(aws.clients["sns"].published) == 1


def test_target_account_comes_from_the_setting_not_the_caller(aws):
    aws.handler.handler({}, None)
    assert aws.clients["sso-admin"].assignments[0]["AccountId"] == TARGET


def test_invalid_mapping_stops_before_aws_and_emails_the_problem(aws):
    mapping, allow = write_config(aws.tmp, policy="arn:aws:iam::aws:policy/AdministratorAccess")
    aws.mp.setenv("MAPPING_PATH", str(mapping))
    aws.mp.setenv("ALLOWLIST_PATH", str(allow))
    with pytest.raises(MappingError):
        aws.handler.handler({}, None)
    assert "sso-admin" not in aws.created                   # no AWS call was made
    (mail,) = aws.clients["sns"].published
    assert "MAPPING_INVALID" in mail["Message"] and "not in the policy allow-list" in mail["Message"]


def test_error_finding_fails_the_run_and_still_emails(aws):
    aws.clients["sso-admin"].permission_sets["arn:aws:sso:::permissionSet/ssoins-1/ps-x"] = {
        "Name": "Henz-IT-ReadOnly", "Tags": [], "Policies": set(), "Description": None}
    with pytest.raises(RuntimeError):
        aws.handler.handler({}, None)
    (mail,) = aws.clients["sns"].published
    assert "PERMISSION_SET_NOT_OWNED" in mail["Message"]


def test_without_a_topic_no_alert_clients_are_created(aws):
    aws.mp.setenv("ALERT_TOPIC_ARN", "")
    aws.handler.handler({}, None)
    assert "sns" not in aws.created and "dynamodb" not in aws.created
    assert aws.clients["sns"].published == []


def test_bad_target_account_is_refused(aws):
    aws.mp.setenv("TARGET_ACCOUNT_ID", "12345")
    with pytest.raises(RuntimeError):
        aws.handler.handler({}, None)


def test_dry_run_changes_nothing(aws):
    aws.mp.setenv("DRY_RUN", "true")
    summary = aws.handler.handler({}, None)
    assert summary["dry_run"] is True
    assert aws.clients["sso-admin"].assignments == []
    assert aws.clients["sns"].published == []              # previews are not alerts
