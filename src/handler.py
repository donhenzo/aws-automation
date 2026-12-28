"""Lambda entrypoint. DRY_RUN defaults to true; only the string "false" turns real changes on."""
from __future__ import annotations

import json
import logging
import os
import re

import boto3

from allowlist import load_checked_mapping
from mapping import MappingError
from notifier import Notifier
from reconciler import Reconciler

logger = logging.getLogger()
logger.setLevel(logging.INFO)

_LEVELS = {"error": logging.ERROR, "warning": logging.WARNING}


def _make_notifier() -> Notifier:
    """Email alerts are on only when Terraform has set ALERT_TOPIC_ARN."""
    topic = os.environ.get("ALERT_TOPIC_ARN", "").strip()
    if not topic:
        return Notifier()
    return Notifier(
        sns=boto3.client("sns"),
        dynamodb=boto3.client("dynamodb"),
        topic_arn=topic,
        table=os.environ.get("ALERT_TABLE", "").strip(),
        reminder_hours=int(os.environ.get("ALERT_REMINDER_HOURS", "24")),
    )


def _safe_notify(notifier: Notifier, findings: list, dry_run: bool, account_id: str) -> list:
    """Send the alert email. Never raises, so an alert problem cannot hide the real result."""
    try:
        return notifier.notify(findings, dry_run=dry_run, account_id=account_id)
    except Exception as exc:  # pragma: no cover - the notifier already catches its own errors
        extra = {"layer": 1, "severity": "error", "code": "NOTIFY_FAILED", "group": "*",
                 "message": f"Alert email step failed: {type(exc).__name__}: {exc}", "action": "none", "dry_run": dry_run}
        return [extra]


def _log(findings: list) -> None:
    for finding in findings:
        logger.log(_LEVELS.get(finding["severity"], logging.INFO), json.dumps(finding))


def handler(event, context):
    dry_run = os.environ.get("DRY_RUN", "true").strip().lower() != "false"
    here = os.path.dirname(__file__)
    path = os.environ.get("MAPPING_PATH", os.path.join(here, "mapping.json"))
    allowlist_path = os.environ.get("ALLOWLIST_PATH", os.path.join(here, "policy-allowlist.json"))
    target = os.environ.get("TARGET_ACCOUNT_ID", "").strip()

    notifier = _make_notifier()

    try:
        mapping = load_checked_mapping(path, allowlist_path)
    except MappingError as exc:
        invalid = {"layer": 1, "severity": "error", "code": "MAPPING_INVALID", "group": "*",
                   "message": "; ".join(exc.problems), "action": "none", "dry_run": dry_run,
                   "problems": exc.problems}
        _log([invalid])
        _log(_safe_notify(notifier, [invalid], dry_run, target))
        raise  # fail the invocation so the error alarm fires; never run on a bad file

    sso_admin = boto3.client("sso-admin")
    identity_store = boto3.client("identitystore")
    instances = sso_admin.list_instances()["Instances"]
    if not instances:
        raise RuntimeError("No IAM Identity Center instance found in this region")
    instance = instances[0]

    # The account that permission sets are assigned on. Set by Terraform; falls back to this account.
    if target and not re.fullmatch(r"\d{12}", target):
        raise RuntimeError("TARGET_ACCOUNT_ID must be a 12-digit AWS account ID")
    account_id = target or boto3.client("sts").get_caller_identity()["Account"]

    reconciler = Reconciler(
        sso_admin=sso_admin,
        identity_store=identity_store,
        instance_arn=instance["InstanceArn"],
        identity_store_id=instance["IdentityStoreId"],
        account_id=account_id,
        mapping=mapping,
        dry_run=dry_run,
    )
    findings = reconciler.run()
    _log(findings)

    extra = _safe_notify(notifier, findings, dry_run, account_id)
    _log(extra)
    findings = findings + extra

    summary = {
        "code": "RUN_SUMMARY",
        "dry_run": dry_run,
        "groups_in_mapping": len(mapping.mappings),
        "errors": sum(1 for f in findings if f["severity"] == "error"),
        "warnings": sum(1 for f in findings if f["severity"] == "warning"),
    }
    logger.info(json.dumps(summary))
    if summary["errors"]:
        # Fail the invocation so the Errors alarm fires. Every finding is already in the logs.
        raise RuntimeError(f"{summary['errors']} error finding(s); see the logs for details")
    return summary
