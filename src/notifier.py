"""Notifier: tells you when access is granted and when something needs attention.

One email per run at most, sent through an SNS topic:

  ACCESS GRANTED    a group was given its permission set (created, policy attached, assigned).
                    This happens once per group, so it needs no de-duplication.
  NEEDS ATTENTION   any warning or error finding. These repeat on every 5-minute run until fixed,
                    so each one is sent once and then repeated as a reminder only after
                    ALERT_REMINDER_HOURS (default 24). A DynamoDB table remembers what was sent.

Routine findings (ASSIGNMENT_OK, GROUP_NOT_PRESENT, dry-run previews) never send anything.
If no topic is configured the notifier is switched off and does nothing.
"""
from __future__ import annotations

import hashlib
import time
from datetime import datetime, timezone
from typing import Any, Callable

GRANT_CODES = ("PERMISSION_SET_CREATED", "POLICY_ATTACHED", "ASSIGNMENT_CREATED")
ATTENTION_SEVERITIES = ("warning", "error")
SUBJECT_MAX = 100
MAX_ATTENTION_LINES = 20


def _error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code:
            return code
    return type(exc).__name__


def fingerprint(finding: dict[str, Any]) -> str:
    """Identity of a problem. A changed message (for example a different extra policy) is a new problem."""
    digest = hashlib.sha256(finding["message"].encode("utf-8")).hexdigest()[:12]
    return f"{finding['code']}|{finding['group']}|{digest}"


def _extra(layer: int, severity: str, code: str, message: str) -> dict[str, Any]:
    return {"layer": layer, "severity": severity, "code": code, "group": "*",
            "message": message, "action": "none", "dry_run": False}


def collect_grants(findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Group the 'something was granted' findings by group name."""
    grants: dict[str, dict[str, Any]] = {}
    for f in findings:
        if f["code"] not in GRANT_CODES:
            continue
        entry = grants.setdefault(f["group"], {"done": [], "details": {}})
        details = f.get("details") or {}
        if f["code"] == "PERMISSION_SET_CREATED":
            entry["done"].append("created the permission set")
        elif f["code"] == "POLICY_ATTACHED":
            entry["done"].append(f"attached {details.get('policy', 'a policy')}")
        elif f["code"] == "ASSIGNMENT_CREATED":
            entry["done"].append("assigned it to the group on the account")
        for key in ("permission_set", "policies", "session_duration", "justification"):
            if key in details:
                entry["details"][key] = details[key]
    return grants


def build_message(
    grants: dict[str, dict[str, Any]],
    attention: list[dict[str, Any]],
    *,
    dry_run: bool,
    account_id: str,
    when: str,
    reminder_hours: int,
) -> tuple[str, str]:
    parts = []
    if grants:
        parts.append(f"{len(grants)} access granted")
    if attention:
        parts.append(f"{len(attention)} need attention")
    subject = "[henz-iga] " + ", ".join(parts) + (" (dry run)" if dry_run else "")
    subject = subject[:SUBJECT_MAX]

    lines = ["henz-iga reconciler report", f"Time (UTC): {when}", f"Target account: {account_id or 'not set'}",
             f"Dry run: {'yes' if dry_run else 'no'}", ""]
    if grants:
        lines.append("ACCESS GRANTED")
        for group, entry in sorted(grants.items()):
            d = entry["details"]
            lines.append(f"- Group: {group}")
            if "permission_set" in d:
                lines.append(f"  Permission set: {d['permission_set']}")
            if d.get("policies"):
                lines.append("  Policies: " + ", ".join(d["policies"]))
            if "session_duration" in d:
                lines.append(f"  Session length: {d['session_duration']}")
            if d.get("justification"):
                lines.append(f"  Justification: {d['justification']}")
            lines.append("  Done: " + "; ".join(entry["done"]))
        lines.append("")
    if attention:
        lines.append("NEEDS ATTENTION")
        for f in attention[:MAX_ATTENTION_LINES]:
            lines.append(f"- [{f['severity'].upper()}] {f['code']}  group: {f['group']}")
            lines.append(f"  {f['message']}")
        if len(attention) > MAX_ATTENTION_LINES:
            lines.append(f"- ...and {len(attention) - MAX_ATTENTION_LINES} more (see the logs)")
        lines.append("")
        lines.append(f"Each problem is sent once, then repeated every {reminder_hours} hours while it remains.")
    return subject, "\n".join(lines)


class Notifier:
    def __init__(
        self,
        *,
        sns: Any = None,
        dynamodb: Any = None,
        topic_arn: str = "",
        table: str = "",
        reminder_hours: int = 24,
        now: Callable[[], float] = time.time,
    ):
        if topic_arn and not table:
            raise ValueError("ALERT_TABLE must be set when ALERT_TOPIC_ARN is set")
        self.sns = sns
        self.ddb = dynamodb
        self.topic_arn = topic_arn
        self.table = table
        self.reminder_hours = reminder_hours
        self._now = now

    @property
    def enabled(self) -> bool:
        return bool(self.topic_arn)

    def notify(self, findings: list[dict[str, Any]], *, dry_run: bool, account_id: str) -> list[dict[str, Any]]:
        """Send at most one email. Returns extra findings about the notifier itself (never raises)."""
        extra: list[dict[str, Any]] = []
        if not self.enabled:
            return extra

        grants = collect_grants(findings)
        fresh: list[dict[str, Any]] = []
        reserved: list[str] = []
        state_failed = False
        for f in findings:
            if f["severity"] not in ATTENTION_SEVERITIES:
                continue
            fp = fingerprint(f)
            verdict = self._reserve(fp)
            if verdict is None:          # the memory is unavailable: better a repeat than a missed alert
                state_failed = True
                fresh.append(f)
            elif verdict:
                fresh.append(f)
                reserved.append(fp)
        if state_failed:
            extra.append(_extra(1, "warning", "ALERT_STATE_FAILED",
                                "Could not read or write the alert memory table; alerts may repeat."))

        if not grants and not fresh:
            return extra

        when = datetime.fromtimestamp(self._now(), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        subject, body = build_message(grants, fresh, dry_run=dry_run, account_id=account_id,
                                      when=when, reminder_hours=self.reminder_hours)
        try:
            self.sns.publish(TopicArn=self.topic_arn, Subject=subject, Message=body)
        except Exception as exc:
            self._release(reserved)      # let the next run try again
            extra.append(_extra(1, "error", "NOTIFY_FAILED", f"Could not send the alert email: {_error_code(exc)}: {exc}"))
        return extra

    # alert memory

    def _reserve(self, fp: str) -> bool | None:
        """True = new or due for a reminder (send it). False = already sent recently. None = memory unavailable."""
        now = int(self._now())
        try:
            self.ddb.put_item(
                TableName=self.table,
                Item={"fingerprint": {"S": fp}, "expires_at": {"N": str(now + self.reminder_hours * 3600)}},
                ConditionExpression="attribute_not_exists(fingerprint) OR expires_at < :now",
                ExpressionAttributeValues={":now": {"N": str(now)}},
            )
            return True
        except Exception as exc:
            if _error_code(exc) == "ConditionalCheckFailedException":
                return False
            return None

    def _release(self, fingerprints: list[str]) -> None:
        for fp in fingerprints:
            try:
                self.ddb.delete_item(TableName=self.table, Key={"fingerprint": {"S": fp}})
            except Exception:
                pass  # best effort: worst case the reminder is delayed
