import pytest

from notifier import Notifier, build_message, collect_grants, fingerprint
from test_reconciler import FakeIdentityStore, FakeSSO, make, mapping_doc

TOPIC = "arn:aws:sns:eu-north-1:111122223333:henz-iga-reconciler-alerts"
HOUR = 3600


class FakeClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeSNS:
    def __init__(self, fail=False):
        self.published = []
        self.fail = fail

    def publish(self, TopicArn, Subject, Message):
        if self.fail:
            raise FakeClientError("InternalError")
        self.published.append({"TopicArn": TopicArn, "Subject": Subject, "Message": Message})


class FakeDynamo:
    """Mimics the one conditional write the notifier uses: put unless an unexpired item exists."""

    def __init__(self, broken=False):
        self.items = {}
        self.deleted = []
        self.broken = broken

    def put_item(self, TableName, Item, ConditionExpression, ExpressionAttributeValues):
        if self.broken:
            raise FakeClientError("ProvisionedThroughputExceededException")
        fp = Item["fingerprint"]["S"]
        now = int(ExpressionAttributeValues[":now"]["N"])
        existing = self.items.get(fp)
        if existing is not None and not existing < now:
            raise FakeClientError("ConditionalCheckFailedException")
        self.items[fp] = int(Item["expires_at"]["N"])

    def delete_item(self, TableName, Key):
        self.deleted.append(Key["fingerprint"]["S"])
        self.items.pop(Key["fingerprint"]["S"], None)


class Clock:
    def __init__(self, t=1_800_000_000):
        self.t = t

    def __call__(self):
        return self.t


def finding(code, severity="warning", group="AWS-IT-Typo", message="something", details=None):
    f = {"layer": 1, "severity": severity, "code": code, "group": group, "message": message,
         "action": "none", "dry_run": False}
    if details:
        f["details"] = details
    return f


def grant_findings(group="AWS-IT-PowerUsers"):
    d = {"permission_set": "Henz-IT-PowerUsers", "policies": ["arn:aws:iam::aws:policy/PowerUserAccess"],
         "session_duration": "PT4H", "account_id": "111122223333", "justification": "Engineers run the lab workloads"}
    return [
        finding("PERMISSION_SET_CREATED", "info", group, "Created", details=d),
        finding("POLICY_ATTACHED", "info", group, "Attached", details={"policy": "arn:aws:iam::aws:policy/PowerUserAccess"}),
        finding("ASSIGNMENT_CREATED", "info", group, "Assigned", details=d),
    ]


def build(**kw):
    sns, ddb, clock = kw.pop("sns", FakeSNS()), kw.pop("ddb", FakeDynamo()), kw.pop("clock", Clock())
    n = Notifier(sns=sns, dynamodb=ddb, topic_arn=TOPIC, table="henz-iga-alerts", now=clock, **kw)
    return n, sns, ddb, clock


def run(n, findings, dry_run=False):
    return n.notify(findings, dry_run=dry_run, account_id="111122223333")


# ------------------------------------------------------------------- switched off / setup

def test_disabled_notifier_does_nothing_and_needs_no_clients():
    n = Notifier()
    assert n.enabled is False
    assert run(n, [finding("UNMAPPED_GROUP")]) == []


def test_topic_without_table_is_a_configuration_error():
    with pytest.raises(ValueError):
        Notifier(sns=FakeSNS(), dynamodb=FakeDynamo(), topic_arn=TOPIC, table="")


# ------------------------------------------------------------------------ access granted

def test_access_granted_email_names_the_group_permission_set_policy_session_and_reason():
    n, sns, _, _ = build()
    assert run(n, grant_findings()) == []
    (mail,) = sns.published
    assert mail["TopicArn"] == TOPIC
    assert "1 access granted" in mail["Subject"]
    body = mail["Message"]
    for text in ("AWS-IT-PowerUsers", "Henz-IT-PowerUsers", "PowerUserAccess", "PT4H",
                 "Engineers run the lab workloads", "created the permission set", "assigned it to the group"):
        assert text in body


def test_routine_findings_send_nothing():
    n, sns, _, _ = build()
    run(n, [finding("ASSIGNMENT_OK", "info"), finding("GROUP_NOT_PRESENT", "info"),
            finding("WOULD_ASSIGN", "info")])
    assert sns.published == []


def test_two_groups_granted_in_one_run_make_one_email():
    n, sns, _, _ = build()
    run(n, grant_findings("AWS-IT-PowerUsers") + grant_findings("AWS-IT-Admins"))
    assert len(sns.published) == 1
    assert "2 access granted" in sns.published[0]["Subject"]


# ------------------------------------------------------------------------ needs attention

def test_warning_is_sent_once_then_suppressed_on_the_next_runs():
    n, sns, _, clock = build()
    f = finding("UNMAPPED_GROUP")
    run(n, [f])
    clock.t += 300
    run(n, [f])
    clock.t += 300
    run(n, [f])
    assert len(sns.published) == 1
    assert "1 need attention" in sns.published[0]["Subject"]
    assert "UNMAPPED_GROUP" in sns.published[0]["Message"]


def test_unresolved_problem_is_repeated_as_a_reminder_after_the_window():
    n, sns, _, clock = build(reminder_hours=24)
    f = finding("UNMAPPED_GROUP")
    run(n, [f])
    clock.t += 23 * HOUR
    run(n, [f])
    assert len(sns.published) == 1
    clock.t += 2 * HOUR
    run(n, [f])
    assert len(sns.published) == 2


def test_a_changed_message_counts_as_a_new_problem():
    n, sns, _, _ = build()
    run(n, [finding("POLICY_DRIFT", message="extra policy A")])
    run(n, [finding("POLICY_DRIFT", message="extra policy B")])
    assert len(sns.published) == 2


def test_fingerprint_depends_on_code_group_and_message():
    a = fingerprint(finding("X", group="g1", message="m"))
    assert a != fingerprint(finding("Y", group="g1", message="m"))
    assert a != fingerprint(finding("X", group="g2", message="m"))
    assert a != fingerprint(finding("X", group="g1", message="other"))


def test_errors_and_grants_travel_in_one_email():
    n, sns, _, _ = build()
    run(n, grant_findings() + [finding("PERMISSION_SET_NOT_OWNED", "error", "AWS-IT-X", "refused")])
    (mail,) = sns.published
    assert "1 access granted, 1 need attention" in mail["Subject"]
    assert "[ERROR] PERMISSION_SET_NOT_OWNED" in mail["Message"]


def test_long_lists_are_cut_and_the_subject_stays_short():
    n, sns, _, _ = build()
    run(n, [finding("UNMAPPED_GROUP", group=f"AWS-IT-{i}", message=f"group {i}") for i in range(30)])
    body = sns.published[0]["Message"]
    assert "and 10 more" in body
    assert len(sns.published[0]["Subject"]) <= 100
    assert sns.published[0]["Subject"].isascii()


def test_dry_run_is_labelled():
    n, sns, _, _ = build()
    run(n, [finding("UNMAPPED_GROUP")], dry_run=True)
    assert "(dry run)" in sns.published[0]["Subject"]
    assert "Dry run: yes" in sns.published[0]["Message"]


# ----------------------------------------------------------------------------- failures

def test_failed_send_is_reported_and_the_problem_is_retried_next_run():
    n, sns, ddb, clock = build(sns=FakeSNS(fail=True))
    f = finding("UNMAPPED_GROUP")
    extra = run(n, [f])
    assert [e["code"] for e in extra] == ["NOTIFY_FAILED"] and extra[0]["severity"] == "error"
    assert ddb.items == {}                      # the reservation was released
    sns.fail = False
    clock.t += 300
    assert run(n, [f]) == []
    assert len(sns.published) == 1              # delivered on the retry


def test_broken_alert_memory_fails_open_and_warns():
    n, sns, _, _ = build(ddb=FakeDynamo(broken=True))
    extra = run(n, [finding("UNMAPPED_GROUP")])
    assert [e["code"] for e in extra] == ["ALERT_STATE_FAILED"]
    assert len(sns.published) == 1              # better a repeat than a missed alert


# -------------------------------------------------- end to end with the real reconciler

def test_reconciler_findings_carry_what_the_email_needs():
    doc = mapping_doc(("AWS-IT-PowerUsers", "Henz-IT-PowerUsers"))
    doc["mappings"][0]["permission_set"]["justification"] = "Engineers run the lab workloads"
    sso, ids = FakeSSO(), FakeIdentityStore({"AWS-IT-PowerUsers": "grp-1"})
    findings = make(sso, ids, doc).run()

    grants = collect_grants(findings)
    d = grants["AWS-IT-PowerUsers"]["details"]
    assert d["permission_set"] == "Henz-IT-PowerUsers"
    assert d["session_duration"] == "PT8H"
    assert d["justification"] == "Engineers run the lab workloads"
    assert d["policies"] == ["arn:aws:iam::aws:policy/ReadOnlyAccess"]

    n, sns, _, _ = build()
    run(n, findings)
    assert "Henz-IT-PowerUsers" in sns.published[0]["Message"]

    # the next run finds everything in place and says nothing
    again = make(sso, ids, doc).run()
    run(n, again)
    assert len(sns.published) == 1


def test_build_message_without_problems_has_no_attention_section():
    subject, body = build_message(collect_grants(grant_findings()), [], dry_run=False,
                                  account_id="1", when="now", reminder_hours=24)
    assert "NEEDS ATTENTION" not in body and "ACCESS GRANTED" in body
