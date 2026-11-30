import json
import time

import gatekeeper
import threshold_check
from duplicate_check import AlertIdStore
from replay_check import NonceStore
from sign_helper import make_signed_headers

ASSETS = [
    ["webserver", "192.168.1.50", "Medium"],
    ["dataserver", "192.168.1.60", "High"],
    ["pc02", "192.168.1.100", "Low"],
    ["server01", "192.168.1.110", "Critical"],
]

SECRET = b"test-secret"


def make_alert(host="dataserver", failed=5, **changes):
    alert = {
        "host": host,
        "source_ip": "203.0.113.50",
        "window_start": "Nov 30 10:00:00",
        "window_end": "Nov 30 10:05:00",
        "failed_attempts": failed,
        "criticality": "high",
        "threshold": 5,
        "alert": True,
    }
    alert.update(changes)
    return alert


def test_agreed_numbers_come_from_the_inventory_importance():
    assert threshold_check.required_failures_for("server01", ASSETS) == 3
    assert threshold_check.required_failures_for("dataserver", ASSETS) == 5
    assert threshold_check.required_failures_for("webserver", ASSETS) == 8
    assert threshold_check.required_failures_for("pc02", ASSETS) == 10


def test_machine_name_is_not_case_sensitive():
    assert threshold_check.required_failures_for("WebServer", ASSETS) == 8


def test_unknown_machine_has_no_number():
    assert threshold_check.required_failures_for("testbox", ASSETS) is None


def test_three_reported_when_five_required_is_rejected():
    enough, reason = threshold_check.failures_are_enough(
        make_alert("dataserver", failed=3), ASSETS)
    assert enough is False
    assert "3" in reason and "5" in reason


def test_exactly_the_required_number_is_accepted():
    enough, _ = threshold_check.failures_are_enough(
        make_alert("dataserver", failed=5), ASSETS)
    assert enough is True


def test_more_than_required_is_accepted():
    enough, _ = threshold_check.failures_are_enough(
        make_alert("dataserver", failed=9), ASSETS)
    assert enough is True


def test_unknown_machine_is_left_to_the_policy():
    enough, _ = threshold_check.failures_are_enough(
        make_alert("testbox", failed=1), ASSETS)
    assert enough is True


def test_the_number_written_in_the_alert_is_not_trusted():
    # the alert claims "critical" and a threshold of 1, but pc02 is Low
    alert = make_alert("pc02", failed=6, criticality="critical", threshold=1)
    enough, reason = threshold_check.failures_are_enough(alert, ASSETS)
    assert enough is False
    assert "10" in reason


def send_through_gatekeeper(alert, tmp_path):
    body = json.dumps(alert).encode("utf-8")
    headers = make_signed_headers(body, SECRET)
    audit = tmp_path / "audit.jsonl"
    result = gatekeeper.handle_alert(
        body, headers["X-Timestamp"], headers["X-Nonce"],
        headers["X-Signature"], SECRET, NonceStore(), AlertIdStore(),
        str(audit), time.time())
    return result, audit


def test_gatekeeper_rejects_too_few_failures_and_logs_it(tmp_path):
    (decision, reason), audit = send_through_gatekeeper(
        make_alert("dataserver", failed=3), tmp_path)
    assert decision == "rejected"
    assert "needed" in reason
    assert "rejected" in audit.read_text(encoding="utf-8")


def test_gatekeeper_accepts_enough_failures(tmp_path):
    (decision, _), _ = send_through_gatekeeper(
        make_alert("dataserver", failed=5), tmp_path)
    assert decision == "accepted"

def test_threshold_is_read_from_the_inventory_column():
    assets = [["dataserver", "192.168.1.60", "High", "Lab",
               "COM732 Group", "Data server", "4"]]
    assert threshold_check.required_failures_for("dataserver", assets) == 4


def test_a_changed_inventory_number_changes_the_decision():
    assets = [["dataserver", "192.168.1.60", "High", "Lab",
               "COM732 Group", "Data server", "7"]]
    enough, _ = threshold_check.failures_are_enough(
        make_alert("dataserver", failed=5), assets)
    assert enough is False


def test_a_bad_inventory_number_falls_back_to_the_agreed_table():
    for bad in ("", "abc", "0", "-2"):
        assets = [["dataserver", "192.168.1.60", "High", "Lab",
                   "COM732 Group", "Data server", bad]]
        assert threshold_check.required_failures_for("dataserver", assets) == 5


def test_real_inventory_numbers_match_the_agreed_table():
    for row in threshold_check.load_assets():
        agreed = threshold_check.BACKUP_REQUIRED_FAILURES[row[2].strip().lower()]
        assert threshold_check.required_failures_for(row[0]) == agreed, row[0] 