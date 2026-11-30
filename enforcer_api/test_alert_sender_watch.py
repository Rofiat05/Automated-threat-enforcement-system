import json

import httpx

import alert_sender

URL = "https://localhost:8443/v1/alerts"

ALERT = {
    "alert": True,
    "host": "server01",
    "source_ip": "203.0.113.5",
    "window_start": "2026-11-30T10:00:00Z",
}


class FakeResponse:
    status_code = 202

    def json(self):
        return {"decision": "block", "reason": "ok"}


class FakeClient:
    """Pretends to be the API. The first `fail_times` posts fail."""

    def __init__(self, fail_times=0):
        self.fail_times = fail_times
        self.posts = 0

    def post(self, url, content=None, headers=None):
        self.posts += 1
        if self.posts <= self.fail_times:
            raise httpx.ConnectError("connection refused")
        return FakeResponse()


def write_alerts(path, alerts):
    lines = [json.dumps(a) for a in alerts]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run(path, client, rounds=1, sleep=lambda seconds: None):
    return alert_sender.watch_file(
        str(path), b"secret", URL, wait=0, interval=0, client=client,
        max_rounds=rounds, sleep=sleep, out=lambda text: None)


def test_new_alert_is_sent_once(tmp_path):
    path = tmp_path / "alerts.jsonl"
    write_alerts(path, [ALERT])
    client = FakeClient()
    run(path, client, rounds=3)
    assert client.posts == 1


def test_alert_below_threshold_is_not_sent(tmp_path):
    path = tmp_path / "alerts.jsonl"
    write_alerts(path, [dict(ALERT, alert=False)])
    client = FakeClient()
    run(path, client, rounds=2)
    assert client.posts == 0


def test_restart_does_not_send_again(tmp_path):
    path = tmp_path / "alerts.jsonl"
    write_alerts(path, [ALERT])
    first = FakeClient()
    run(path, first)
    second = FakeClient()
    run(path, second)
    assert first.posts == 1
    assert second.posts == 0


def test_line_added_while_watching_is_sent(tmp_path):
    path = tmp_path / "alerts.jsonl"
    write_alerts(path, [ALERT])
    newer = dict(ALERT, source_ip="203.0.113.9")

    def add_line(seconds):
        write_alerts(path, [ALERT, newer])

    client = FakeClient()
    run(path, client, rounds=2, sleep=add_line)
    assert client.posts == 2


def test_failed_connection_is_tried_again_next_round(tmp_path):
    path = tmp_path / "alerts.jsonl"
    write_alerts(path, [ALERT])
    client = FakeClient(fail_times=2)
    run(path, client, rounds=2)
    assert client.posts == 3
    assert len(alert_sender.load_sent(str(path) + ".sent")) == 1


def test_missing_file_does_not_crash(tmp_path):
    client = FakeClient()
    run(tmp_path / "not_there.jsonl", client)
    assert client.posts == 0