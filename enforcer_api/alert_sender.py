import hashlib
import json
import os
import ssl
import sys
import time
import urllib.parse

import httpx

from sign_helper import make_signed_headers

DEFAULT_URL = "https://localhost:8443/v1/alerts"
ATTEMPTS = 2
WAIT_SECONDS = 2


def read_alerts(path):
    """Read B's output file: one JSON object per line.
    Returns (alerts, bad_lines). bad_lines holds the numbers of lines
    that could not be read."""
    alerts = []
    bad_lines = []
    with open(path, "r", encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except ValueError:
                bad_lines.append(number)
                continue
            if isinstance(alert, dict):
                alerts.append(alert)
            else:
                bad_lines.append(number)
    return alerts, bad_lines


def make_ssl_context(cert_file=None):
    # certificate checking stays ON; a test certificate is only added as trusted
    if cert_file:
        return ssl.create_default_context(cafile=cert_file)
    return ssl.create_default_context()


def check_url(url):
    """Refuse anything that is not a plain HTTPS address."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS addresses are allowed.")
    if not parsed.hostname:
        raise ValueError("The address needs a host name.")
    if parsed.username or parsed.password:
        raise ValueError("The address must not contain a user name or password.")


def send_alert(alert, secret, url, client, wait=WAIT_SECONDS):
    body = json.dumps(alert).encode("utf-8")
    last_error = None
    for attempt in range(ATTEMPTS):
        headers = make_signed_headers(body, secret)
        headers["Content-Type"] = "application/json"
        try:
            response = client.post(url, content=body, headers=headers)
        except (httpx.ConnectError, httpx.TimeoutException) as error:
            last_error = error
            if "CERTIFICATE_VERIFY_FAILED" in str(error):
                break
            if attempt < ATTEMPTS - 1:
                time.sleep(wait)
            continue
        try:
            answer = response.json()
        except ValueError:
            answer = {}
        return {
            "status_code": response.status_code,
            "decision": answer.get("decision"),
            "reason": answer.get("reason"),
        }
    return {
        "status_code": None,
        "decision": "not sent",
        "reason": "could not connect: " + str(last_error),
    }


def send_file(path, secret, url, cert_file=None, wait=WAIT_SECONDS,
              client=None):
    own_client = client is None
    if own_client:
        # the sender is about to open its own connection, so the address
        # must be a proper HTTPS address
        check_url(url)
    alerts, bad_lines = read_alerts(path)
    if own_client:
        client = httpx.Client(verify=make_ssl_context(cert_file), timeout=5.0)
    results = []
    below_threshold = 0
    try:
        for alert in alerts:
            if alert.get("alert") is not True:
                below_threshold += 1
                continue
            results.append((alert, send_alert(alert, secret, url, client, wait)))
    finally:
        if own_client:
            client.close()
    return {
        "results": results,
        "below_threshold": below_threshold,
        "bad_lines": bad_lines,
    }


def alert_key(alert):
    """A short fingerprint of one alert, used to remember it was sent."""
    text = json.dumps(alert, sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_sent(state_path):
    """Read the notes file: one fingerprint per line."""
    try:
        with open(state_path, "r", encoding="utf-8") as f:
            return {line.strip() for line in f if line.strip()}
    except FileNotFoundError:
        return set()


def remember_sent(state_path, key):
    with open(state_path, "a", encoding="utf-8") as f:
        f.write(key + "\n")


def watch_file(path, secret, url, cert_file=None, wait=WAIT_SECONDS,
               interval=5, client=None, max_rounds=None, sleep=time.sleep,
               out=print):
    """Look at the alerts file again and again and send each real alert once.
    An alert counts as sent only when the API answered. If the connection
    failed, it is tried again on the next round."""
    state_path = path + ".sent"
    sent = load_sent(state_path)
    own_client = client is None
    if own_client:
        check_url(url)
        client = httpx.Client(verify=make_ssl_context(cert_file), timeout=5.0)
    rounds = 0
    try:
        while max_rounds is None or rounds < max_rounds:
            rounds += 1
            try:
                alerts, _ = read_alerts(path)
            except FileNotFoundError:
                alerts = []
            for alert in alerts:
                if alert.get("alert") is not True:
                    continue
                key = alert_key(alert)
                if key in sent:
                    continue
                result = send_alert(alert, secret, url, client, wait)
                out(describe(alert, result))
                if result["status_code"] is not None:
                    sent.add(key)
                    remember_sent(state_path, key)
            if max_rounds is None or rounds < max_rounds:
                sleep(interval)
    except KeyboardInterrupt:
        out("Stopped.")
    finally:
        if own_client:
            client.close()
    return sent


def describe(alert, result):
    who = f"{alert.get('host')} {alert.get('source_ip')} {alert.get('window_start')}"
    return f"{who}: {result['status_code']} {result['decision']} ({result['reason']})"


def main():
    args = sys.argv[1:]
    watch = "--watch" in args
    args = [a for a in args if a != "--watch"]
    if len(args) != 1:
        print("Usage: python alert_sender.py [--watch] <path to the alerts file>")
        sys.exit(1)
    secret = os.environ.get("ALERT_SECRET")
    if not secret:
        print("ALERT_SECRET is not set in this window.")
        sys.exit(1)
    url = os.environ.get("ALERT_URL", DEFAULT_URL)
    cert_file = os.environ.get("ALERT_CERT_FILE")

    if watch:
        interval = float(os.environ.get("ALERT_INTERVAL", "5"))
        print(f"Watching {args[0]} every {interval} seconds. "
              "Press Ctrl+C to stop.")
        try:
            watch_file(args[0], secret.encode("utf-8"), url, cert_file,
                       interval=interval)
        except ValueError as error:
            print("Not watching: " + str(error))
            sys.exit(1)
        return

    try:
        report = send_file(args[0], secret.encode("utf-8"), url, cert_file)
    except ValueError as error:
        print("Not sent: " + str(error))
        sys.exit(1)
    except OSError as error:
        print("Could not read a file: " + str(error))
        sys.exit(1)

    for alert, result in report["results"]:
        print(describe(alert, result))
    print(f"sent: {len(report['results'])}, "
          f"skipped (below threshold): {report['below_threshold']}, "
          f"unreadable lines: {len(report['bad_lines'])}")
    if any(result["status_code"] is None for _, result in report["results"]):
        sys.exit(1)


if __name__ == "__main__":
    main()