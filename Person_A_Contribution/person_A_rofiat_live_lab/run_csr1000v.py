# Run the COM732 live demo on the CSR1000v using its RESTCONF ACL format.
# Check verifies HTTPS and reads the router hostname.
# Demo verifies temporary rule creation, duplicate rejection, and automatic expiry.

"""Private IOS XE lab demo. Run from any directory inside the group checkout."""
import argparse
import hashlib
import json
import logging
import os
import ssl
import sys
import time
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
for folder in ("enforcer_api", "Person_B_Contribution", "person_A_and_E_cisco_driver_merged"):
    sys.path.insert(0, str(ROOT / folder))

import httpx
from fastapi.testclient import TestClient
from api import create_app
from policy_engine import decide, load_assets
from preprocessor.main import run_preprocessor
from sign_helper import make_signed_headers
from cisco_driver.driver import CiscoDriver
from cisco_driver.expiry_worker import ExpiryWorker
from cisco_driver.restconf_client import RestconfError, deny_rule, permit_any_rule
from cisco_driver.store import BlockStore
from cisco_driver.validation import validate_ip

ACL = "COM732-LAB"
BASE = "/restconf/data/Cisco-IOS-XE-native:native"
ACL_PATH = BASE + "/ip/access-list/Cisco-IOS-XE-acl:extended=" + ACL
PERMIT = {"action": "permit", "protocol": "ip", "any": [None], "dst-any": [None]}
TYPE = "application/yang-data+json"


class LabACL:
    """Adapter for the group's driver, limited to one IP and one test ACL."""
    def __init__(self, http, ip):
        self.http = http
        self.ip = ip
        self.deny = {"action": "deny", "protocol": "ip", "host": ip, "dst-any": [None]}

    def request(self, method, path, **kwargs):
        try:
            r = self.http.request(method, path, **kwargs)
            r.raise_for_status()
            return r
        except httpx.HTTPError as err:
            raise RestconfError(f"{method} {path}: {err.response.text if isinstance(err, httpx.HTTPStatusError) else err}") from err

    def native_rules(self):
        data = self.request("GET", ACL_PATH, params={"content": "config"}).json()
        rows = data.get("Cisco-IOS-XE-acl:extended")
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list) or len(rows) != 1 or rows[0].get("name") != ACL:
            raise RestconfError("Unexpected ACL format. Check the device model and lab ACL.")
        return rows[0].get("access-list-seq-rule", [])

    def get_acl_rules(self, acl):
        if acl != ACL:
            raise RestconfError("Unexpected ACL")
        rules = []
        for row in self.native_rules():
            if str(row.get("sequence")) == "1000" and row.get("ace-rule") == PERMIT:
                rules.append(permit_any_rule(1000))
            elif str(row.get("sequence")) == "10" and row.get("ace-rule") == self.deny:
                rules.append(deny_rule(10, self.ip))
            else:
                raise RestconfError("Unexpected entry in the dedicated lab ACL. Review it first.")
        if permit_any_rule(1000) not in rules:
            raise RestconfError("Prepare the dedicated ACL with sequence 1000 permit ip any any.")
        return rules

    def create_acl(self, acl, rules):
        raise RestconfError("The lab ACL must already exist.")

    def add_rules(self, acl, rules):
        if rules != [deny_rule(10, self.ip)] or self.get_acl_rules(acl) != [permit_any_rule(1000)]:
            raise RestconfError("The planned change does not match the lab baseline.")
        data = {"Cisco-IOS-XE-acl:extended": [{"name": ACL, "access-list-seq-rule": [{"sequence": "10", "ace-rule": self.deny}]}]}
        self.request("PATCH", ACL_PATH, json=data)

    def delete_rule(self, acl, seq):
        if seq != 10 or deny_rule(10, self.ip) not in self.get_acl_rules(acl):
            raise RestconfError("The saved test rule does not match the device.")
        self.request("DELETE", ACL_PATH + "/access-list-seq-rule=10")


def lab_app(driver, ip, state, secret, demo=False):
    def apply_block(decision):
        if decision.get("source_ip") != ip or decision.get("action") != "block":
            return {"status": "failed", "detail": "Outside lab scope"}
        result = driver.block(ip, "lab-device", 60 if demo else decision["ttl_seconds"])
        status = {"blocked": "applied", "already_blocked": "already_applied"}.get(result.status, "failed")
        return {"status": status, "detail": result.message}

    return create_app(secret, str(state / "api-audit.jsonl"), decide=decide, apply_block=apply_block)


def demonstrate(client, driver, store, ip, state):
    baseline = client.get_acl_rules(ACL)
    if baseline != [permit_any_rule(1000)] or store.list_active() or store.list_pending():
        raise RuntimeError("A previous rule or record exists. Use the resume command first.")
    print("BEFORE:", baseline, flush=True)
    stamp = datetime.now()
    log = state / "sample.log"
    log.write_text((f"{stamp:%b %d %H}:00:01 server01 sshd[1]: Failed password for demo "
                    f"from {ip} port 12345 ssh2\n") * 3, encoding="utf-8")
    output = state / "summary.jsonl"
    assets = {row[0].strip(): row[2].strip().lower() for row in load_assets()}
    run_preprocessor([log], output, asset_criticality=assets, log_year=stamp.year)
    alert = json.loads(output.read_text(encoding="utf-8"))
    if not alert.get("alert"):
        raise RuntimeError("The input did not trigger the inventory threshold.")
    print("ALERT:", alert, flush=True)

    secret = os.urandom(32)
    app = lab_app(driver, ip, state, secret, demo=True)
    body = json.dumps(alert).encode()
    with TestClient(app) as local:
        def post():
            return local.post("/v1/alerts", content=body, headers=make_signed_headers(body, secret))
        r = post()
        if r.status_code != 202 or r.json().get("enforcement") != "applied":
            raise RuntimeError(f"Alert outcome: {r.json()}")
        if post().status_code != 409:
            raise RuntimeError("Duplicate alert was not rejected.")
    rule = store.get_active("lab-device", ip)
    if not rule or deny_rule(10, ip) not in client.get_acl_rules(ACL):
        raise RuntimeError("Could not verify the block on the device.")
    print("DURING:", client.get_acl_rules(ACL), flush=True)
    print("Recorded expiry:", rule.to_dict()["expires_at_utc"], flush=True)
    print("Keep this window open while the timer runs.", flush=True)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if store.get(rule.id).status == "expired":
            after = client.get_acl_rules(ACL)
            if after != baseline:
                raise RuntimeError("The device has not returned to its original state.")
            print("AFTER:", after, flush=True)
            print("PASS: device rule added, duplicate rejected, automatic expiry verified.", flush=True)
            return
        time.sleep(1)
    raise RuntimeError("Expiry verification timed out; keep the records and run resume.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["check", "demo", "resume", "serve"])
    args = parser.parse_args()
    host = input("Private lab device DNS name (optional :port): ").strip()
    parsed = urlsplit("https://" + host)
    if (not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.path or parsed.query or parsed.fragment or parsed.port == 0):
        raise ValueError("Enter only the device name and optional port.")
    ca = os.getenv("COM732_CA_FILE")
    tls = ssl.create_default_context()
    if ca:
        tls.load_verify_locations(cafile=ca)
    user = input("Lab username: ").strip()
    with httpx.Client(base_url="https://" + host, auth=(user, getpass("Lab password: ")),
                      verify=tls, timeout=30, follow_redirects=False, trust_env=False,
                      headers={"Accept": TYPE, "Content-Type": TYPE}) as http:
        r = http.get(BASE + "/hostname")
        r.raise_for_status()
        device_name = r.json()["Cisco-IOS-XE-native:hostname"]
        print("Verified HTTPS. Device hostname:", device_name, flush=True)
        if args.mode == "check":
            return
        ip = validate_ip(input("Approved spare test IPv4 address: ").strip())
        key = hashlib.sha256(f"{parsed.hostname}:{parsed.port or 443}|{device_name}|{ACL}|{ip}".encode()).hexdigest()[:24]
        state = Path.home() / "COM732-live-evidence" / key
        state.mkdir(parents=True, exist_ok=True)
        print("Keep these evidence and recovery files:", state, flush=True)
        logging.basicConfig(filename=state / "driver.log", level=logging.INFO,
                            format="%(asctime)s %(name)s %(message)s")
        client = LabACL(http, ip)
        client.get_acl_rules(ACL)
        store = BlockStore(state / "blocks.sqlite")
        driver = CiscoDriver({"lab-device": client}, store, acl_name=ACL, last_block_seq=10)
        worker = ExpiryWorker(driver, interval=2, recover=True)
        worker.start()
        try:
            if args.mode == "demo":
                demonstrate(client, driver, store, ip, state)
            elif args.mode == "serve":
                import uvicorn
                cert = os.environ["COM732_API_CERT"]
                keyfile = os.environ["COM732_API_KEY"]
                secret = getpass("Alert signing secret (same value as the sender): ").encode()
                if not secret:
                    raise ValueError("An alert signing secret is required.")
                app = lab_app(driver, ip, state, secret)
                uvicorn.run(app, host="127.0.0.1", port=8443, ssl_certfile=cert, ssl_keyfile=keyfile)
            else:
                print("Resuming outstanding expiry work. Press Ctrl+C to stop.", flush=True)
                while store.list_pending() or store.list_active():
                    time.sleep(2)
                if client.get_acl_rules(ACL) != [permit_any_rule(1000)]:
                    raise RuntimeError("Device still has a rule. Inspect it with the lab owner.")
                print("No outstanding records. Original ACL verified.")
        finally:
            worker.stop()
            store.close()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, httpx.HTTPError, RestconfError) as exc:
        sys.exit(f"Stopped: {type(exc).__name__}: {exc}")



