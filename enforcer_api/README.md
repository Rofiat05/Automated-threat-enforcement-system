# Enforcer API (role D)
 
This folder is the "front door" of the enforcer. It receives an alert about repeated failed logins, checks that the alert is genuine, asks a decision function whether to block the attacker, and, if the answer is "block", asks the Cisco driver to add a time-limited block. Every step is written to an audit log.
 
## How an alert travels
 
1. B's preprocessor writes alerts (one JSON object per line).
2. `alert_sender.py` signs each serious alert (`alert` is true) and posts it over HTTPS.
3. `api.py` receives it at `POST /v1/alerts`.
4. `front_door.py` runs six checks, in this order:
   1. form: only the eight agreed fields, each with a safe value (`alert_checks.py`)
   2. signature: HMAC-SHA256 with a shared secret (`seal_check.py`)
   3. freshness: the timestamp must be within 60 seconds (`freshness_check.py`)
   4. failed logins: the alert must report at least the number of failed logins written in the last column (threshold) of `asset_inventory.csv` for that machine (`threshold_check.py`)
   5. replay: a nonce can only be used once (`replay_check.py`)
   6. duplicate: the same attack in the same window is handled once (`duplicate_check.py`, `alert_id.py`)
5. If the alert is accepted, `decide(alert)` answers "block" or "ignore". The answer comes from C's policy in `policy_engine.py` (the old stand-in is `decision_stub.py`, kept only as a fallback).
6. For "block", the driver adds a rule with an expiry time on the (mock) Cisco device. In `merged` mode this is the merged driver (`merged_driver_adapter.py`); in `stub` mode it is E's first driver (`driver_adapter.py`).
7. `audit_log.py` writes every outcome, one JSON line each.
 
A rejected alert stops at the checks. Nothing after the checks runs for it.
 
## The alert
 
| Field | What it holds |
|---|---|
| host | name of the attacked machine (letters, numbers, dots, dashes) |
| source_ip | address of the attacker (a real IP address) |
| window_start, window_end | text like `Nov 12 10:00:00` |
| failed_attempts | whole number, 1 or more |
| criticality | `critical`, `high`, `medium` or `low` |
| threshold | whole number, 1 or more |
| alert | `true` or `false`; `false` is rejected |
 
Any other field, or a missing field, is rejected.
 
The failed-login check does not trust the `criticality` or `threshold` written in the alert. It looks the machine up in `asset_inventory.csv` and uses the threshold in that machine's row (the last column). If a row has no usable number, it falls back to the agreed table: critical 3, high 5, medium 8, low 10. A machine that is not in the inventory is left to the policy, which ignores it.
 
## Signing
 
Each request carries three headers:
 
- `X-Timestamp`: the time in seconds since 1970, as text
- `X-Nonce`: a random one-time label
- `X-Signature`: HMAC-SHA256 of `timestamp + newline + nonce + newline + SHA-256 of the body`, made with the shared secret
 
`sign_helper.py` makes these headers. The secret is never written in a file.
 
## What you need
 
- Python (tested on 3.15.2; FastAPI and httpx need 3.8 or newer)
- Packages: `python -m pip install fastapi uvicorn httpx pytest`
 
## Run the tests
 
```
cd enforcer_api
python -m pytest
```
 
You should see `196 passed`.
 
## Settings
 
Settings are environment variables, so no secret is ever stored in a file.
 
| Setting | Meaning |
|---|---|
| ALERT_SECRET | the shared secret (required; the service refuses to start without it) |
| AUDIT_LOG_PATH | where the audit log is written (default `audit.jsonl`) |
| ENFORCE_MODE | `off` (default: checks only), `stub` (checks, decision and E's first driver) or `merged` (checks, decision and the merged Cisco driver, which removes expired blocks by itself) |
| MERGED_ACL_PATH | file where the merged mock router saves its block list (merged mode only) |
| MERGED_DB_PATH | file where the merged driver keeps its list of active blocks (merged mode only) |
| ALERT_URL | address the sender posts to (default `https://localhost:8443/v1/alerts`) |
| ALERT_CERT_FILE | a test certificate the sender should trust |
| ALERT_INTERVAL | seconds between looks in watch mode (default 5) |
| CISCO_MOCK_STATE | file where E's first mock device saves its rules (`stub` mode only) |
 
## Make a test certificate (once)
 
The service speaks HTTPS, which needs a certificate and a private key. For testing, make a self-signed pair with the OpenSSL that comes with Git for Windows. Keep the folder **outside the repository** and never commit `key.pem`.
 
```
$certs = "$HOME\enforcer_certs"
New-Item -ItemType Directory $certs
$env:MSYS2_ARG_CONV_EXCL = "*"
& "C:\Program Files\Git\usr\bin\openssl.exe" req -x509 -newkey rsa:2048 -nodes -keyout "$certs\key.pem" -out "$certs\cert.pem" -days 30 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```
 
This certificate is for testing only. A real deployment needs a certificate from a trusted authority and a private key that is not stored in a synced folder.
 
## Try it: merged mode (two windows)
 
Merged mode needs no separate mock-router window. The front door starts the merged driver itself, and a background worker removes expired blocks about every 2 seconds.
 
Window 1, the front door (from the repository folder):
 
```
cd enforcer_api
$certs = "$HOME\enforcer_certs"
$env:ALERT_SECRET = "practice-secret-123"
$env:AUDIT_LOG_PATH = "$certs\audit_merged.jsonl"
$env:ENFORCE_MODE = "merged"
$env:MERGED_ACL_PATH = "$certs\merged_acl_state.json"
$env:MERGED_DB_PATH = "$certs\merged_blocks.db"
python -m uvicorn api:create_app_from_env --factory --port 8443 --ssl-keyfile "$certs\key.pem" --ssl-certfile "$certs\cert.pem"
```
 
Window 2, the sender:
 
```
cd enforcer_api
$env:ALERT_SECRET = "practice-secret-123"
$env:ALERT_CERT_FILE = "$HOME\enforcer_certs\cert.pem"
python demo_send.py
```
 
`demo_send.py` sends one example of each case: a good alert, a replay, a duplicate, a changed alert, an old timestamp, an alert below the threshold and a command hidden in the IP. `python demo_send.py replay` runs just one case. `sample_alerts.jsonl` holds four example alerts in B's format; send them with `python alert_sender.py sample_alerts.jsonl`.
 
To send B's real output, first make it from her sample log, then send it (the front door in window 1 must be running):
 
```
cd Person_B_Contribution
python -m preprocessor.main
cd ..\enforcer_api
python alert_sender.py ..\Person_B_Contribution\output\auth_summaries.jsonl
```
 
Look at the result in the audit log (`audit_merged.jsonl`) and in the router's block list (`merged_acl_state.json`). A blocked address shows there as a `deny` rule until its time runs out.
 
Three things to know:
 
- The policy only blocks an address that is not on C's allow list and not an address in C's asset inventory. The host in the alert must be in `asset_inventory.csv` (for example `server01`), or the alert is ignored with "server not in inventory".
- The device name is `mock-router-1`. In merged mode the policy's control point must match it exactly.
- An alert must report at least the machine's threshold from the inventory, or it is rejected before any block is added. For example `server01` (Critical) needs 3 failed logins and `pc02` (Low) needs 10.
 
The practice secret above is for testing on one computer only. Use a long random secret for anything else.
 
## Send alerts automatically (watch mode)
 
Instead of running the sender by hand, start it in watch mode. It looks at B's output file every 5 seconds and sends each new serious alert (`alert` is true), signed, over HTTPS.
 
Window 2, with the front door from the merged-mode steps already running in window 1:
 
```
cd enforcer_api
$env:ALERT_SECRET = "practice-secret-123"
$env:ALERT_CERT_FILE = "$HOME\enforcer_certs\cert.pem"
python alert_sender.py --watch ..\Person_B_Contribution\output\auth_summaries.jsonl
```
 
Things to know:
 
- Each alert is sent once. The sender remembers what it has sent in a small notes file next to the alerts file (the same name with `.sent` on the end). Do not commit that file. Restarting the sender does not send old alerts again.
- If the connection fails, the alert is tried again on the next round. Any answer from the API (accepted or rejected) counts as sent and is never repeated.
- The alerts file does not have to exist yet. The sender waits for it.
- `ALERT_INTERVAL` sets the seconds between looks (default 5).
- Stop it with `Ctrl+C`.
- With the front door in `merged` mode, the whole chain runs by itself: the alert is sent, checked, decided, the block is added, and the merged driver removes it when its time runs out.
 
## Try it: stub mode (three terminals)
 
Stub mode uses E's first driver