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

A rejected alert stops at step 4. Nothing after the checks runs for it.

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

## Signing

Each request carries three headers:

- `X-Timestamp`: the time in seconds since 1970, as text
- `X-Nonce`: a random one-time label
- `X-Signature`: HMAC-SHA256 of `timestamp + newline + nonce + newline + SHA-256 of the body`, made with the shared secret

`sign_helper.py` makes these headers. The secret is never written in a file.

## What you need

- Python (tested on 3.15.2; FastAPI and httpx need 3.8 or newer)
- Packages: `python -m pip install -r requirements.txt` (the exact versions we tested)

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

## What you should see

`python demo_send.py` prints one reply for each case:

| Case | Reply |
|---|---|
| good alert | 202 |
| replay | 409 |
| duplicate | 409 |
| changed alert | 401 |
| old timestamp | 401 |
| below the threshold | 400 |
| command hidden in the IP | 400 |

To send B's real output, first make it from her sample log, then send it (the front door in window 1 must be running):

```
cd Person_B_Contribution
python -m preprocessor.main
cd ..\enforcer_api
python alert_sender.py ..\Person_B_Contribution\output\auth_summaries.jsonl
```

Look at the result in the audit log (`audit_merged.jsonl`) and in the router's block list (`merged_acl_state.json`). A blocked address shows there as a `deny` rule until its time runs out.

Two things to know:

- The policy only blocks an address that is not on C's allow list and not an address in C's asset inventory. The host in the alert must be in `asset_inventory.csv` (for example `server01`), or the alert is ignored with "server not in inventory".
- The device name is `mock-router-1`. In merged mode the policy's control point must match it exactly.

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

## Load test (optional)

Window 1, the front door with checks only, on port 8444:

```
cd enforcer_api
$certs = "$HOME\enforcer_certs"
$env:ALERT_SECRET = "practice-secret-123"
$env:ENFORCE_MODE = "off"
python -m uvicorn api:create_app_from_env --factory --port 8444 --ssl-keyfile "$certs\key.pem" --ssl-certfile "$certs\cert.pem"
```

Window 2, the load test:

```
cd enforcer_api
$env:ALERT_SECRET = "practice-secret-123"
$env:ALERT_CERT_FILE = "$HOME\enforcer_certs\cert.pem"
$env:ALERT_URL = "https://localhost:8444/v1/alerts"
python load_burst.py
```

It sends 250 signed requests at once: 200 good ones (202) and 50 with a wrong signature (401).

## Try it: stub mode (three terminals)

Stub mode uses E's first driver and a separate mock device. Expired blocks are not removed automatically in this mode.

Terminal 1, E's mock Cisco device (from the repository folder):

```
cd cisco_driver\com732_build
$env:CISCO_MOCK_STATE = "$HOME\enforcer_certs\mock_device_state.json"
python mock_device.py
```

Terminal 2, the service, with the hand-off switched on:

```
cd enforcer_api
$env:ALERT_SECRET = "practice-secret-123"
$env:AUDIT_LOG_PATH = "$HOME\enforcer_certs\audit.jsonl"
$env:ENFORCE_MODE = "stub"
python -m uvicorn api:create_app_from_env --factory --port 8443 --ssl-keyfile "$HOME\enforcer_certs\key.pem" --ssl-certfile "$HOME\enforcer_certs\cert.pem"
```

Terminal 3, the sender:

```
cd enforcer_api
$env:ALERT_SECRET = "practice-secret-123"
$env:ALERT_CERT_FILE = "$HOME\enforcer_certs\cert.pem"
python alert_sender.py sample_alerts.jsonl
python demo_send.py
```

To remove expired blocks in stub mode, run `python driver_demo.py --cleanup-only` in `cisco_driver\com732_build`.

## Replies

| Code | Meaning |
|---|---|
| 202 | accepted (with the hand-off on, the reply also shows `action`, `enforcement` and `detail`) |
| 400 | bad form: not JSON, wrong or unsafe fields, the alert is below the threshold, or it reports fewer failed logins than the inventory requires |
| 401 | bad signature, missing headers, or a timestamp that is too old |
| 409 | replayed request, or the same attack already handled |
| 413 | body larger than 10,000 bytes |

`GET /health` answers `{"status": "ok"}`.

## Audit log

One JSON line per outcome: `time`, `alert_id`, `decision`, `reason`. The `decision` is one of `accepted`, `rejected`, `ignored`, `block applied`, `block already_applied`, `block failed`, `block not applied` or `decision failed`. The signature and the secret are never written to the log.

## Files

| File | Job |
|---|---|
| `alert_checks.py` | form check |
| `seal_check.py` | signature check |
| `freshness_check.py` | timestamp check (60 seconds) |
| `replay_check.py` | nonce check (nonces kept 120 seconds) |
| `duplicate_check.py`, `alert_id.py` | duplicate check (alert IDs kept 1 hour) |
| `threshold_check.py` | failed-login check (the required number is the last column of `asset_inventory.csv`) |
| `gatekeeper.py` | runs the six checks in order |
| `front_door.py` | gatekeeper, then decision, then driver |
| `policy_engine.py` | C's policy: `decide(alert)` answers block or ignore (reads `asset_inventory.csv` and `allow_list.txt`) |
| `decision_stub.py` | old stand-in for the policy, kept only as a fallback |
| `driver_adapter.py` | turns a block decision into a request for E's first driver (`stub` mode) |
| `api.py` | the web endpoint |
| `sign_helper.py`, `alert_sender.py` | signs and sends alerts |
| `audit_log.py` | append-only audit log |
| `demo_send.py`, `sample_alerts.jsonl` | demo and test data |
| `load_burst.py` | load test: 250 signed requests at once |
| `requirements.txt` | exact package versions to install |
| `test_*.py` | tests |

## Component status (submitted version)

All files below work. The 196 automatic tests pass (CI run on 1 December). "Imported by" shows which
other programs use the file, so you can see what breaks if it changes. Test files are run by pytest only.

| File | Owner | What it does | Status | Imported by | Known limits or defects |
|---|---|---|---|---|---|
| api.py | D | The web service (POST /v1/alerts, HTTPS) | Working, entry point | Nothing (run directly) | 67% covered by tests: lines 87, 91-101 and 110-153 (start-up and mode set-up, including A's merged-mode lines) were only run in live demos |
| front_door.py | D | Runs the checks, asks for a decision, hands it on | Working | api.py | None known |
| gatekeeper.py | D | Runs the six checks in order | Working | front_door.py | None known |
| alert_checks.py | D | Check 1: form | Working | gatekeeper.py | None known |
| seal_check.py | D | Check 2: signature | Working | gatekeeper.py, sign_helper.py | None known |
| freshness_check.py | D | Check 3: freshness (60 s) | Working | gatekeeper.py | None known |
| threshold_check.py | D | Check 4: failed-login limit | Working | gatekeeper.py | Needs C's asset_inventory.csv (7 columns) |
| replay_check.py | D | Check 5: nonce memory (120 s) | Working | api.py, gatekeeper.py | Memory is lost on restart |
| duplicate_check.py | D | Check 6: alert-ID memory (1 h) | Working | api.py, gatekeeper.py | Memory is lost on restart |
| alert_id.py | D | Makes the alert ID | Working | front_door.py, gatekeeper.py | None known |
| audit_log.py | D | Writes the audit log | Working | api.py, front_door.py, gatekeeper.py | Log can be edited by someone with access |
| sign_helper.py | D | Signs alerts for the sender | Working | alert_sender.py, demo_send.py, load_burst.py | None known |
| alert_sender.py | D | Sends B's alerts to the API (incl. --watch) | Working | load_burst.py | 73% covered: the rest is start-up code run by hand |
| driver_adapter.py | D | Turns a decision into a request for E's driver (stub mode) | Working | api.py | Needs E's cisco_driver folder next to this folder |
| decision_stub.py | D | Stand-in for the Policy maker | Superseded by C's policy_engine.py; kept as a fallback and for its tests | Tests only | Not used by the running service |
| demo_send.py | D | Demo script: the good alert and each refused case | Working, run by hand | Nothing | None known |
| load_burst.py | D | Load test (250 requests) | Working, run by hand | Nothing | Run with ENFORCE_MODE=off, or each alert waits for the device |
| policy_engine.py | C | The block or ignore rules (decide) | Working (C's file, unchanged) | api.py, threshold_check.py | Its demo section at the bottom only runs by hand; needs B's aggregator.py |
| merged_driver_adapter.py | A | Adapter for A's merged driver (merged mode) | Working (A's file, in cisco_driver_merged) | api.py | A's merged Cisco CLI is reported to fail at start-up: config.py has no Settings class (A and E) |
| test_*.py (19 files) | D and C | The automatic tests | Working | pytest | None known |

Not working or for development: nothing in the submitted enforcer_api folder. In merged mode the service
also imports E's cisco_driver and A's merged driver, which must sit next to this folder. The known
fault in the merged Cisco CLI is in their code, not in the files listed above.

## Security notes

- **Command injection:** every value is checked before use (a real IP address, a safe host name, a fixed time format). Values are never put into commands. The driver checks the address and time limit again.
- **Tampering and forgery:** a signature over the timestamp, nonce and body; compared in constant time.
- **Replay and duplicates:** the timestamp window, one-time nonces and the alert ID. The driver is also idempotent: the same address twice is not added twice.
- **Transport:** HTTPS only. The sender refuses `http://` addresses and addresses with a password in them, and it keeps certificate checking on.
- **Secrets:** read from environment variables; the service will not start without one.
- **Failing safely:** if the decision function crashes or gives a strange answer, nothing is blocked. A driver failure is logged and never crashes the service.
- **Size limit:** bodies over 10,000 bytes are refused.

## Known limits

- C's `policy_engine.py` makes the decisions; `decision_stub.py` is only a fallback. Block times (5 to 60 minutes, by how important the server is) and the device name `mock-router-1` are agreed defaults.
- Expired blocks are removed automatically in `merged` mode. In `stub` mode they are removed only when the cleanup is run by hand.
- The nonce and duplicate memories live in the running program, so they are lost on restart. The driver still refuses to add the same block twice.
- The alert times in B's format have no year.
- The mock device is for testing on one computer only; the default demo token in E's `config.py` is for the mock only.
- B's preprocessor has its own built-in list of machine importance and does not read C's inventory, so the two lists must be kept in step by hand.
- There is no rate limiting, and the service runs as a single process.