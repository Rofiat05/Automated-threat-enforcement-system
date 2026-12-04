# Live Cisco IOS XE Integration

**Module:** COM732 – Computer Fundamentals and Problem Solving

**Project:** Python-Based Linux Authentication Monitoring and Automated Network Response System

## Overview

This component extends the group's existing automated threat enforcement system to support real-device integration using a Cisco Catalyst 9300 within a private VPN-connected laboratory environment.

## Person A Contribution – Integration Contribution

- Live Cisco IOS XE connectivity through RESTCONF.
- Secure HTTPS communication and TLS certificate verification.
- Integration of the log preprocessor, alert validation API, policy engine and merged Cisco Driver.
- Live ACL configuration and verification.
- Duplicate alert rejection testing.
- Automatic expiry and restoration of the original ACL configuration.
- Recovery handling and local audit evidence collection.

## Execution Modes

| Mode | Purpose |
|---|---|
| `check` | Verify secure connectivity to the Cisco device. |
| `demo` | Demonstrate end-to-end integration and temporary ACL enforcement. |
| `resume` | Resume outstanding expiry and recovery operations. |
| `serve` | Run the local HTTPS enforcement API. |

## Security Controls

The implementation uses certificate verification, interactive credential entry, a dedicated laboratory ACL and a restricted test IP address. Credentials and private laboratory connection details are not embedded in the source code.

## Testing Scope

The demonstration uses generated Linux authentication log entries to exercise the existing group components and verify ACL configuration changes on the laboratory device.

The live integration extends the shared implementation without replacing the original contributions of other group members.

## Supporting Files

- [Live integration script](./run.py)
- [Original Cisco Driver](../../person_A_rofiat_cisco_driver/)
- [Merged Cisco Driver](../../person_A_and_E_cisco_driver_merged/)
- [Integration tests](../person_A_rofiat_integration/)
