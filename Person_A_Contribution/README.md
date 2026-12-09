# Person A Contribution

**Rofiat Adegbemisola Toromade**
COM732 project manager and integration lead
Automated Threat Enforcement System

Use this guide to find Person A’s code and project records in the extracted ZIP. The links below point to the files in the submission. For work in a shared component, the contribution column identifies the part to review.

## Code and technical work

| Area | Person A contribution | Files in the ZIP |
|---|---|---|
| Offline integration tests | Wrote the original end-to-end test and the merged-driver integration tests. The tests cover the block decision, protection of trusted and internal addresses, duplicate handling and audit logging. | [Original end-to-end test](./person_A_rofiat_integration/test_end_to_end.py), [merged-driver integration tests](./person_A_rofiat_integration/test_merged_end_to_end.py), [integration notes](./person_A_rofiat_integration/README.md) |
| Preprocessor compatibility | Added year handling for yearless syslog timestamps, passed the log year through the preprocessor and wrote compatibility tests. Also corrected a test log path. These changes were made in Aisha’s shared preprocessor. | [Year compatibility tests](../Person_B_Contribution/preprocessor/test_year_compatibility.py), [aggregator](../Person_B_Contribution/preprocessor/aggregator.py) and [preprocessor entry point](../Person_B_Contribution/preprocessor/main.py) for the `log_year` changes, [aggregation test](../Person_B_Contribution/preprocessor/test_aggregator.py) for the log path fix |
| Original Cisco driver | Developed the device communication and mock environment, including IOS XE RESTCONF reads, and restored HTTPS certificate verification in the original IOS XE client. | [IOS XE client](../person_A_rofiat_cisco_driver/com732_build/cisco_driver/iosxe_client.py), [connection check](../person_A_rofiat_cisco_driver/com732_build/cisco_driver/iosxe_connection_test.py), [mock device](../person_A_rofiat_cisco_driver/com732_build/mock_device.py), [driver notes](../person_A_rofiat_cisco_driver/README.md) |
| Merged Cisco driver integration | Connected the Enforcer API and policy engine to the merged driver for offline testing. The merged driver was shared with Sukhdeep (Person E), who contributed the blocking, expiry and recovery work. | [Merged driver attribution](../person_A_and_E_cisco_driver_merged/README.md), [merged adapter](../person_A_and_E_cisco_driver_merged/merged_driver_adapter.py), [merged integration tests](./person_A_rofiat_integration/test_merged_end_to_end.py) |
| Catalyst 9300 lab integration | Built the lab script that connects the team components to the physical switch. The recorded demo checked a dedicated test ACL, added a temporary rule, rejected a duplicate alert and confirmed that expiry restored the original configuration. | [Live lab code](./person_A_rofiat_live_lab/run.py), [live lab guide](./person_A_rofiat_live_lab/README.md) |
| GitHub Actions and security checks | Set up automated offline tests, the 65% minimum for coverage, the Bandit report and the dependency audits. In PR #35, documented the test-only B104 false positive and configured Bandit to fail on high-severity findings while saving the full report. | [Workflow guide](../.github_person_A_rofiat/workflows/README.md), [workflow source](../.github/workflows/com732-checks.yml), [validation test](../updated-repo/tests/test_validation.py) for the comment on the `0.0.0.0` test input |

## Component status and entry points

| Component | What it does | Status and evidence |
|---|---|---|
| [Offline integration tests](./person_A_rofiat_integration/) | Exercise the path from log processing and alert validation to policy decisions and simulated Cisco enforcement. | **Working offline.** Six tests passed in the reviewed project snapshot. The merged tests exercise the API with a simulated ACL. |
| [Original Cisco driver](../person_A_rofiat_cisco_driver/) | Provides a local HTTP mock device and the original approval, block and expiry code. The original integration test and its demo still use this version. | **Working for simulation.** Six driver tests passed. Retained as the original Person A implementation. |
| [Merged Cisco driver](../person_A_and_E_cisco_driver_merged/) | Adds the shared driver, SQLite block state, expiry and recovery for the merged API flow and the live lab adapters. | **Working through the API and lab entry points exercised below.** Six tests of the retained mock-driver helpers passed in the merged folder. The standalone CLI has separate startup defects. |
| [Live IOS XE runner](./person_A_rofiat_live_lab/run.py) | Connects the team components to a dedicated ACL on a physical Catalyst 9300. | **Previously demonstrated on the Catalyst 9300.** Use the physical-switch evidence for that run. The CSR1000v required the separate runner below. |
| [CSR1000v runner](./person_A_rofiat_live_lab/run_csr1000v.py) | Uses the CSR1000v RESTCONF ACL format and the lab CA to exercise the same workflow on a virtual router. | **Live demo passed on 8 December 2026.** HTTPS verification, rule creation, duplicate alert rejection and automatic expiry were observed. The final ACL matched the baseline. |
| [GitHub Actions workflow](../.github/workflows/com732-checks.yml) | Runs offline checks, coverage, Bandit and dependency audits. | **Configured.** Check the Actions result for the exact submitted commit. The live router demo is run separately. |

### Modules imported by other programs

- The Enforcer API in merged mode imports `merged_driver_adapter.apply_block`. The adapter imports `cisco_driver.driver`, `cisco_driver.restconf_client` and `cisco_driver.store`. The API imports those modules and `cisco_driver.expiry_worker` for its background worker.
- The live runners import those merged driver modules and `cisco_driver.validation`, along with APIs from the team's preprocessor, Enforcer API, policy engine and alert-signing helper.
- Inside the merged package, `driver.py` imports `blocking_policy.py`, `restconf_client.py`, `store.py` and `validation.py`. The expiry worker imports the driver.
- The original integration test, driver demo and driver tests import `cisco_driver.enforcer` and `cisco_driver.expiry`. Those modules use the mock client and its configuration constants. The standalone hostname check imports `cisco_driver.iosxe_client`.
- Run the live scripts, demos and tests through their documented entry points. The two driver trees both expose a package named `cisco_driver`, so the caller's import path determines which version it uses.

### Known defects, limits and retained versions

- **Merged CLI fails on import.** From the merged driver folder, `python -m cisco_driver.cli --help` raises `ImportError` because `cli.py` imports `Settings` from `config.py`, which currently defines only `BASE_URL`, `TOKEN`, `TIMEOUT` and `MAX_TTL`. This defect remains open.
- **The package shortcut also fails.** `python -m cisco_driver --help` fails because the merged package has no `__main__.py`. Use the documented API or lab entry points for the working flows.
- **The default merged RESTCONF client is a simulator.** `restconf_client.py` stores ACLs in a local JSON file. The live runners supply their own IOS XE adapter to make verified HTTPS requests to the device.
- **The original runner's ACL write failed on the CSR1000v.** That router rejected the `host-address` field. The passing CSR1000v run used `run_csr1000v.py` with `PATCH` and `host`. A rerun needs a reachable lab router, a dedicated unattached `COM732-LAB` ACL and a CA certificate supplied through `COM732_CA_FILE`.
- **Earlier mock code is retained for reference and offline use.** `client_mock_backup.py` is a backup copy. The reviewed project has no Python imports of that file. The original driver tree remains in use by the original offline tests.
- The CSR1000v evidence covers `check` and `demo`. The live runner's `serve` and `resume` modes were outside that verification.


## Project management

I created the group repository and folder structure, prepared the project roadmap and group Gantt chart, documented risks, allocated roles and scheduled meetings. I coordinated integration and took on CI work when it was still outstanding.

- [Project overview and team responsibilities](../README.md%20%28person%20A%29)
- [Project roadmap](../COM732_ROAD%20MAP.md%20%28person%20A%29)
- [Group Gantt chart](../Gantt%20Chart%20for%20Group.xlsx)
- [Risk register](../risk_register.md%20%28person%20A%29)

## GitHub evidence

GitHub’s commit messages and pull request history are separate from the source files included in a downloaded ZIP. The records below identify the changes and complement the local files above.

- [PR #17 – Preprocessor timestamp compatibility](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/17)
- [PR #20 – Test log path fix](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/20)
- [PR #23 – Integration tests and fixes](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/23)
- [PR #34 – Automated tests and security checks](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/34)
- [PR #35 – Bandit workflow and test comment](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/35)
