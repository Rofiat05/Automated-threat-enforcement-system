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
