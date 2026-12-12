# Automated Threat Enforcement System

COM732 group project, Solent University

### Introduction

The Automated Threat Enforcement System is a Python-based cybersecurity prototype developed for the COM732 group project.

The application analyses Linux authentication logs, identifies suspicious remote login activity, aggregates related security events, evaluates alerts against security policies and automatically applies temporary network restrictions to Cisco devices.

The project was developed collaboratively by six group members, with individual responsibilities for project management, preprocessing, policy evaluation, API development, network enforcement, testing and integration.

The system reads Linux SSH authentication logs, groups repeated failed logins into time windows and uses an asset inventory to decide which groups warrant an alert. The Enforcer API validates signed alerts before the policy engine makes a decision. Approved blocks become temporary Cisco access control list (ACL) rules. Audit records and automatic expiry make each change traceable and reversible.

### Project Objectives

The project was developed to achieve the following objectives:

- Detect suspicious SSH login activity from Linux authentication logs.
- Aggregate and enrich security events using asset information.
- Reduce redundant events before forwarding them for security monitoring.
- Make risk-based enforcement decisions using configurable thresholds, trusted addresses and asset information.
- Automatically apply temporary access control rules to Cisco devices.
- Remove expired restrictions and record enforcement decisions for auditing.
- Verify system functionality through automated testing, security analysis and controlled live demonstrations.

### Project Development Lifecycle
Planning and requirementsSystem design anddevelopmentComponent integrationTesting and securityverificationLive demonstrationFinal documentation andsubmission

### Project Development Lifecycle

The project followed a hybrid methodology, combining structured project planning with iterative development, testing and integration.

#### Stage 1 — Planning and Requirements

Rofiat (Person A) established the project roadmap, created the GitHub repository, prepared the group Gantt chart and risk register, allocated responsibilities and coordinated group meetings.

#### Stage 2 — System Design and Development

Each group member developed their assigned component. Aisha developed the preprocessor, Ismael developed the policy engine, Eunice developed the Enforcer API, and Rofiat and Sukhdeep shared the Cisco driver development. Swatha was assigned responsibility for testing and security verification.

#### Stage 3 — Component Integration

Rofiat coordinated the integration of the preprocessor, Enforcer API, policy engine and Cisco driver. The components were connected to enable automated communication from suspicious login detection to policy-controlled network enforcement.

#### Stage 4 — Testing and Security Verification

Unit and integration tests were conducted using Pytest. Rofiat configured GitHub Actions to automate testing, code coverage measurement, Bandit security analysis and dependency auditing. Swatha reviewed and documented automated verification results.

#### Stage 5 — Live Demonstration

The integrated application was demonstrated on a Cisco Catalyst 9300 physical switch and a CSR1000v virtual router. The demonstrations verified secure HTTPS communication, temporary ACL rule creation, duplicate alert rejection and automatic TTL expiry.

#### Stage 6 — Final Documentation and Submission

The group consolidated the source code, individual contributions, testing evidence, project documentation, known defects and outstanding verification requirements in the GitHub repository for academic assessment.

**Project flow**

Linux SSH logs → preprocessor and JSONL summaries → signed sender and Enforcer API → policy and asset inventory → Cisco driver → audit and expiry

## Team responsibilities and component status

The assigned roles follow the [project roadmap](./COM732_ROAD%20MAP%20%28Person%20A%20Rofiat%29.md). The status column points to the work evidenced in the reviewed project archive and recorded demos.

| Person and assigned responsibility | What works and where to review it | Known defect, limit or outstanding verification |
| --- | --- | --- |
| **A · Rofiat** — Project management and integration. Repository structure, work breakdown, roadmap, Gantt chart, risk register, coordination and component handoffs. | The [Person A contribution guide](./Person_A_Contribution/README.md) explains the work. Rofiat contributed timestamp compatibility and a test-path fix, wrote the offline integration tests, worked on the original Cisco communication and mock environment, integrated the shared driver, prepared both live demos and implemented the CI workflow. Six offline integration tests passed. | The later Catalyst reservation was reachable, but its TLS certificate could not be verified. The earlier physical demonstration and the later virtual demonstration are the verified runs. The archived contribution guide still contains four links to filenames used before the document renames. Use the updated links below. |
| **B · Aisha** — Linux authentication log preprocessing. Log reading, parsing, windowed counts, thresholds, JSONL output and unit tests. | The [preprocessor](./Person_B_Contribution/preprocessor/) reads plain and gzip logs, parses SSH authentication records and groups failures by host, source and time window. It adds criticality, threshold and alert status to the summaries consumed by the sender. The suite passed 21 tests and five subtests. See [Aisha’s contribution and setup notes](./Person_B_Contribution/README.md). | The packaged example uses the sample input, a five-minute window and criticality defaults. When an inventory threshold is overridden for an individual host, the example may flag alerts differently from the API. Logs without a year need the appropriate `log_year` for the input period. |
| **C · Ismael** — Asset inventory and policy engine. Inventory loading, allowlist, risk decisions, control-point selection and safety rules. | The API imports [`enforcer_api/policy_engine.py`](./enforcer_api/policy_engine.py). It uses the [shared asset inventory](./enforcer_api/asset_inventory.csv) and [allowlist](./enforcer_api/allow_list.txt), ignores unknown targets, trusted sources and internal sources, and returns a time-limited block decision for eligible sources. Twenty policy tests passed as part of the API suite. The [Person C folder](./person_C_contribution/) holds standalone policy examples that also ran on the supplied sample. | The integrated policy selects one simulated control point, `mock-router-1`. Per-host or multi-device routing remains outside the verified integrated path. The standalone policy variants and inventory copies are retained for reference. The API uses the version and data under `enforcer_api/`. |
| **D · Eunice** — Enforcer API and signed sender. API endpoint, schema validation, HMAC, freshness, threshold verification, replay protection, duplicate checks and audit logging. | The [Enforcer API guide](./enforcer_api/README.md) explains `POST /v1/alerts` and the HTTPS sender. The API suite passed 196 tests, including the 20 policy tests. A recorded loopback HTTPS run carried a generated summary through the standalone sender and running API to a simulated device. | The default API mode is `off` for validation without enforcement. The normal `merged` mode uses simulated ACL state. A single live run through the standalone HTTPS sender, the separately running API and a physical or virtual Cisco device remains unverified. The live labs submit the signed alert using an in-process API test client. |
| **E · Sukhdeep** — Cisco driver and rule lifecycle. RESTCONF integration, temporary blocks, duplicate prevention, expiry, rollback and recovery. Shared driver work with Rofiat. | The [merged Cisco driver](./person_A_and_E_cisco_driver_merged/README.md) provides block handling, SQLite state and an expiry worker. The merged API integration and live labs exercised the driver. The original and merged folders each passed six tests of the retained mock-driver helpers. The [v1.1 contribution](./updated-repo/CONTRIBUTION_README.md) documents additional lifecycle work and its [historical test evidence](./updated-repo/evidence/test_results.txt). | The merged CLI cannot start. `cli.py` imports `Settings`, which the merged `config.py` lacks. The package shortcut also lacks `__main__.py`. The separate `updated-repo/` contribution is an overlay whose tests fail to collect on its own in this ZIP because it expects base modules including `config.py` and `restconf_client.py`. Its historical 145-test result came from the contributor’s complete checkout. |
| **F · Swatha** — Assigned test and security lead. Unit, integration and performance testing, CI verification, security scans, software bill of materials (SBOM) and checksums. | The [group workflow](./.github/workflows/com732-checks.yml) runs offline suites, checks a 65% coverage floor, saves a Bandit report and audits pinned dependencies. Rofiat implemented the workflow in [PR #34](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/34) and updated the Bandit step in [PR #35](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/35). The repository contains [driver performance evidence](./updated-repo/evidence/performance_results.txt) and [checksums](./updated-repo/evidence/SHA256SUMS.txt). | The archive does not establish a separately attributable test or scan result for Swatha. No release-wide SBOM was found. The latest hosted CI and dependency audit results need confirmation in [GitHub Actions](https://github.com/Rofiat05/Automated-threat-enforcement-system/actions). |

### Illustrated system architecture
Linux authentication logs
Raw SSH login activity

PERSON B — AISHA

Log Preprocessor
Parsing, aggregation, asset enrichment and threshold detection

PERSON D — EUNICE

Enforcer API
Alert validation, signature verification and duplicate detection

PERSON C — ISMAEL

Policy Engine
Assess the source address and decide the appropriate response

Ignore
Trusted source

Review
Internal source

Block
Eligible threat source


Approved block requests ↓
PERSON A AND E — ROFIAT AND SUKHDEEP

Merged Cisco Driver
RESTCONF communication, temporary ACL rules, SQLite state and TTL expiry

Catalyst 9300
Physical switch

CSR1000v
Virtual router



Integration, testing and security verification
Rofiat, Swatha and all group membersPytest · GitHub Actions · Bandit · Coverage · Dependency auditing

### How the Application Works

#### Step 1 — Authentication log collection

Linux authentication logs contain records of successful and unsuccessful login attempts.

These records form the input to the preprocessor.

#### Step 2 — Preprocessing and event correlation

The preprocessor extracts relevant information, including source IP address, target hostname, timestamp and authentication outcome.

Failed login attempts from the same source targeting the same host are grouped within a configured time window.

The asset inventory provides additional information about the target, including its criticality and applicable detection threshold.

When the threshold is reached, a security alert is generated.

For example, three failed SSH login attempts targeting a critical server within five minutes can generate a qualifying alert.

#### Step 3 — Alert transmission and API validation

The security alert is prepared and signed using a shared secret before it is submitted to the Enforcer API.

The API examines:

- Whether the alert contains the required information.
- Whether the request signature is valid.
- Whether the request is sufficiently recent.
- Whether the alert has already been processed.
- Whether the failed-login count meets the applicable threshold.

Valid alerts proceed to policy evaluation.

#### Step 4 — Policy evaluation

The policy engine determines the appropriate response using the source address, asset information and security policies.

| Example source IP | Source category | Expected decision |
|---|---|---|
| 192.168.1.20 | Allowlisted source | Ignore |
| 192.168.1.50 | Internal asset | Manual review |
| 198.51.100.25 | Eligible untrusted test source | Temporary block |

A blocking decision is passed to the Cisco driver for enforcement.

These addresses and decisions represent the project's documented test scenarios.

#### Step 5 — Cisco network enforcement

The Cisco driver receives an approved blocking request and communicates with the network device through the RESTCONF API.

HTTPS provides encrypted management communication, while certificate verification establishes trust in the device.

The driver applies a temporary deny rule to the designated Access Control List (ACL) and records the associated enforcement information.

The integrated driver was demonstrated using:

- Cisco Catalyst 9300 physical switch.
- Cisco CSR1000v virtual router.

#### Step 6 — Automatic expiry and recovery

Temporary network restrictions are assigned a Time-to-Live (TTL).

The merged driver maintains block information in SQLite, including the blocked address and its expiry time.

A background expiry worker checks for expired restrictions and removes the corresponding rules.

During the controlled live demonstrations, the application successfully restored the dedicated lab ACL to its original state following the 60-second demonstration TTL.

#### Step 7 — Audit logging

The system records relevant validation, policy and enforcement outcomes to support investigation, troubleshooting and verification of system behaviour.

### Repository Navigation Guide

| Order | Component | Where to review | Purpose |
|---|---|---|---|
| 1 | Project planning | [Roadmap](./COM732_ROAD%20MAP%20(Person%20A%20Rofiat).md), [Gantt chart](./Gantt%20Chart%20for%20Group%20(Person%20A%20Rofiat).xlsx) and [risk register](./risk_register%20(Person%20A%20Rofiat).md) | Understand how the project was planned and managed. |
| 2 | Preprocessor | [Person B contribution](./Person_B_Contribution/) | Understand how authentication logs are converted into security alerts. |
| 3 | Enforcer API | [API component](./enforcer_api/) and the Person D contribution section | Review alert validation and enforcement requests. |
| 4 | Policy engine | Person C component link in the contribution section below | Understand the rules governing security decisions. |
| 5 | Original Cisco driver | [Original implementation](./person_A_rofiat_cisco_driver/) | Review original driver communication and simulated enforcement. |
| 6 | Merged Cisco driver | [Shared Cisco driver](./person_A_and_E_cisco_driver_merged/) | Understand integrated enforcement, block state and automatic expiry. |
| 7 | Integration | [Integration tests](./Person_A_Contribution/person_A_rofiat_integration/) | Review how the components communicate as one system. |
| 8 | Live demonstration | [Cisco live lab](./Person_A_Contribution/person_A_rofiat_live_lab/) | Review physical and virtual Cisco device demonstrations. |
| 9 | Automated testing and security | [GitHub Actions workflow](./.github/workflows/com732-checks.yml) | Review test execution, coverage and security analysis. |
| 10 | Verification evidence | [Person F verification evidence](./tests/verification-evidence.md) | Review documented workflow verification results. |

### Testing and Security Results

The system was evaluated using:

- Unit testing.
- Component-to-component testing.
- End-to-end integration testing.
- Simulated Cisco enforcement.
- Live RESTCONF communication.
- Performance benchmarking.
- Static security analysis.
- Dependency vulnerability auditing.
- Code coverage measurement.

 Recorded project results included:

| Verification activity | Recorded result |
|---|---|
| Selected offline test suite | 235 tests and five subtests passed |
| GitHub Actions code coverage | 69% |
| Minimum required coverage | 65% |
| Synthetic event aggregation | 100,000 events reduced to 10,000 summaries |
| Event record reduction | 90% |
| Catalyst 9300 demonstration | Temporary ACL rule lifecycle verified |
| CSR1000v demonstration | Rule creation, duplicate rejection and automatic expiry verified |
| PR #39 offline checks | Passed |
| PR #39 security checks | Passed |

## Cisco lab demonstrations

| Device | Evidence | Scope |
| --- | --- | --- |
| **Catalyst 9300**, physical switch | On **29 November 2026**, the [IOS XE runner](./Person_A_Contribution/person_A_rofiat_live_lab/run.py) verified HTTPS, applied a temporary deny rule, rejected a duplicate alert and verified automatic removal. | The run checked the configuration of a dedicated, unattached test ACL. |
| **CSR1000v**, local virtual router | On **8 December 2026**, the [CSR1000v runner](./Person_A_Contribution/person_A_rofiat_live_lab/run_csr1000v.py) verified HTTPS, added a temporary rule, rejected a duplicate and verified expiry after the 60-second demo TTL. The final ACL matched the starting ACL. | This IOS XE image required RESTCONF `PATCH` and the `host` field. A rerun requires a reachable authorised lab device, the dedicated `COM732-LAB` ACL and a trusted CA certificate supplied via `COM732_CA_FILE`. The recorded run used `check` and `demo`. |

Both demonstrations verified device configuration changes and restoration. The ACL was unattached in both runs, so packet-level filtering was outside the demonstration scope. See the [live lab guide](./Person_A_Contribution/person_A_rofiat_live_lab/README.md) for the documented modes.

## Verification at a glance

The reviewed GitHub ZIP passed **235 selected offline tests and five subtests** on 9 December 2026. These comprised 6 integration tests, 196 API tests, 21 preprocessor tests and 12 mock-driver tests. The policy tests are included in the API total. The local Bandit 1.9.4 scan reported **0 high, 8 medium and 565 low findings**. The eight medium findings were B310 URL-opening warnings. See the [workflow](./.github/workflows/com732-checks.yml) for the exact suite commands and [Actions](https://github.com/Rofiat05/Automated-threat-enforcement-system/actions) for the status of the submitted commit.

The driver CLI startup errors were reproduced separately. To run the working paths, use the [API guide](./enforcer_api/README.md), [offline integration guide](./Person_A_Contribution/person_A_rofiat_integration/README.md) or [live lab guide](./Person_A_Contribution/person_A_rofiat_live_lab/README.md). The [original Cisco driver](./person_A_rofiat_cisco_driver/) remains available for the original offline integration path. The shared merged driver includes a local JSON ACL simulator for API tests and uses device-specific adapters in the live runners.

## Project records

- [Detailed group overview and team responsibilities](./README%20%28Person%20A%20Rofiat%29.md)
- [Project roadmap and assigned roles](./COM732_ROAD%20MAP%20%28Person%20A%20Rofiat%29.md)
- [Group Gantt chart](./Gantt%20Chart%20for%20Group%20%28Person%20A%20Rofiat%29.xlsx)
- [Risk register](./risk_register%20%28Person%20A%20Rofiat%29.md)

Reviewing Automated Checks on GitHub

To review the automated test and security evidence:

1. Open the repository.
2. Select the Actions tab.
3. Open the COM732 automated checks workflow.
4. Select the relevant workflow run.
5. Open offline-tests to examine the test results and code coverage.
6. Open security to examine the Bandit and dependency audit results.
7. Review the available artifacts and annotations.

Supporting evidence:

- [CSR1000v demonstration and documentation — PR #39](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/39)
- [Successful GitHub Actions run #24](https://github.com/Rofiat05/Automated-threat-enforcement-system/actions/runs/48349390402)
- [Person F verification evidence — PR #44](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/44)

### Interpreting the Live Demonstration Results

The live demonstrations followed three main verification stages.

| Stage | Expected observation |
|---|---|
| BEFORE | The original dedicated lab ACL is recorded. |
| DURING | A temporary deny rule is added for the eligible test IP address. |
| AFTER | The expiry worker removes the temporary rule and restores the original ACL. |

The CSR1000v demonstration also confirmed that submitting the same alert twice did not create duplicate rules.

The demonstrations established successful configuration-level enforcement and automatic recovery using both Cisco devices. Packet-level traffic filtering through an attached ACL requires separate verification.

### Final Project Outcome

The project demonstrated how Python-based automation can support cybersecurity monitoring, security alert correlation, risk-based decision-making and temporary network enforcement.

The integrated components were examined through repeatable offline tests and controlled Cisco laboratory demonstrations.

The detailed component status, known defects, unfinished features, individual contributions and outstanding verification activities are documented in the following sections of this README.
