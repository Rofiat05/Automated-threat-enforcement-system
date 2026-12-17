**Merged Cisco Driver – Person A and Person E Contributions**

Module: COM732 – Computer Fundamentals and Problem Solving

Project: Python-Based Linux Authentication Monitoring and Automated Network Response System

1. Person A (Rofiat) – Architecture, Communication and Integration

Assigned responsibilities:

* Cisco Driver technical architecture and mock environment
* RESTCONF client implementation and Cisco device connectivity
* API communication and configuration
* Connection security and error handling
* Integration with other project components

In addition to the core work above, I also handled integration testing, fixed driver import conflicts, and checked that the alert validation API, policy engine and merged Cisco Driver could talk to each other properly in a simulated environment.

Supporting evidence:

* Original Cisco driver
* Merged Cisco Driver integration tests
* Integration testing and fixes – Pull Request #23

2. Person E – Enforcement and Rule Lifecycle Management

Assigned responsibilities:

* IP-blocking logic
* Duplicate blocking rule prevention
* Temporary blocking and TTL expiry
* Rollback and recovery mechanisms
* Cisco Driver user documentation

Person E’s v1.1 contribution also covers improvements to block storage, expiry handling, IP validation, blocking policies and command-line operations.

Supporting evidence:

* CONTRIBUTION_README.md ([https://github.com/Rofiat05/Automated-threat-enforcement-system/blob/main/updated-repo/CONTRIBUTION_README.md](https://github.com/Rofiat05/Automated-threat-enforcement-system/blob/main/updated-repo/CONTRIBUTION_README.md))
* CISCO_DRIVER_USER_GUIDE.md ([https://github.com/Rofiat05/Automated-threat-enforcement-system/blob/main/updated-repo/CISCO_DRIVER_USER_GUIDE.md](https://github.com/Rofiat05/Automated-threat-enforcement-system/blob/main/updated-repo/CISCO_DRIVER_USER_GUIDE.md))
* ENHANCEMENTS_v1.1.md ([https://github.com/Rofiat05/Automated-threat-enforcement-system/blob/main/updated-repo/ENHANCEMENTS_v1.1.md](https://github.com/Rofiat05/Automated-threat-enforcement-system/blob/main/updated-repo/ENHANCEMENTS_v1.1.md))
* Testing and supporting evidence

3. Merged Implementation

The merged Cisco Driver combines device communication with network enforcement so it can support the wider automated threat enforcement system.

The combined work can be seen in these files:

* Cisco Driver modules
* Merged Driver Adapter
* Mock Device
* Driver Demonstration
* Driver Tests

4. Integration and Testing

I added extra integration tests that cover:

* Blocking of an approved untrusted IP address
* Protection of trusted IP addresses
* Prevention of blocking internal IP addresses
* Rejection of duplicate alerts
* Checking that audit records are created correctly

After the fixes in Pull Request #23, the selected combined test suite recorded 171 passing tests.

Person E separately recorded 145 passing tests for the v1.1 enhanced version.

These numbers refer to the specific versions and test sets each of us ran.

5. Individual Attribution

The merged Cisco Driver is a joint effort. Individual contributions should be assessed using the original implementations, the responsibilities listed above, GitHub commits, pull requests and the supporting test evidence.
