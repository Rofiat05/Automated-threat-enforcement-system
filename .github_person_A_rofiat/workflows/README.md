# Person A GitHub Actions contribution

**Rofiat Adegbemisola Toromade**
COM732 project manager and integration lead

I set up the GitHub Actions workflow to run the offline integration and functionality tests, enforce 65% minimum code coverage, scan the Python code with Bandit and audit pinned dependencies with pip-audit. The workflow saves the Bandit report and fails the job if it finds a high-severity Bandit finding.

[Open the workflow source](../../.github/workflows/com732-checks.yml). Its path from the project root is `.github/workflows/com732-checks.yml`. GitHub Actions loads workflow files from that directory.

[Pull request #34](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/34) added the automated checks. [Pull request #35](https://github.com/Rofiat05/Automated-threat-enforcement-system/pull/35) updated the Bandit workflow and documented a test-only finding.
