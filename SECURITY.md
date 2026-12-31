# Security

Use [private vulnerability reporting](https://github.com/pugazh-ritz/iam-detective/security/advisories/new) for suspected vulnerabilities. Include the affected version, operating system, expected behavior and a minimal synthetic reproduction. Keep sensitive reports out of public issues.

Never send real audit data, access tokens, credential files, internal URLs, project identifiers, principal emails or group names. Scrub terminal output and screenshots. If a credential has been exposed, follow your organization's incident process.

Use trusted input files and approved Application Default Credentials. Live checks make read-only requests that can consume quota and appear in audit logs. Output may contain identities and policy details. Keep reports private. Review the limits of current policy evaluation before acting on any finding.
