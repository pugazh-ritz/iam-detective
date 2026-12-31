## v0.1.0 · Experimental

IAM Detective compares denied Google Cloud audit events with current IAM evaluations. It makes no policy changes.

- Run `doctor` to check diagnostic access before an investigation.
- Analyze an exported audit log offline or query a project with time, caller, resource and result limits.
- Compare recorded checks with allow, deny and overall Policy Troubleshooter decisions. Inspect visible inherited deny rules and group exceptions.
- Get a grouped terminal summary, verbose evidence or JSON for automation.

**Limitations:** Current IAM state cannot reconstruct past membership or policies. Incomplete access and rate limits can leave findings unresolved. Review the evidence before changing any roles.

Download the ZIP for your platform and verify it with SHA256SUMS. Binaries are unsigned. See the [README](https://github.com/pugazh-ritz/iam-detective/blob/v0.1.0/README.md) for setup and privacy guidance.
