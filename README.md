# IAM Detective

Compare what a Google Cloud audit log recorded with what IAM Policy Troubleshooter v3 evaluates today. This experimental CLI makes no policy changes. It cannot reconstruct historical IAM policies or identify every cause of an HTTP 403.

## Install v0.1.0

Download the matching ZIP and SHA256SUMS from [GitHub Releases](https://github.com/pugazh-ritz/iam-detective/releases/tag/v0.1.0). Compare the archive hash with the matching line before extracting. These experimental builds are unsigned. Checksums verify file integrity. Follow your operating system’s security policy.

| Platform | Intel or AMD 64-bit | Apple Silicon or ARM64 |
| --- | --- | --- |
| macOS | darwin_amd64 | darwin_arm64 |
| Linux | linux_amd64 | linux_arm64 |
| Windows | windows_amd64 | windows_arm64 |

On macOS or Linux, replace the filename as needed.

```sh
archive=iam-detective_v0.1.0_darwin_arm64.zip
# Linux also supports sha256sum.
shasum -a 256 "$archive"
# After checking the hash
unzip "$archive" -d iam-detective-bin
./iam-detective-bin/iam-detective --version
```

On Windows, use PowerShell.

```powershell
$archive = 'iam-detective_v0.1.0_windows_amd64.zip'
Get-FileHash -Algorithm SHA256 $archive
# After checking the hash
Expand-Archive $archive -DestinationPath iam-detective-bin
.\iam-detective-bin\iam-detective.exe --version
```

## Synthetic demonstration

A VM creation request failed. The caller passed the create check and failed a separate service account check. The following excerpt shows the key columns from the offline example.

```text
IAM Detective   |   1 denied request

PERMISSION                 CALLER   COUNT  AUDIT    CURRENT
compute.instances.create   example  1      granted  offline
iam.serviceAccounts.actAs  example  1      denied   offline
```

## Try it offline

From a source checkout with Go 1.26 or later, run the synthetic incident.

    go run . investigate --file testdata/incident.json

Or build a local executable.

    go build -o iam-detective .
    ./iam-detective investigate --file testdata/incident.json --format json
    go test -v ./...

The synthetic insert request has a granted create check and a denied actAs check. OFFLINE means no evaluation was requested. TestMismatch simulates both evaluations returning CAN_ACCESS and verifies that only actAs is flagged. Tests use no Google credentials.

## Read a project

Use existing Application Default Credentials with visibility into the relevant logs. If authorized, local ADC can be configured with gcloud auth application-default login. The active gcloud CLI identity can differ from ADC. Use a narrow time range.

    ./iam-detective investigate --project PROJECT_ID --last 15m --principal EMAIL
    ./iam-detective investigate --project PROJECT_ID --last 15m --principal EMAIL --evaluate --format json

Project mode reads all visible matching pages via Cloud Logging entries.list. File mode expects a JSON array of LogEntry objects. Both select protoPayload.status.code 7 (PERMISSION_DENIED), not every HTTP 403. The time window only applies to project mode. An empty result cannot establish that no denial occurred.

Both --evaluate and --diagnose call Policy Troubleshooter, including in file mode. It sends one request per supported check with the recorded principal email, full resource name, permission and request time where available. This consumes API quota. Use trusted inputs. Keep logs and reports private. Results may contain identities and resource names.

## Read the evidence

- Match the insert ID, time, service, method, target and caller to the incident before interpreting a result. Check impersonation separately.
- A mismatch is a lead. The evaluation uses current policies. Request time supplies condition context only. Other condition attributes, inherited visibility, group membership and policy changes can affect results.
- A missing granted field remains UNKNOWN. Relative projects/ names are expanded only when matching check metadata supplies a consistent Google service and resource name. Other relative names are skipped. Repeated tuples within one event share one evaluation. Errors, partial responses and unknown states never establish access. Check individual results even when the command exits successfully.
- If every check evaluates to CAN_ACCESS, inspect the original status details, policy-denied logs, perimeter violations and service-specific restrictions. A denied check may be optional. Verify the operation's required permissions before considering changes.

[Audit log schema](https://docs.cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog) · [Policy Troubleshooter](https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access)

Apache-2.0

## Investigate an allow grant with an unknown deny result

    ./iam-detective investigate --file audit.json --evaluate --inspect-deny

The overall decision remains UNKNOWN_INFO when an allow grant is visible but the deny evaluation is incomplete. Run `go test -v -run TestGrantWithUnknownDeny` to reproduce this offline with a synthetic HTTP transport.

With --inspect-deny the tool reads IAM v2 deny policies at visible Resource Manager attachment points returned by Troubleshooter. It compares the canonical permission with exact or wildcard entries, respects permission exclusions, reports direct targets and exceptions, and asks Cloud Identity about current transitive membership for listed groups. It flags updates after the event. A rule match is a lead only. Conditions, aliases, unsupported principal sets, missing ancestors and historical group membership need separate verification. A failed or empty membership response remains unknown.

This option sends caller and group identifiers to Cloud Identity and uses additional API quota. Visibility depends on existing permissions to list and read deny policies and inspect groups. Keep output private. The tool never changes grants or policies. See [IAM deny policies](https://cloud.google.com/iam/docs/deny-overview).

Independent community project. No Google affiliation or endorsement.

## Exit status

The command returns a nonzero status for invalid inputs, failed evaluations, incomplete evaluation responses and failed IAM policy list or get operations. It still writes the available report when lookups fail. A completed evaluation with UNKNOWN_INFO or UNKNOWN_CONDITIONAL can exit successfully. Check individual findings for skipped tuples, missing context and unresolved membership. A successful exit never certifies access.

## Bound a Cloud Logging query

Use `--limit 10` for the newest ten matching project entries or `--resource projects/example/services/example.googleapis.com` for an exact audit resource name. Project mode reads all matching pages by default. On HTTP 429, Logging retries the same page up to three times with 5, 15 and 45 second delays, honoring longer Retry-After values up to 90 seconds. Longer waits return an error. Other APIs have separate quotas and do not use this retry loop.

## Diagnostic API errors

The CLI uses GOOGLE_CLOUD_QUOTA_PROJECT when set, otherwise the quota_project_id in Application Default Credentials. This quota project receives API usage and can differ from the project being investigated. Check which project is authorized for your diagnostic requests. A Troubleshooter HTTP 403 describes the diagnostic request itself. It cannot explain a historical authorization failure.

## Full diagnosis

    ./iam-detective investigate --file audit.json --diagnose

This is shorthand for --evaluate --inspect-deny. It keeps investigating visible deny policies and group exceptions when an overall decision is unknown. Use --evaluate alone to avoid the extra IAM and Cloud Identity requests. Current visibility may be incomplete. No historical versions are reconstructed.

Verbose text groups repeated results by resolved resource, permission and recorded outcome within each event. JSON preserves each check and adds NextSteps. During a scan the CLI reuses small policy and membership GET responses, including 403 and 429, in memory for this run. The first rate-limited GET without a Retry-After header gets one retry after five seconds. Run again later for fresh evidence. Failed policy reads produce a partial report and nonzero exit.

## Reading the terminal summary

The default table groups checks by resource, caller, permission and decision. COUNT counts requests in each row, so a request involving different checks may appear in multiple rows. AUDIT is the recorded check. ALLOW and DENY are components of the current evaluation. CURRENT is the overall evaluation. A dash means no value was returned. Partial results still cause a nonzero exit.

Add --verbose for per-event timestamps, full identities and evidence. Use --format json to preserve every original check.

## Check access before investigating

    ./iam-detective doctor --project PROJECT_ID --organization ORG_NUMBER --group team@example.com

Add --format json for automation. With no arguments the command checks the ADC email and uses GOOGLE_CLOUD_PROJECT if set. Omitted scopes are marked SKIP. The quota project is separate from the target. The organization and group are explicit inputs. The command does not establish that they are related to the project.

Doctor asks for one matching log entry, evaluates resourcemanager.projects.get for the ADC email, reads the organization IAM policy and effective serviceuser.services constraint, lists deny policies and reads up to three. It tests group lookup and requests one page of nested membership data. It discards log, policy and membership contents and reports only check results, identity and sampled policy IDs. Keep reports private.

READY (exit 0) means all sampled checks completed. PARTIAL (exit 1) includes unavailable scopes, unknown decisions, rate limits and failed requests. An empty log search can succeed. A successful membership search does not prove that the caller belongs to the group. A 403 on a diagnostic request does not establish why an earlier production operation failed.

## Access and privacy

| Check | Access to verify |
| --- | --- |
| Offline file | Local read access only |
| Cloud Logging | logging.logEntries.list and visibility into the selected log types |
| Troubleshooter | Access to the API and visibility into relevant allow and deny policies, roles and memberships |
| Organization preflight | resourcemanager.organizations.getIamPolicy and orgpolicy.policy.get |
| Deny inspection | iam.denypolicies.list and iam.denypolicies.get on each relevant scope |
| Group checks | Cloud Identity group lookup and transitive membership visibility |

Use the minimum authorized access for each check. [Security reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Release notes](CHANGELOG.md)
