# IAM Detective

Compare what a Google Cloud audit log recorded with what IAM Policy Troubleshooter v3 evaluates today. This experimental CLI makes no policy changes. It cannot reconstruct historical IAM policies or identify every cause of an HTTP 403.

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

Only --evaluate calls Policy Troubleshooter, including in file mode. It sends one request per supported check with the recorded principal email, full resource name, permission and request time where available. This consumes API quota. Use trusted inputs. Keep logs and reports private. Results may contain identities and resource names.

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
