# AWS Unauthorized API Activity Detection

## 1. Detection Overview

This detection identifies AWS API operations that were denied due to authorization or access permission failures.

AWS CloudTrail logs are collected through Amazon CloudWatch Logs and analyzed using Splunk Enterprise to identify potentially unauthorized API activities, permission probing, and suspicious cloud service discovery attempts.

## 2. Detection Details

| Parameter | Configuration |
|---|---|
| Alert Name | SOC-Unauthorized-API-Activity-Alert |
| SIEM Platform | Splunk Enterprise |
| Data Source | AWS CloudTrail |
| Log Collection | Amazon CloudWatch Logs |
| Index | main |
| Sourcetype | aws:cloudwatchlogs |
| Monitored Error Pattern 1 | AccessDenied |
| Monitored Error Pattern 2 | UnauthorizedOperation |
| Alert Severity | Medium |
| MITRE ATT&CK Technique | T1526 — Cloud Service Discovery |
| MITRE ATT&CK Tactic | Discovery |
| Tactic ID | TA0007 |

## 3. Implemented SPL Query

```spl
index=main sourcetype="aws:cloudwatchlogs"
source="*/aws/cloudtrail/soc-security-logs:*"
| spath
| eval errorCode=mvindex(errorCode,0)
| search errorCode IN ("*AccessDenied*","*UnauthorizedOperation*")
| eval eventID=mvindex(eventID,0),
       eventName=mvindex(eventName,0),
       eventSource=mvindex(eventSource,0),
       sourceIPAddress=mvindex(sourceIPAddress,0)
| dedup eventID
| eval severity="Medium"
| eval alert_type="Unauthorized API Activity"
| table _time eventID eventName eventSource userIdentity.arn sourceIPAddress errorCode alert_type severity
| sort - _time
```

## 4. Monitored Error Patterns

| Error Pattern | Description |
|---|---|
| AccessDenied | An API request was denied due to access restrictions |
| AccessDeniedException | A service-specific access denial exception |
| UnauthorizedOperation | The requesting identity was not authorized to perform the operation |
| Client.UnauthorizedOperation | A service-specific unauthorized operation error |

Wildcard matching allows the detection to identify error codes containing the configured patterns.

## 5. Detection Logic

| SPL Command | Purpose |
|---|---|
| index, sourcetype, source | Selects AWS CloudTrail logs |
| spath | Extracts JSON event fields |
| mvindex(errorCode,0) | Selects the first error code value |
| search errorCode IN | Filters matching authorization error patterns |
| mvindex | Normalizes multivalue event fields |
| dedup eventID | Removes duplicate event records |
| eval severity | Assigns Medium detection severity |
| eval alert_type | Labels unauthorized API activity |
| table | Displays relevant investigation fields |
| sort | Displays the most recent events first |

## 6. Detection Workflow

1. An AWS identity attempts to perform an API operation.
2. AWS denies the request due to authorization restrictions.
3. CloudTrail records the API operation and associated error code.
4. CloudTrail delivers the event to CloudWatch Logs.
5. The Splunk Add-on for AWS collects the security event.
6. Splunk identifies matching authorization error patterns.
7. A Medium-severity detection result is generated.
8. The SOC analyst investigates the denied API activity.

## 7. Alert Configuration

| Parameter | Configuration |
|---|---|
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Execution Frequency | Every 5 minutes |
| Search Time Range | Last 30 minutes |
| Trigger Condition | Number of results greater than 0 |
| Trigger Mode | Per result |
| Throttling | Enabled |
| Suppression Field | eventID |
| Suppression Duration | 60 minutes |
| Alert Expiration | 24 hours |
| Severity | Medium |
| Alert Action | Add to Triggered Alerts |

## 8. Practical Validation

The detection was validated through authorized AWS IAM permission testing and historical CloudTrail event analysis.

An IAM identity with restricted permissions attempted to perform the CreateUser API operation. AWS denied the operation and generated an AccessDenied error.

The corresponding CloudTrail event was collected and analyzed using Splunk Enterprise.

During historical detection validation, Splunk returned 190 matching authorization-related events, including denied List and Describe operations.

The scheduled Splunk alert was successfully triggered and verified through the Triggered Alerts interface.

## 9. Incident Investigation

The SOC investigation included:

- Reviewing the event timestamp and event ID.
- Identifying the attempted API operation.
- Identifying the targeted AWS service.
- Reviewing the initiating IAM identity.
- Identifying the source IP address.
- Reviewing the associated authorization error.
- Performing source IP reputation analysis.
- Verifying whether the activity was authorized.
- Reviewing relevant IAM permission restrictions.
- Documenting investigation findings in Jira.

## 10. Investigation Outcome

| Parameter | Result |
|---|---|
| Detected Activity | Unauthorized API Activity |
| Controlled Test Operation | CreateUser |
| Controlled Test Error | AccessDenied |
| Historical Matching Events | 190 |
| Alert Severity | Medium |
| Controlled Test Authorization | Authorized Security Testing |
| Controlled Test Classification | Benign True Positive |
| Alert Validation | Successful |

The detection successfully identified the intended authorization failure pattern.

The controlled test was confirmed as authorized security testing. The historical matching events were not independently established as malicious activity.

## 11. Detection Limitations

- Legitimate users with insufficient permissions may trigger the detection.
- AWS services and automated processes may generate authorization errors.
- Incorrect IAM configurations may produce matching events.
- The detection does not require repeated attempts from the same identity or IP address.
- Successful unauthorized operations are not identified by this error-based detection.
- Authorization errors outside the configured patterns may not be detected.
- A denied API request does not independently establish malicious intent.
- The detection does not distinguish cloud discovery operations from other API activities.
- Additional identity, permission, and behavioral context is required for accurate incident classification.

## 12. Security Recommendations

- Implement least-privilege IAM permissions.
- Regularly review IAM policies and role permissions.
- Investigate unexpected authorization failures.
- Monitor repeated denied API operations.
- Correlate API activity with authentication events.
- Review unusual cloud service discovery activities.
- Prefer temporary credentials where supported.
- Consider identity-based and threshold-based detection rules.
- Tune alerting to reduce noise from legitimate AWS service activity.

## 13. MITRE ATT&CK Reference

- Technique ID: T1526
- Technique Name: Cloud Service Discovery
- Tactic: Discovery
- Tactic ID: TA0007
- Reference: https://attack.mitre.org/techniques/T1526/

This mapping applies when the detected API activity is consistent with attempts to discover cloud services. Not every AccessDenied or UnauthorizedOperation event represents Cloud Service Discovery.

## 14. Validation Status

Implemented, tested, and validated within an authorized AWS security lab environment.