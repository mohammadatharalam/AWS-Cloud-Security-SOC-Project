# AWS Console Brute Force Detection

## 1. Detection Overview

This detection identifies potential brute-force attacks against the AWS Management Console by monitoring repeated failed authentication attempts originating from the same source IP address.

## 2. Detection Details

| Parameter | Configuration |
|---|---|
| Alert Name | SOC-Brute-Force-Detection-Alert |
| SIEM Platform | Splunk Enterprise |
| Data Source | AWS CloudTrail |
| Log Collection | Amazon CloudWatch Logs |
| Index | main |
| Sourcetype | aws:cloudwatchlogs |
| Detection Threshold | 5 or more failed login attempts |
| Aggregation Window | 10 minutes |
| Alert Severity | High |
| MITRE ATT&CK Technique | T1110 — Brute Force |
| MITRE ATT&CK Tactic | Credential Access |
| Tactic ID | TA0006 |

## 3. Implemented SPL Query

```spl
index=main sourcetype="aws:cloudwatchlogs" source="*/aws/cloudtrail/soc-security-logs:*"
| spath
| search eventName="ConsoleLogin" responseElements.ConsoleLogin="Failure"
| eval eventID=mvindex(eventID,0), sourceIPAddress=mvindex(sourceIPAddress,0), eventTime=mvindex(eventTime,0)
| dedup eventID
| eval _time=strptime(eventTime,"%Y-%m-%dT%H:%M:%SZ")
| bin _time span=10m
| stats dc(eventID) as failed_attempts by _time sourceIPAddress
| where failed_attempts >= 5
| eval severity="High"
| eval alert_type="Potential Brute Force Attack"
| sort - failed_attempts
```

## 4. Detection Logic

| SPL Command | Purpose |
|---|---|
| index, sourcetype, source | Selects AWS CloudTrail logs |
| spath | Extracts fields from JSON events |
| search | Filters failed AWS Console login events |
| mvindex | Selects the first value from multivalue fields |
| dedup eventID | Removes duplicate event records |
| strptime | Converts the CloudTrail event timestamp |
| bin | Groups events into fixed 10-minute intervals |
| stats dc(eventID) | Counts distinct failed login events per source IP |
| where | Filters results containing at least five failed attempts |
| eval severity | Assigns High detection severity |
| eval alert_type | Labels the potential security threat |
| sort | Prioritizes IP addresses with higher failure counts |

## 5. Detection Workflow

1. Failed AWS Console authentication events are recorded by CloudTrail.
2. CloudTrail delivers security logs to CloudWatch Logs.
3. The Splunk Add-on for AWS collects the logs.
4. Splunk extracts and analyzes authentication events.
5. Failed login attempts are grouped by source IP and time interval.
6. A detection result is generated when the configured threshold is met.
7. The SOC analyst investigates the triggered alert.

## 6. Practical Validation

The detection was validated using authorized AWS authentication testing and historical CloudTrail events.

The scheduled Splunk alert was successfully triggered and verified through the Triggered Alerts interface.

## 7. Incident Investigation

The SOC investigation included:

- Reviewing failed AWS Console login events.
- Identifying the source IP address.
- Performing IP reputation analysis.
- Correlating failed and successful authentication events.
- Verifying the source of the activity.
- Documenting the investigation in Jira.

## 8. Investigation Outcome

| Parameter | Result |
|---|---|
| Failed Login Events Investigated | 6 |
| Successful Login Events Correlated | 8 |
| Source Activity | Authorized Lab Testing |
| Final Classification | Benign True Positive |
| Final Incident Severity | Informational |
| Containment Required | No |
| Investigation Status | Completed |

The detection successfully identified the intended authentication failure pattern. The investigated activity was confirmed as authorized security testing.

## 9. Detection Limitations

- Legitimate users entering incorrect passwords may trigger the detection.
- Distributed brute-force attempts originating from multiple IP addresses may evade the threshold.
- Attempts crossing fixed 10-minute interval boundaries may not be grouped together.
- Shared source IP addresses may combine authentication failures from multiple users.
- A triggered alert does not independently confirm account compromise.
- Successful authentication events require separate correlation.

## 10. Security Recommendations

- Enforce MFA for AWS administrative access.
- Monitor repeated authentication failures.
- Correlate failed and successful login events.
- Investigate unfamiliar source IP addresses.
- Review authentication patterns and IAM permissions.
- Consider additional detections for distributed authentication attacks.

## 11. MITRE ATT&CK Reference

- Technique ID: T1110
- Technique Name: Brute Force
- Tactic: Credential Access
- Tactic ID: TA0006
- Reference: https://attack.mitre.org/techniques/T1110/

## 12. Validation Status

Implemented, tested, and validated within an authorized AWS security lab environment.