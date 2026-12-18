# AWS IAM Privilege Escalation Detection

## 1. Detection Overview

This detection monitors sensitive AWS IAM policy and permission modification activities that may indicate potential privilege escalation or persistence within an AWS environment.

The detection focuses on IAM operations without a recorded error code using AWS CloudTrail logs ingested into Splunk Enterprise.

## 2. Detection Details

| Parameter | Configuration |
|---|---|
| Alert Name | SOC-IAM-Privilege-Escalation-Alert |
| SIEM Platform | Splunk Enterprise |
| Data Source | AWS CloudTrail |
| Log Collection | Amazon CloudWatch Logs |
| Index | main |
| Sourcetype | aws:cloudwatchlogs |
| Monitored Service | iam.amazonaws.com |
| Monitored API Operations | 10 |
| Alert Severity | High |
| MITRE ATT&CK Technique | T1098.003 — Additional Cloud Roles |
| MITRE ATT&CK Tactics | Persistence, Privilege Escalation |
| Tactic IDs | TA0003, TA0004 |

## 3. Implemented SPL Query

```spl
index=main sourcetype="aws:cloudwatchlogs" source="*/aws/cloudtrail/soc-security-logs:*"
| spath
| search eventSource="iam.amazonaws.com"
| search eventName IN ("AttachUserPolicy","AttachRolePolicy","AttachGroupPolicy","PutUserPolicy","PutRolePolicy","PutGroupPolicy","CreatePolicyVersion","SetDefaultPolicyVersion","AddUserToGroup","UpdateAssumeRolePolicy")
| eval eventID=mvindex(eventID,0), eventName=mvindex(eventName,0), sourceIPAddress=mvindex(sourceIPAddress,0), errorCode=mvindex(errorCode,0)
| dedup eventID
| where isnull(errorCode)
| eval severity="High"
| eval alert_type="Potential IAM Privilege Escalation"
| table _time eventID eventName sourceIPAddress userIdentity.arn requestParameters.userName requestParameters.roleName alert_type severity
| sort - _time
```

## 4. Monitored IAM Operations

| API Operation | Security Significance |
|---|---|
| AttachUserPolicy | Attaches a managed policy to an IAM user |
| AttachRolePolicy | Attaches a managed policy to an IAM role |
| AttachGroupPolicy | Attaches a managed policy to an IAM group |
| PutUserPolicy | Creates or modifies an inline user policy |
| PutRolePolicy | Creates or modifies an inline role policy |
| PutGroupPolicy | Creates or modifies an inline group policy |
| CreatePolicyVersion | Creates a new managed policy version |
| SetDefaultPolicyVersion | Changes the active managed policy version |
| AddUserToGroup | Adds a user to an IAM group |
| UpdateAssumeRolePolicy | Modifies an IAM role trust policy |

These operations may grant additional permissions, modify access relationships, or establish persistence when performed maliciously.

## 5. Detection Logic

| SPL Command | Purpose |
|---|---|
| index, sourcetype, source | Selects AWS CloudTrail logs |
| spath | Extracts JSON event fields |
| search eventSource | Filters AWS IAM service activities |
| search eventName IN | Selects ten sensitive IAM operations |
| mvindex | Normalizes multivalue fields |
| dedup eventID | Removes duplicate event records |
| where isnull(errorCode) | Excludes operations with recorded error codes |
| eval severity | Assigns High detection severity |
| eval alert_type | Labels potential privilege escalation |
| table | Displays relevant investigation fields |
| sort | Displays the most recent events first |

## 6. Detection Workflow

1. An IAM policy or permission modification occurs.
2. AWS CloudTrail records the API operation.
3. CloudTrail delivers the event to CloudWatch Logs.
4. Splunk collects and processes the security event.
5. The detection rule identifies matching IAM operations.
6. Duplicate events and operations with error codes are excluded.
7. A High-severity detection result is generated.
8. The SOC analyst investigates the activity.

## 7. Alert Configuration

| Parameter | Configuration |
|---|---|
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Execution Frequency | Every 5 minutes |
| Search Time Range | Last 2 hours |
| Trigger Condition | Number of results greater than 0 |
| Trigger Mode | Per result |
| Suppression Field | eventID |
| Severity | High |
| Alert Action | Add to Triggered Alerts |

## 8. Practical Validation

The detection was validated using authorized IAM policy modification activities and historical CloudTrail events.

The scheduled Splunk alert was successfully triggered and verified through the Triggered Alerts interface.

## 9. Incident Investigation

The SOC investigation included:

- Identifying the IAM API operation.
- Reviewing the event timestamp and event ID.
- Identifying the source IP address.
- Reviewing the initiating IAM identity.
- Identifying the affected IAM user or role.
- Reviewing the associated permission modification.
- Verifying whether the activity was authorized.
- Documenting investigation findings in Jira.

## 10. Investigation Outcome

The investigated IAM activities were confirmed as authorized lab testing.

| Parameter | Result |
|---|---|
| Activity Type | IAM Policy and Permission Modification |
| Authorization | Authorized Security Testing |
| Classification | Benign True Positive |
| Containment Required | No |
| Investigation Status | Completed |

The detection identified the intended IAM modification activity. A matching API operation alone does not establish that privilege escalation actually occurred.

## 11. Detection Limitations

- Legitimate administrative activities may trigger the alert.
- Authorized automation may generate matching events.
- The query does not compare permissions before and after a modification.
- The query does not determine whether effective privileges increased.
- Failed IAM modification attempts are excluded.
- Privilege escalation techniques outside the monitored API list may not be detected.
- Missing error codes do not independently prove successful privilege escalation.
- Additional context is required to distinguish legitimate administration from malicious activity.

## 12. Security Recommendations

- Enforce least-privilege IAM permissions.
- Regularly review IAM policies and role trust relationships.
- Monitor sensitive IAM permission modifications.
- Investigate unexpected policy attachments.
- Prefer temporary credentials over long-term access keys.
- Review privileged IAM group memberships.
- Correlate IAM changes with approved administrative activities.

## 13. MITRE ATT&CK Reference

- Technique ID: T1098.003
- Technique Name: Account Manipulation — Additional Cloud Roles
- Tactics: Persistence, Privilege Escalation
- Tactic IDs: TA0003, TA0004
- Reference: https://attack.mitre.org/techniques/T1098/003/

This mapping represents potential adversary behavior involving additional cloud permissions or roles. Not every monitored IAM operation necessarily represents this technique.

## 14. Validation Status

Implemented, tested, and validated within an authorized AWS security lab environment.