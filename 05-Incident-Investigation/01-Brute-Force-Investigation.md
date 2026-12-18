
# Incident Investigation Report — AWS Console Failed Login

## 1. Incident Overview

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-001 |
| Jira Ticket ID | AWSIR-1 |
| Incident Title | AWS Console Failed Login – Potential Brute Force Activity |
| Incident Category | Authentication Failure |
| Initial Incident Severity | Medium |
| Final Incident Severity | Informational |
| Jira Priority | Medium |
| Detection Source | AWS CloudTrail |
| Monitoring Tool | Splunk Enterprise |
| MITRE ATT&CK Technique | T1110 — Brute Force |
| MITRE ATT&CK Tactic | Credential Access |
| Final Jira Status | Done |

## 2. Executive Summary

Multiple failed AWS Management Console authentication events originating from the same source IP address were identified through AWS CloudTrail logs and investigated using Splunk Enterprise.

The investigation involved reviewing six failed authentication events, correlating eight successful login events, verifying source IP ownership, and reviewing the associated AWS identity information.

The activity was confirmed as intentionally generated authorized security testing within the AWS lab environment.

No evidence of unauthorized successful authentication or account compromise was established from the reviewed events.

## 3. Detection Details

| Parameter | Observed Value |
|---|---|
| Event Name | ConsoleLogin |
| Login Status | Failure |
| Source IP Address | Redacted for public documentation |
| Total Failed Login Attempts | 6 |
| First Seen | 10 December 2026, 18:41:47 |
| Last Seen | 11 December 2026, 22:38:46 |
| Identity Type | IAMUser |
| AWS Region Observed | eu-north-1 |

Timestamps are recorded as displayed in the original Jira incident. The timezone was not independently verified.

## 4. Investigation Tools

| Tool | Purpose |
|---|---|
| AWS CloudTrail | Authentication event records |
| Splunk Enterprise | Log analysis and event correlation |
| AWS IAM | Identity and access review |
| Jira Cloud | Incident tracking and documentation |

## 5. Investigation Methodology

### 5.1 Failed Login Event Analysis

Reviewed AWS CloudTrail ConsoleLogin events in Splunk Enterprise and identified six failed authentication events associated with the same source IP address.

Unique CloudTrail event IDs were used during event analysis to avoid duplicate counting.

### 5.2 Source IP Correlation

Correlated the source IP address across the reviewed authentication events.

Source IP ownership was verified through confirmation from the authorized lab operator.

### 5.3 Successful Login Analysis

Reviewed eight successful AWS Console login events associated with the same source IP address.

The successful authentication records were analyzed to identify the associated AWS identity and role information.

### 5.4 IAM Identity Investigation

Reviewed AWS identity information associated with the authentication events.

The AccountFullAccessRole was identified in the reviewed successful login records.

### 5.5 Activity Authorization Verification

Confirmed that the failed authentication attempts were intentionally generated as part of authorized AWS security testing.

The reviewed activity was therefore classified as benign rather than a confirmed malicious brute-force attack.

## 6. Investigation Timeline

| Date | Activity |
|---|---|
| 10 December 2026 | First recorded failed authentication event |
| 11 December 2026 | Last recorded failed authentication event |
| 15 December 2026 | Investigation evidence attached to Jira |
| Final Review | Source ownership and activity authorization confirmed |
| Incident Closure | Investigation completed and Jira status marked Done |

## 7. Investigation Findings

- Six failed AWS Console login events were investigated.
- Eight successful authentication events were correlated.
- The reviewed authentication events were associated with the same source IP address.
- Source IP ownership was confirmed by the lab operator.
- AccountFullAccessRole was identified in the reviewed successful login records.
- Failed authentication attempts were intentionally generated during authorized security testing.
- No evidence of unauthorized successful authentication was established.
- No evidence of account compromise was established from the reviewed events.

## 8. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1110 |
| Technique Name | Brute Force |
| Tactic | Credential Access |
| Tactic ID | TA0006 |

Reference: https://attack.mitre.org/techniques/T1110/

The observed authentication failure pattern was consistent with potential brute-force activity. However, investigation confirmed that the activity originated from authorized lab testing.

## 9. Incident Classification

| Parameter | Final Assessment |
|---|---|
| Classification | Benign True Positive |
| Activity Type | Authorized Security Testing |
| Final Severity | Informational |
| Unauthorized Successful Authentication | Not Established |
| Account Compromise | No Evidence Identified |
| Containment Required | No |
| Investigation Status | Completed |
| Jira Status | Done |

The detection correctly identified the intended authentication failure pattern. The activity was benign because it was intentionally generated within an authorized lab environment.

## 10. Response Actions

- Reviewed failed authentication events.
- Correlated successful authentication events.
- Verified source IP ownership.
- Reviewed associated IAM identity information.
- Confirmed activity authorization.
- Documented investigation findings in Jira.
- Attached supporting investigation evidence.
- Completed the investigation.

No containment action was required because the reviewed activity was confirmed as authorized security testing.

## 11. Security Recommendations

- Continue monitoring AWS Console authentication events.
- Verify MFA enforcement for human administrative access.
- Investigate repeated authentication failures.
- Correlate failed and successful authentication activity.
- Review unfamiliar source IP addresses.
- Regularly review privileged IAM access.
- Maintain authentication monitoring and incident documentation.

## 12. Investigation Evidence

The following evidence files were attached to the Jira incident:

| Evidence File | Purpose |
|---|---|
| Failed_Login_Investigation.png | Failed authentication event analysis |
| Failed_Login_IP_Correlation.png | Source IP correlation |
| Successful_Login_Investigation.png | Successful authentication event analysis |
| IAM_Role_Identity_Investigation.png | AWS identity and role investigation |
| AWSIR-1_Incident_Closure.png | Jira incident status and investigation findings |

Sensitive source IP addresses and AWS identifiers must be sanitized before public repository publication.

## 13. Incident Labels

- aws-security
- brute-force
- cloudtrail
- failed-login
- soc-investigation
- splunk

## 14. Final Conclusion

The investigation successfully demonstrated a SOC incident investigation workflow involving AWS CloudTrail, Splunk Enterprise, authentication event correlation, identity investigation, activity authorization verification, and Jira incident documentation.


Final Classification: Benign True Positive — Authorized Security Testing.