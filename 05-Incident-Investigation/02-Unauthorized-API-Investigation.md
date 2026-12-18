# Incident Investigation Report — AWS Unauthorized API Activity

## 1. Incident Overview

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-002 |
| Jira Ticket ID | AWSIR-2 |
| Incident Title | AWS Unauthorized API Activity – IAM and SCP Access Denials |
| Incident Category | Unauthorized API Activity |
| Initial Severity | Medium |
| Detection Source | AWS CloudTrail |
| Monitoring Tool | Splunk Enterprise |
| Identity Type | AssumedRole |
| Jira Priority | Medium |
| MITRE ATT&CK Technique | T1526 — Cloud Service Discovery (Potential) |
| MITRE ATT&CK Tactic | Discovery |
| Jira Status | Done |

## 2. Executive Summary

A total of 188 unauthorized AWS API attempts were identified through AWS CloudTrail logs and investigated using Splunk Enterprise.

The investigation focused on denied API operations, associated IAM identities, source IP correlation, missing IAM permissions, and Service Control Policy (SCP) restrictions.

The reviewed events were associated with two assumed IAM roles: AccountFullAccessRole and SOC-Analyst-Role.

The investigation demonstrated how AWS authorization controls restrict API operations and how a SOC analyst can analyze access denial events to identify potential security concerns.

## 3. Detection Details

| Parameter | Observed Value |
|---|---|
| Total Unauthorized API Attempts | 188 |
| Source IP Address | Redacted for public documentation |
| Identity Type | AssumedRole |
| AccountFullAccessRole | 138 denied requests |
| SOC-Analyst-Role | 50 denied requests |
| First Seen | 10 December 2026, 02:15:11 |
| Last Seen | 14 December 2026, 00:02:25 |
| Detection Severity | Medium |

Timestamps are recorded as displayed in the original Jira incident. The timezone was not independently verified.

## 4. Investigation Tools

| Tool | Purpose |
|---|---|
| AWS CloudTrail | AWS API activity and authorization error records |
| Amazon CloudWatch Logs | Centralized AWS log collection |
| Splunk Enterprise | SPL-based event analysis and correlation |
| AWS IAM | Identity and permission analysis |
| Jira Cloud | Incident tracking and investigation documentation |

## 5. Investigation Methodology

### 5.1 Unauthorized API Event Analysis

Analyzed AWS CloudTrail events using Splunk Enterprise to identify API operations associated with authorization failures.

The investigation focused on access denial errors and the AWS identities responsible for the corresponding API requests.

### 5.2 Source IP Correlation

Reviewed the source IP address associated with the denied API operations.

Source IP correlation was used to establish relationships between the reviewed events and previously observed lab activity.

### 5.3 IAM Role Investigation

Identified two assumed IAM roles associated with the denied API requests.

| IAM Role | Denied Requests | Percentage |
|---|---:|---:|
| AccountFullAccessRole | 138 | 73.4% |
| SOC-Analyst-Role | 50 | 26.6% |
| Total | 188 | 100% |

The investigation identified AccountFullAccessRole as the identity associated with the largest number of denied requests.

A role name alone does not establish its effective permissions. IAM policies and applicable organizational restrictions must also be considered.

### 5.4 Access Denial Analysis

The denied API operations were categorized according to their authorization failure reasons.

| Access Denial Category | Event Count | Percentage |
|---|---:|---:|
| SCP Explicit Deny | 89 | 47.3% |
| Missing IAM Permission | 34 | 18.1% |
| Other Access Denial | 63 | 33.5% |
| Remaining Category Pending Verification | 2 | 1.1% |
| Total | 188 | 100% |

### 5.5 Service Control Policy Analysis

Identified 89 events associated with explicit Service Control Policy denials.

SCPs establish permission boundaries for applicable AWS organization accounts. An explicit SCP denial cannot be overridden by an IAM policy granting the same action.

These events demonstrate the importance of organizational permission restrictions in cloud security monitoring.

### 5.6 Missing IAM Permission Analysis

Identified 34 events associated with missing IAM permissions.

These events represent API requests for which the requesting identity did not have the required authorization.

### 5.7 Other Access Denial Analysis

Identified 63 events categorized as other access denials.

Two additional events remained pending category verification in the recorded incident description.

These events were retained as separate categories rather than assigning unsupported authorization failure reasons.

## 6. Investigation Timeline

| Date and Time | Activity |
|---|---|
| 10 December 2026, 02:15:11 | First recorded unauthorized API event |
| 10–14 December 2026 | Denied API activity associated with assumed IAM roles |
| 14 December 2026, 00:02:25 | Last recorded unauthorized API event |
| Investigation Phase | API activity, IAM identities, and denial categories analyzed |
| Final Jira Review | Incident workflow status marked Done |

## 7. Investigation Findings

- Identified 188 denied AWS API requests.
- Identified AssumedRole as the associated identity type.
- Correlated 138 denied requests with AccountFullAccessRole.
- Correlated 50 denied requests with SOC-Analyst-Role.
- Identified 89 explicit SCP denial events.
- Identified 34 events associated with missing IAM permissions.
- Identified 63 other access denial events.
- Identified two events pending category verification in the incident description.
- Reviewed source IP information associated with the denied API activity.
- Documented investigation findings in Jira.

The reviewed authorization errors indicate that the corresponding API requests were denied. They do not independently establish malicious intent or successful unauthorized access.

## 8. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1526 |
| Technique Name | Cloud Service Discovery |
| Tactic | Discovery |
| Tactic ID | TA0007 |

Reference: https://attack.mitre.org/techniques/T1526/

Denied API operations may be associated with attempts to enumerate cloud services and identify accessible AWS resources.

This mapping applies when the observed API activity is consistent with cloud service discovery. Not every IAM or SCP access denial represents adversary discovery activity.

## 9. Incident Classification

| Parameter | Assessment |
|---|---|
| Detected Activity | Unauthorized API Requests |
| Initial Severity | Medium |
| Primary Findings | IAM and SCP Access Denials |
| Identity Type | AssumedRole |
| Total Denied Requests | 188 |
| Successful Unauthorized Access | Not Established |
| Confirmed Malicious Activity | Not Established |
| Final Classification | Pending verification of final investigation findings |
| Final Incident Severity | Not independently verified |
| Jira Status | Done |

The observed activity demonstrates AWS authorization enforcement. Final incident classification requires confirmation of activity authorization and review of the complete investigation findings.

## 10. Response Actions

- Analyzed denied AWS API operations using Splunk Enterprise.
- Reviewed associated AWS IAM role identities.
- Performed source IP correlation.
- Categorized authorization failures.
- Identified explicit SCP restrictions.
- Identified missing IAM permissions.
- Documented investigation findings in Jira.
- Recorded the incident workflow status as Done.

No additional containment or remediation action is claimed without supporting investigation evidence.

## 11. Security Recommendations

- Implement least-privilege IAM permissions.
- Regularly review IAM role permissions and trust relationships.
- Review applicable Service Control Policies.
- Investigate unexpected authorization failures.
- Monitor repeated denied API operations.
- Correlate API activity with authentication events.
- Investigate unfamiliar source IP addresses.
- Review unusual cloud service discovery activities.
- Verify the remaining uncategorized access denial events.
- Tune SIEM detections to reduce noise from legitimate administrative activities.

## 12. Investigation Evidence

| Evidence | Purpose |
|---|---|
| AWSIR-2 Jira Incident Screenshot | Incident details, severity, and workflow status |
| IAM Role Distribution | Analysis of denied requests by assumed role |
| Access Denial Analysis | Classification of IAM and SCP authorization failures |
| Unauthorized API Detection Rule | Implemented SPL-based detection logic |

Detection reference:

[Unauthorized API Activity Detection](../03-Detection-Rules/05-Unauthorized-API-Activity.md)

Sensitive source IP addresses, AWS identifiers, and Jira environment information must be sanitized before public repository publication.

## 13. Incident Labels

- aws-security
- cloudtrail
- iam
- scp
- splunk
- unauthorized-api

## 14. Final Conclusion

The investigation demonstrated practical SOC capabilities in AWS API security monitoring, CloudTrail log analysis, SPL-based event correlation, IAM role investigation, SCP access denial analysis, and Jira incident documentation.

A total of 188 denied API requests were analyzed and categorized according to their associated identities and authorization failure reasons.

The reviewed events demonstrate the effectiveness of AWS authorization controls in denying restricted API operations.

**Jira Workflow Status: Done.**

Final incident classification and severity require confirmation from the complete final investigation findings.