# Incident Investigation Report — AWS IAM Privilege Escalation

## 1. Incident Overview

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-003 |
| Jira Ticket ID | AWSIR-3 |
| Incident Title | AWS IAM Privilege Escalation – Potential Unauthorized Policy Modification |
| Incident Category | Potential IAM Privilege Escalation |
| Initial Incident Severity | Medium |
| Detection Severity | High |
| Jira Priority | Medium |
| Detection Source | AWS CloudTrail |
| Monitoring Tool | Splunk Enterprise |
| MITRE ATT&CK Technique | T1098.003 — Additional Cloud Roles |
| MITRE ATT&CK Tactics | Persistence, Privilege Escalation |
| Jira Status | Done |

## 2. Executive Summary

Three successful AWS IAM policy modification events were identified through AWS CloudTrail logs and investigated using Splunk Enterprise.

The investigation focused on sensitive IAM policy modifications, affected IAM users and roles, policy permissions, resource scope, and source IP ownership.

Two AttachUserPolicy events and one PutRolePolicy event were identified. All three operations were associated with AccountFullAccessRole.

The investigation confirmed that all three policy modifications were authorized activities performed within the AWS security lab environment.

No evidence of unauthorized administrative privilege escalation was identified in the reviewed activity.

## 3. Detection Details

| Parameter | Observed Value |
|---|---|
| Total IAM Policy Modification Events | 3 |
| AttachUserPolicy Events | 2 |
| PutRolePolicy Events | 1 |
| Operation Status | Successful |
| Source IP Address | Redacted for public documentation |
| Actor Role | AccountFullAccessRole |
| First Seen | 10 December 2026, 20:17:37 |
| Last Seen | 12 December 2026, 00:50:28 |

Timestamps are recorded as displayed in the original Jira incident. The timezone was not independently verified.

## 4. Investigation Tools

| Tool | Purpose |
|---|---|
| AWS CloudTrail | IAM policy modification event records |
| Amazon CloudWatch Logs | Centralized security log collection |
| Splunk Enterprise | SPL-based event analysis and correlation |
| AWS IAM | User, role, and policy permission analysis |
| Jira Cloud | Incident tracking and investigation documentation |

## 5. Investigation Methodology

### 5.1 IAM Policy Modification Analysis

Reviewed AWS CloudTrail events using Splunk Enterprise to identify successful IAM policy modification operations.

The investigation identified the following API operations:

| API Operation | Event Count | Purpose |
|---|---:|---|
| AttachUserPolicy | 2 | Attaches managed IAM policies to users |
| PutRolePolicy | 1 | Creates or updates an inline policy associated with an IAM role |
| Total | 3 | Successful IAM policy modifications |

These operations are security-sensitive because they can modify the permissions available to AWS identities.

### 5.2 Actor Identity Investigation

Identified AccountFullAccessRole as the actor associated with the reviewed IAM policy modification events.

Reviewed the associated identity information to determine which AWS role initiated the operations.

### 5.3 Source IP Verification

Reviewed the source IP address associated with the IAM policy modification events.

Source IP ownership was verified through confirmation from the authorized lab operator.

### 5.4 Affected IAM Resource Analysis

Identified three affected IAM resources and their associated policies.

| IAM Resource | Associated Policy | Purpose |
|---|---|---|
| SOC-IAM-Test-User | AmazonS3ReadOnlyAccess | Authorized IAM security testing |
| SOC-Splunk-Integration | SOC-Splunk-ReadOnly-Policy | CloudWatch security log collection through Splunk |
| SOC-VPC-FlowLogs-Role | SOC-VPC-FlowLogs-RolePolicy | VPC Flow Logs delivery to CloudWatch |

### 5.5 Policy Permission Analysis

#### AmazonS3ReadOnlyAccess

Reviewed the managed policy associated with SOC-IAM-Test-User.

The policy provides broad Amazon S3 read permissions, subject to applicable AWS authorization controls.

The policy attachment was performed as part of authorized IAM security testing.

#### SOC-Splunk-ReadOnly-Policy

Reviewed the policy associated with SOC-Splunk-Integration.

The policy provides scoped CloudWatch Logs read permissions required for security log collection through Splunk Enterprise.

The modification was associated with the authorized AWS–Splunk integration.

#### SOC-VPC-FlowLogs-RolePolicy

Reviewed the inline policy associated with SOC-VPC-FlowLogs-Role.

The policy supports VPC Flow Logs delivery to Amazon CloudWatch Logs.

Wildcard resource permissions were identified as a security observation requiring further least-privilege review.

### 5.6 Activity Authorization Verification

Confirmed that all three IAM policy modifications were intentionally performed as part of authorized AWS lab activities.

No evidence of unauthorized administrative privilege escalation was identified in the reviewed events.

## 6. Investigation Timeline

| Date and Time | Activity |
|---|---|
| 10 December 2026, 20:17:37 | First recorded IAM policy modification event |
| 10–12 December 2026 | IAM policy modification activities recorded |
| 12 December 2026, 00:50:28 | Last recorded IAM policy modification event |
| Investigation Phase | IAM identities, policies, and resource permissions reviewed |
| Authorization Review | Source IP ownership and authorized lab activities confirmed |
| Final Jira Review | Incident workflow status marked Done |

## 7. Investigation Findings

- Identified three successful IAM policy modification events.
- Identified two AttachUserPolicy operations.
- Identified one PutRolePolicy operation.
- Identified AccountFullAccessRole as the initiating actor.
- Identified affected IAM users, roles, and policies.
- Analyzed policy permissions and resource scope.
- Verified source IP ownership with the lab operator.
- Confirmed that all three policy modifications were authorized lab activities.
- Identified broad S3 read permissions in AmazonS3ReadOnlyAccess.
- Identified scoped CloudWatch Logs read permissions in the Splunk integration policy.
- Identified wildcard resource permissions in the VPC Flow Logs policy.
- Found no evidence of unauthorized administrative privilege escalation in the reviewed activity.

## 8. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1098.003 |
| Parent Technique | Account Manipulation |
| Sub-technique | Additional Cloud Roles |
| Tactics | Persistence, Privilege Escalation |
| Persistence Tactic ID | TA0003 |
| Privilege Escalation Tactic ID | TA0004 |

Reference: https://attack.mitre.org/techniques/T1098/003/

IAM policy modifications may be associated with adversary attempts to obtain additional cloud permissions or maintain access.

This mapping represents potential adversary behavior. Successful IAM policy modification does not independently establish malicious privilege escalation.

The applicability of this sub-technique depends on the permissions granted and the associated account manipulation behavior.

## 9. Incident Classification

| Parameter | Assessment |
|---|---|
| Detected Activity | IAM Policy Modification |
| Total Reviewed Events | 3 |
| Operation Status | Successful |
| Activity Authorization | Authorized Lab Activities |
| Investigation Assessment | Benign True Positive |
| Unauthorized Administrative Privilege Escalation | No Evidence Identified |
| Initial Incident Severity | Medium |
| Final Incident Severity | Not independently verified |
| Jira Status | Done |

The detection correctly identified security-sensitive IAM policy modifications.

The reviewed activities were confirmed as authorized lab operations rather than malicious privilege escalation.

The Benign True Positive assessment is based on the documented investigation findings.

## 10. Response Actions

- Reviewed IAM policy modification events using Splunk Enterprise.
- Identified the initiating AWS role.
- Reviewed affected IAM users and roles.
- Analyzed attached and inline IAM policies.
- Reviewed policy permissions and resource scope.
- Verified source IP ownership.
- Confirmed activity authorization.
- Identified potential least-privilege improvements.
- Documented investigation findings in Jira.

No policy removal, account restriction, or additional containment action is claimed without supporting evidence.

## 11. Security Recommendations

- Implement least-privilege IAM permissions.
- Regularly review IAM users, roles, and attached policies.
- Restrict unnecessary S3 read permissions.
- Review wildcard resource permissions where resource-level restrictions are supported.
- Maintain scoped CloudWatch Logs permissions for SIEM integration.
- Monitor sensitive IAM policy modification operations.
- Review privileged IAM role usage.
- Verify MFA enforcement for human administrative access.
- Investigate unexpected IAM permission changes.
- Remove unnecessary permissions after authorized security testing.
- Regularly review IAM role trust relationships.

## 12. Investigation Evidence

| Evidence | Purpose |
|---|---|
| AWSIR-3 Jira Incident Screenshot | Incident details and workflow status |
| IAM Policy Modification Analysis | Identification of sensitive IAM API operations |
| Affected IAM Resource Analysis | Identification of affected users, roles, and policies |
| Policy Permission Analysis | Review of policy permissions and resource scope |
| Source IP Verification | Confirmation of authorized lab activity |
| IAM Privilege Escalation Detection Rule | Implemented SPL-based detection logic |

Detection reference:

[IAM Privilege Escalation Detection](../03-Detection-Rules/02-IAM-Privilege-Escalation.md)

Sensitive source IP addresses, AWS account identifiers, and other confidential information must be sanitized before public repository publication.

## 13. Incident Labels

- aws-security
- cloudtrail
- iam
- policy-modification
- privilege-escalation
- splunk

## 14. Final Conclusion

The investigation successfully demonstrated a SOC incident investigation workflow involving AWS IAM security monitoring, CloudTrail log analysis, SPL-based event correlation, IAM policy permission analysis, source IP verification, and Jira incident documentation.

All three reviewed IAM policy modifications were confirmed as authorized AWS lab activities.

No evidence of unauthorized administrative privilege escalation was identified in the reviewed activity.

Potential least-privilege improvements were identified through policy permission analysis.

**Investigation Assessment: Benign True Positive — Authorized Lab Activities.**

**Final Jira Status: Done.**