# Security Alert Report — AWS IAM Privilege Escalation

## 1. Alert Overview

| Parameter | Details |
|---|---|
| Alert Name | SOC-IAM-Privilege-Escalation-Alert |
| Alert Category | Identity and Access Management Security |
| Detection Type | Potential IAM Privilege Escalation |
| Severity | High |
| Monitoring Platform | Splunk Enterprise |
| Detection Source | AWS CloudTrail |
| Log Collection Source | Amazon CloudWatch Logs |
| Alert Type | Scheduled Alert |
| MITRE ATT&CK Technique | T1098.003 — Additional Cloud Roles |
| MITRE ATT&CK Tactics | Persistence, Privilege Escalation |
| Validation Status | Successfully Validated |

---

## 2. Alert Objective

The objective of this security alert is to detect successful AWS IAM policy modifications and permission changes that may indicate potential privilege escalation or unauthorized access manipulation.

The detection supports continuous monitoring of sensitive IAM operations, administrative permission changes, and potential violations of the principle of least privilege.

---

## 3. Detection Data Source

| Parameter | Configuration |
|---|---|
| Splunk Index | main |
| Source Type | aws:cloudwatchlogs |
| CloudWatch Log Group | /aws/cloudtrail/soc-security-logs |
| AWS Event Source | iam.amazonaws.com |
| Operation Status | Successful |
| Correlation Fields | Event Name, IAM Identity, Source IP Address |
| Deduplication Field | eventID |

---

## 4. Monitored IAM Operations

| IAM API Operation | Security Relevance |
|---|---|
| AttachUserPolicy | Attaches managed permissions to an IAM user |
| AttachRolePolicy | Attaches managed permissions to an IAM role |
| AttachGroupPolicy | Attaches managed permissions to an IAM group |
| PutUserPolicy | Creates or updates an inline user policy |
| PutRolePolicy | Creates or updates an inline role policy |
| PutGroupPolicy | Creates or updates an inline group policy |
| CreatePolicyVersion | Creates a new managed policy version |
| SetDefaultPolicyVersion | Changes the active managed policy version |
| AddUserToGroup | Grants group-associated permissions to a user |
| UpdateAssumeRolePolicy | Modifies IAM role trust relationships |

These operations are security-sensitive because they may modify effective permissions or access relationships within an AWS environment.

---

## 5. Detection Logic

The implemented Splunk detection performs the following operations:

- Retrieves AWS CloudTrail events from Amazon CloudWatch Logs.
- Extracts structured JSON event fields.
- Filters events associated with the AWS IAM service.
- Identifies sensitive IAM policy and permission modification operations.
- Normalizes multivalue event fields.
- Removes duplicate events using unique CloudTrail event IDs.
- Filters events without recorded error codes to identify successful operations.
- Extracts IAM identity, source IP address, event name, and affected resource information.
- Assigns High detection severity to matching events.
- Displays security-relevant event details for investigation.

---

## 6. Alert Configuration

| Configuration Parameter | Details |
|---|---|
| Alert Name | SOC-IAM-Privilege-Escalation-Alert |
| Alert Type | Scheduled |
| Search Time Range | Last 2 Hours |
| Detection Threshold | Matching successful IAM modification events |
| Alert Severity | High |
| Trigger Condition | Detection search returns matching results |
| Trigger Mode | Per Result |
| Trigger Action | Add to Triggered Alerts |
| Scheduler Validation | Completed |
| Alert Execution Validation | Completed |

The alert identifies successful security-sensitive IAM operations that require further investigation to determine whether the modifications were authorized.

---

## 7. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1098.003 |
| Parent Technique | Account Manipulation |
| Sub-Technique | Additional Cloud Roles |
| Tactic IDs | TA0003, TA0004 |
| Tactics | Persistence, Privilege Escalation |
| Mapping Type | Potential Adversary Behavior |

Adversaries may manipulate cloud identity permissions or assign additional roles to maintain access or obtain elevated privileges.

The implemented detection provides visibility into IAM modification activity that may be associated with this technique. However, not every detected policy modification constitutes privilege escalation or directly demonstrates additional cloud role assignment.

**Official Reference:** https://attack.mitre.org/techniques/T1098/003/

---

## 8. Alert Validation

The scheduled security alert was validated using historical AWS CloudTrail IAM policy modification events.

Validation activities included:

- Reviewing the implemented SPL detection query.
- Verifying IAM event extraction.
- Identifying successful policy modification operations.
- Reviewing associated IAM identities and affected resources.
- Verifying alert trigger actions.
- Confirming successful scheduled alert execution.
- Reviewing the generated alert in Splunk Triggered Alerts.
- Correlating detection activity with the associated Jira investigation.

| Validation Parameter | Result |
|---|---|
| Detection Query | Passed |
| IAM Event Extraction | Passed |
| Policy Modification Detection | Passed |
| Scheduled Search Execution | Passed |
| Alert Trigger Action | Passed |
| Triggered Alert Verification | Passed |
| Overall Validation | Successful |

---

## 9. Alert Execution Evidence

| Parameter | Details |
|---|---|
| Triggered Alert | SOC-IAM-Privilege-Escalation-Alert |
| Validation Date | December 16, 2026 |
| Trigger Time | 02:05:06 IST |
| Severity | High |
| Trigger Mode | Per Result |
| Execution Result | Successfully Triggered |

Historical event validation confirmed that the configured Splunk detection could identify matching IAM policy modification events and generate security alerts.

---

## 10. Associated Incident Investigation

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-003 |
| Jira Ticket | AWSIR-3 |
| Incident Category | Potential IAM Privilege Escalation |
| Total IAM Modification Events Investigated | 3 |
| AttachUserPolicy Events | 2 |
| PutRolePolicy Events | 1 |
| Operation Status | Successful |
| Actor Role | AccountFullAccessRole |
| Investigation Finding | Authorized Laboratory Activity |
| Unauthorized Privilege Escalation | Not Identified |
| Jira Status | Done |

### Affected IAM Resources

| IAM Resource | Associated Policy | Purpose |
|---|---|---|
| SOC-IAM-Test-User | AmazonS3ReadOnlyAccess | Authorized IAM security testing |
| SOC-Splunk-Integration | SOC-Splunk-ReadOnly-Policy | CloudWatch security log collection |
| SOC-VPC-FlowLogs-Role | SOC-VPC-FlowLogs-RolePolicy | VPC Flow Logs delivery to CloudWatch |

The investigation confirmed that all three reviewed IAM policy modifications were associated with authorized laboratory activities.

No evidence of unauthorized administrative privilege escalation was identified within the reviewed events.

The investigation findings do not change the configured High severity of the detection rule.

---

## 11. Supporting Evidence

| Evidence | Purpose |
|---|---|
| [IAM Alert Configuration](../06-Evidence-Screenshots/07-Security-Alerts/SOC-IAM-Privilege-Escalation-Alert.png) | Security alert configuration |
| [Alert Trigger Actions](../06-Evidence-Screenshots/07-Security-Alerts/IAM_Privilege_Escalation_Alert_Trigger_Actions.png) | Alert action verification |
| [Triggered Alert Verification](../06-Evidence-Screenshots/07-Security-Alerts/IAM_Privilege_Escalation_Triggered_Alert.png) | Successful alert generation |
| [IAM Detection Investigation](../06-Evidence-Screenshots/06-Detection-Rules/IAM_Privilege_Escalation_Investigation.png) | IAM modification detection |
| [Incident Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/IAM_Privilege_Escalation_Incident_Investigation.png) | Detailed incident analysis |
| [Target Policy Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/IAM_Privilege_Escalation_Target_Policy_Investigation.png) | Affected IAM policy analysis |
| [MITRE ATT&CK Mapping](../06-Evidence-Screenshots/11-MITRE-ATTACK/MITRE_02_IAM_Privilege_Escalation_T1098.003.png) | Threat technique reference |

### Triggered Alert Verification

![IAM Privilege Escalation Alert Validation](../06-Evidence-Screenshots/07-Security-Alerts/IAM_Privilege_Escalation_Triggered_Alert.png)

---

## 12. Detection Limitations

- Legitimate administrative activities may trigger the detection.
- Successful IAM policy modifications do not independently confirm malicious privilege escalation.
- The detection monitors selected IAM API operations and does not cover every possible privilege escalation technique.
- Failed IAM modification attempts are excluded from this detection.
- Policy contents and effective permissions require additional investigation.
- Source IP address correlation alone cannot establish the legitimacy of an IAM operation.
- Additional identity, authorization, and change management context is required for accurate incident classification.

---

## 13. Security Recommendations

- Enforce the principle of least privilege across IAM users and roles.
- Regularly review attached and inline IAM policies.
- Monitor sensitive IAM permission modification operations.
- Restrict unnecessary administrative privileges.
- Review wildcard permissions and resource scope.
- Enforce MFA for human administrative access.
- Review IAM role trust policies periodically.
- Investigate unexpected policy attachments and modifications.
- Maintain approved change records for privileged IAM operations.
- Periodically review and improve IAM security detection rules.

---

## 14. Final Conclusion

The AWS IAM Privilege Escalation security alert was successfully implemented and validated using Splunk Enterprise and AWS CloudTrail logs.

The detection provided visibility into successful IAM policy modifications and sensitive permission changes, supporting the identification and investigation of potential privilege escalation activity.

The associated incident investigation confirmed authorized laboratory activity without evidence of unauthorized administrative privilege escalation within the reviewed events.

This implementation demonstrated practical SOC capabilities in cloud identity security monitoring, IAM policy analysis, SPL-based detection engineering, scheduled security alerting, MITRE ATT&CK mapping, and incident investigation.

**Alert Implementation Status: Completed.**

**Alert Validation Status: Completed.**

**MITRE ATT&CK Mapping Status: Completed.**

**Associated Incident Investigation Status: Completed.**