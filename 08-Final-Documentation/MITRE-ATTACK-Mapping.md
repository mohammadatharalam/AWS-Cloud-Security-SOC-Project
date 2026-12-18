# MITRE ATT&CK Framework — AWS Cloud Security Detection Mapping

## 1. Overview

The MITRE ATT&CK framework was integrated into the AWS Cloud Security Monitoring & Incident Investigation project to associate implemented security detection rules with potential adversary tactics and techniques.

Five security detection rules were implemented using Splunk Enterprise and mapped to relevant MITRE ATT&CK techniques.

The integration provides structured security investigation context, supports threat identification, and improves incident documentation within a Security Operations Center (SOC) environment.

## 2. Objectives

- Map AWS security detections to relevant MITRE ATT&CK techniques.
- Identify potential adversary tactics associated with cloud security events.
- Enhance Splunk security alert descriptions with threat context.
- Support structured SOC incident investigations.
- Improve security detection documentation.
- Differentiate authorized security testing from potential malicious activity.
- Identify detection coverage and limitations.

## 3. Tools and Technologies

| Tool | Purpose |
|---|---|
| MITRE ATT&CK | Adversary tactic and technique mapping |
| AWS CloudTrail | AWS authentication and API activity monitoring |
| AWS VPC Flow Logs | Network traffic monitoring |
| Amazon CloudWatch Logs | Centralized AWS log collection |
| Splunk Enterprise | Security detection, alerting, and investigation |
| AbuseIPDB | IP reputation and threat intelligence analysis |
| Jira Cloud | Incident tracking and documentation |

## 4. MITRE ATT&CK Detection Mapping

| Detection Rule | Technique ID | Technique Name | Tactic | Detection Severity |
|---|---|---|---|---|
| Potential Brute Force | T1110 | Brute Force | Credential Access | High |
| IAM Privilege Escalation | T1098.003 | Additional Cloud Roles | Persistence, Privilege Escalation | High |
| Public SSH Exposure | T1686.001 | Cloud Firewall | Defense Impairment | High |
| Suspicious RDP Traffic | T1595 | Active Scanning | Reconnaissance | Medium |
| Unauthorized API Activity | T1526 | Cloud Service Discovery | Discovery | Medium |

These mappings represent potential adversary behavior associated with the implemented detection logic. A detection match does not independently confirm malicious activity.

## 5. Detailed Technique Analysis

### 5.1 Brute Force — T1110

| Parameter | Details |
|---|---|
| Technique ID | T1110 |
| Technique Name | Brute Force |
| Tactic | Credential Access |
| Tactic ID | TA0006 |
| Data Source | AWS CloudTrail |
| Detection Severity | High |
| Associated Incident | AWSIR-1 |
| Splunk Alert | SOC-Brute-Force-Detection-Alert |

**Technique Description**

Adversaries may attempt to obtain unauthorized access to accounts through repeated authentication attempts.

**Detection Logic**

- Monitor AWS ConsoleLogin events.
- Identify failed authentication attempts.
- Remove duplicate CloudTrail events using eventID.
- Group authentication failures by source IP address.
- Apply a ten-minute time bucket.
- Detect five or more failed authentication attempts within a time bucket.

**Investigation Findings**

Six failed AWS Console login attempts were investigated and correlated with eight successful login events.

Source IP ownership was verified, and the failed authentication activity was confirmed as authorized security testing.

**Investigation Outcome**

Benign True Positive — Authorized Security Testing.

**Detection Limitations**

Repeated authentication failures may also result from legitimate user errors. The detection uses fixed time buckets and may miss attempts distributed across multiple buckets.

**Official Reference**

https://attack.mitre.org/techniques/T1110/

### 5.2 Additional Cloud Roles — T1098.003

| Parameter | Details |
|---|---|
| Technique ID | T1098.003 |
| Parent Technique | Account Manipulation |
| Sub-technique | Additional Cloud Roles |
| Tactics | Persistence, Privilege Escalation |
| Tactic IDs | TA0003, TA0004 |
| Data Source | AWS CloudTrail |
| Detection Severity | High |
| Associated Incident | AWSIR-3 |
| Splunk Alert | SOC-IAM-Privilege-Escalation-Alert |

**Technique Description**

Adversaries may manipulate cloud identities, roles, and permissions to maintain access or obtain additional privileges.

**Detection Logic**

Monitor successful security-sensitive IAM operations, including:

- AttachUserPolicy
- AttachRolePolicy
- AttachGroupPolicy
- PutUserPolicy
- PutRolePolicy
- PutGroupPolicy
- CreatePolicyVersion
- SetDefaultPolicyVersion
- AddUserToGroup
- UpdateAssumeRolePolicy

**Investigation Findings**

Three successful IAM policy modification events were investigated, consisting of two AttachUserPolicy events and one PutRolePolicy event.

Affected IAM users, roles, policies, and permission scopes were reviewed.

The modifications were confirmed as authorized lab activities.

**Investigation Outcome**

Authorized IAM policy modification activity. Unauthorized administrative privilege escalation was not established.

**Detection Limitations**

Successful IAM policy modifications do not necessarily grant additional privileges. Effective permissions, policy contents, trust relationships, and activity authorization must be investigated.

Not every monitored IAM operation directly corresponds to T1098.003.

**Official Reference**

https://attack.mitre.org/techniques/T1098/003/

### 5.3 Cloud Firewall — T1686.001

| Parameter | Details |
|---|---|
| Technique ID | T1686.001 |
| Parent Technique | Disable or Modify System Firewall |
| Sub-technique | Cloud Firewall |
| Tactic | Defense Impairment |
| Data Source | AWS CloudTrail |
| Supporting Data Source | AWS VPC Flow Logs |
| Detection Severity | High |
| Associated Incident | AWSIR-5 |
| Splunk Alert | SOC-Public-SSH-Exposure-Alert |

**Technique Description**

Adversaries may modify cloud firewall configurations to weaken network security controls or enable unauthorized network access.

**Detection Logic**

- Monitor AuthorizeSecurityGroupIngress events.
- Identify successful Security Group ingress modifications.
- Extract inbound permission details.
- Identify TCP port ranges that include port 22.
- Identify unrestricted IPv4 access through CIDR 0.0.0.0/0.
- Remove duplicate events using eventID.

**Investigation Findings**

A temporary unrestricted SSH inbound rule was identified.

CloudTrail records confirmed that the rule was created and subsequently removed after approximately four minutes and twenty-one seconds.

Three Security Group modification events and 19 historical SSH traffic records were reviewed.

**Investigation Outcome**

Benign True Positive — Authorized Security Testing.

The identified unrestricted SSH rule was successfully removed.

**Detection Limitations**

The implemented detection focuses on IPv4 SSH ingress rule creation. It does not cover all firewall modification methods, IPv6 exposure, or other administrative ports.

An unrestricted Security Group rule does not independently establish actual internet reachability or successful SSH authentication.

**Official Reference**

https://attack.mitre.org/techniques/T1686/001/

### 5.4 Active Scanning — T1595

| Parameter | Details |
|---|---|
| Technique ID | T1595 |
| Technique Name | Active Scanning |
| Tactic | Reconnaissance |
| Tactic ID | TA0043 |
| Data Source | AWS VPC Flow Logs |
| Detection Severity | Medium |
| Associated Incident | AWSIR-4 |
| Splunk Alert | SOC-Suspicious-RDP-Alert |

**Technique Description**

Adversaries may actively probe network resources to identify accessible services and potential attack opportunities.

**Detection Logic**

- Extract network traffic fields from AWS VPC Flow Logs.
- Identify TCP traffic targeting destination port 3389.
- Filter network action REJECT.
- Filter flow log status OK.
- Review source and destination IP addresses.
- Investigate suspicious external network activity.

**Investigation Findings**

A total of 12 rejected RDP flow records were investigated across 11 unique source IP addresses.

Two records were associated with authorized lab traffic, while ten originated from external IP addresses.

IP reputation analysis was conducted for all ten external IP addresses using AbuseIPDB.

No accepted RDP flow records were identified within the reviewed investigation period.

**Investigation Outcome**

Potential External Network Reconnaissance — Rejected RDP Traffic.

**Detection Limitations**

The implemented detection identifies rejected RDP traffic without requiring a scanning frequency threshold.

Individual rejected flow records do not independently establish active scanning, malicious intent, or successful exploitation.

**Official Reference**

https://attack.mitre.org/techniques/T1595/

### 5.5 Cloud Service Discovery — T1526

| Parameter | Details |
|---|---|
| Technique ID | T1526 |
| Technique Name | Cloud Service Discovery |
| Tactic | Discovery |
| Tactic ID | TA0007 |
| Data Source | AWS CloudTrail |
| Detection Severity | Medium |
| Associated Incident | AWSIR-2 |
| Splunk Alert | SOC-Unauthorized-API-Activity-Alert |

**Technique Description**

Adversaries may attempt to discover available cloud services, resources, configurations, and permissions to understand the target environment.

**Detection Logic**

- Monitor AWS CloudTrail API activity.
- Identify error codes containing AccessDenied or UnauthorizedOperation.
- Extract API operation names and associated AWS services.
- Identify associated IAM identities and source IP addresses.
- Remove duplicate events using eventID.
- Investigate denied API operations.

**Investigation Findings**

A total of 188 denied AWS API requests were investigated.

| Access Denial Category | Event Count |
|---|---:|
| SCP Explicit Deny | 89 |
| Missing IAM Permission | 34 |
| Other Access Denial | 63 |
| Category Pending Verification | 2 |
| Total | 188 |

The investigation reviewed IAM permissions, Service Control Policy restrictions, administrative identities, and source IP correlation.

**Investigation Outcome**

AWS API access denial activity was investigated and documented in Jira.

**Detection Limitations**

Not all denied API operations represent cloud service discovery.

The implemented detection is broader than T1526 and may identify legitimate administrative errors, permission restrictions, or service-generated API activity.

The technique mapping is particularly relevant when denied operations involve service or resource enumeration.

**Official Reference**

https://attack.mitre.org/techniques/T1526/

## 6. MITRE ATT&CK Tactic Coverage

| Tactic | Tactic ID | Mapped Technique | Associated Detection |
|---|---|---|---|
| Reconnaissance | TA0043 | T1595 | Suspicious RDP Traffic |
| Persistence | TA0003 | T1098.003 | IAM Privilege Escalation |
| Privilege Escalation | TA0004 | T1098.003 | IAM Privilege Escalation |
| Defense Impairment | — | T1686.001 | Public SSH Exposure |
| Credential Access | TA0006 | T1110 | Brute Force |
| Discovery | TA0007 | T1526 | Unauthorized API Activity |

### Coverage Summary

| Parameter | Result |
|---|---:|
| Implemented Detection Rules | 5 |
| Mapped MITRE ATT&CK Techniques and Sub-techniques | 5 |
| Associated MITRE ATT&CK Tactics | 6 |
| High-Severity Detection Rules | 3 |
| Medium-Severity Detection Rules | 2 |

The coverage represents the scope of the implemented detection rules rather than complete MITRE ATT&CK framework coverage.

## 7. Splunk Alert Integration

MITRE ATT&CK technique identifiers, technique names, and associated tactics were incorporated into the descriptions of the implemented Splunk security alerts.

| Splunk Alert Name | Technique ID | Severity | Integration Status |
|---|---|---|---|
| SOC-Brute-Force-Detection-Alert | T1110 | High | Completed |
| SOC-IAM-Privilege-Escalation-Alert | T1098.003 | High | Completed |
| SOC-Public-SSH-Exposure-Alert | T1686.001 | High | Completed |
| SOC-Suspicious-RDP-Alert | T1595 | Medium | Completed |
| SOC-Unauthorized-API-Activity-Alert | T1526 | Medium | Completed |

The integration provides security analysts with contextual information about potential adversary behavior when reviewing triggered security alerts.

## 8. Detection and Investigation Workflow

1. AWS authentication, API, and network activities are recorded.
2. AWS CloudTrail and VPC Flow Logs collect relevant security events.
3. Amazon CloudWatch Logs centralizes the collected logs.
4. Splunk Enterprise ingests AWS security logs.
5. SPL detection rules identify potentially suspicious activities.
6. Scheduled Splunk alerts identify matching security events.
7. MITRE ATT&CK mappings provide potential adversary context.
8. Security events are investigated using log analysis and correlation.
9. AbuseIPDB enrichment is performed where relevant.
10. Investigation findings are manually documented in Jira.
11. Incident classification and closure are recorded.

## 9. Incident Investigation Correlation

| Incident ID | Jira Ticket | Investigation | MITRE ATT&CK Mapping |
|---|---|---|---|
| SOC-AWS-001 | AWSIR-1 | AWS Console Failed Login | T1110 |
| SOC-AWS-002 | AWSIR-2 | Unauthorized API Activity | T1526 |
| SOC-AWS-003 | AWSIR-3 | IAM Privilege Escalation | T1098.003 |
| SOC-AWS-004 | AWSIR-4 | Suspicious RDP Traffic | T1595 |
| SOC-AWS-005 | AWSIR-5 | Temporary Public SSH Exposure | T1686.001 |
| SOC-AWS-006 | AWSIR-6 | EC2 Instance Activity and Network Traffic Anomaly | No definitive technique assigned |

All six investigations were documented in Jira.

The sixth investigation evaluated EC2 lifecycle operations, network traffic correlation, unmatched outbound communications, and external IP reputation.

A definitive MITRE ATT&CK technique was not assigned to AWSIR-6 because the reviewed evidence did not establish adversary behavior.

## 10. Detection Validation

All five implemented Splunk security alerts were validated using historical AWS security events.

| Detection Rule | SPL Detection | Alert Trigger Validation | MITRE Integration |
|---|---|---|---|
| Brute Force | Completed | Completed | Completed |
| IAM Privilege Escalation | Completed | Completed | Completed |
| Public SSH Exposure | Completed | Completed | Completed |
| Suspicious RDP Traffic | Completed | Completed | Completed |
| Unauthorized API Activity | Completed | Completed | Completed |

Historical search windows were used where necessary to validate alert execution against previously collected lab events.

Alert execution was verified through Splunk Triggered Alerts.

The validation demonstrated that the implemented detection rules could identify matching security events and generate scheduled alerts.

It does not establish complete detection accuracy against all real-world attack variations.

## 11. Investigation Evidence

| Evidence | Purpose |
|---|---|
| MITRE ATT&CK Technique Reference Screenshots | Verification of technique identifiers and descriptions |
| Splunk Alert Description Screenshots | Verification of MITRE ATT&CK integration |
| Splunk SPL Detection Results | Verification of matching security events |
| Splunk Triggered Alerts | Verification of alert execution |
| Jira Incident Investigation Reports | Documentation of investigation findings |
| AWS CloudTrail Event Records | Supporting authentication and API activity evidence |
| AWS VPC Flow Logs | Supporting network traffic evidence |
| AbuseIPDB Results | Supporting external IP reputation analysis |

Evidence screenshots must be reviewed and sanitized before public repository publication.

## 12. Detection Limitations

- Detection coverage is limited to the five implemented security use cases.
- MITRE ATT&CK mappings represent potential adversary behavior.
- Detection matches do not independently establish malicious intent.
- Authorized administrative operations may trigger security alerts.
- VPC Flow Logs provide network metadata rather than application payloads.
- IP reputation scores may change over time.
- Scheduled alerts depend on search windows, log availability, and ingestion delays.
- Historical alert validation does not guarantee detection of every future attack variation.
- Final incident severity must be determined through investigation rather than detection severity alone.

## 13. Future Security Improvements

- Expand MITRE ATT&CK detection coverage.
- Implement additional cloud identity and authentication detections.
- Improve detection thresholds and reduce unnecessary alerts.
- Monitor additional Security Group modification operations.
- Extend network exposure detections to IPv6.
- Implement frequency-based network reconnaissance detections.
- Correlate AWS security events with operating system authentication logs.
- Improve outbound network anomaly detection.
- Establish baseline administrative and network behavior.
- Regularly review MITRE ATT&CK technique updates.
- Evaluate additional cloud-native threat detection services.

These recommendations represent potential future improvements and are not claimed as implemented project features.

## 14. Official MITRE ATT&CK References

| Reference | Official URL |
|---|---|
| MITRE ATT&CK Framework | https://attack.mitre.org/ |
| T1110 — Brute Force | https://attack.mitre.org/techniques/T1110/ |
| T1098.003 — Additional Cloud Roles | https://attack.mitre.org/techniques/T1098/003/ |
| T1686.001 — Cloud Firewall | https://attack.mitre.org/techniques/T1686/001/ |
| T1595 — Active Scanning | https://attack.mitre.org/techniques/T1595/ |
| T1526 — Cloud Service Discovery | https://attack.mitre.org/techniques/T1526/ |

## 15. Final Conclusion

The MITRE ATT&CK framework was successfully integrated into the AWS Cloud Security Monitoring & Incident Investigation project.

Five implemented Splunk security detection rules were mapped to five relevant MITRE ATT&CK techniques and sub-techniques across six associated adversary tactics.

The mappings were incorporated into Splunk security alert descriptions to provide structured threat context during security monitoring and incident investigation.

All five security alerts were validated using historical AWS security events, and six incident investigations were documented in Jira.

The project demonstrated practical SOC capabilities in cloud security monitoring, SIEM detection engineering, threat mapping, security alert validation, log correlation, threat intelligence analysis, and incident investigation.

**MITRE ATT&CK Mapping Status: Completed.**

**Splunk Alert Integration Status: Completed.**

**Detection Alert Validation Status: Completed.**