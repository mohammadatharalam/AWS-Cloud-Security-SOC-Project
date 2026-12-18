# Incident Investigation Report — AWS Public SSH Exposure

## 1. Incident Overview

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-005 |
| Jira Ticket ID | AWSIR-5 |
| Incident Title | AWS Security Group Misconfiguration – Temporary Public SSH Exposure |
| Incident Category | Security Group Misconfiguration |
| Initial Incident Severity | Medium |
| Detection Severity | High |
| Jira Priority | Medium |
| Detection Source | AWS CloudTrail |
| Supporting Data Source | AWS VPC Flow Logs |
| Monitoring Tool | Splunk Enterprise |
| AWS Region | ap-southeast-2 (Sydney) |
| MITRE ATT&CK Technique | T1686.001 — Cloud Firewall |
| MITRE ATT&CK Tactic | Defense Impairment |
| Jira Status | Done |

## 2. Executive Summary

A potentially insecure AWS Security Group configuration was identified through AWS CloudTrail log analysis using Splunk Enterprise.

The investigation identified a temporary inbound SSH rule allowing unrestricted IPv4 access through CIDR 0.0.0.0/0 on TCP port 22.

Three successful Security Group modification events were reviewed, including the creation, removal, and modification of Security Group rules.

CloudTrail records confirmed that the public SSH inbound rule was created and subsequently removed after approximately four minutes and twenty-one seconds.

The Security Group modifications were correlated with a known lab source IP address and the AccountFullAccessRole administrative IAM role.

Historical VPC Flow Logs were also analyzed to review SSH-related network traffic.

The investigation demonstrated the importance of monitoring cloud firewall modifications, identifying insecure network configurations, and verifying remediation through security event logs.

## 3. Detection Details

| Parameter | Observed Value |
|---|---|
| Total Security Group Modification Events | 3 |
| AuthorizeSecurityGroupIngress Events | 1 |
| RevokeSecurityGroupIngress Events | 1 |
| ModifySecurityGroupRules Events | 1 |
| Actor Role | AccountFullAccessRole |
| Security Group ID | Redacted for public documentation |
| Source IP Address | Redacted for public documentation |
| AWS Region | ap-southeast-2 (Sydney) |
| Exposed Service | SSH |
| Transport Protocol | TCP |
| Destination Port | 22 |
| Public IPv4 CIDR | 0.0.0.0/0 |
| Operation Status | Successful |
| Exposure Duration | Approximately 4 minutes 21 seconds |

## 4. Investigation Tools

| Tool | Purpose |
|---|---|
| AWS CloudTrail | Security Group modification event records |
| AWS VPC Flow Logs | Historical network traffic analysis |
| Amazon CloudWatch Logs | Centralized AWS security log collection |
| Splunk Enterprise | SPL-based event detection and correlation |
| AWS EC2 Security Groups | Network access configuration and rule verification |
| Jira Cloud | Incident tracking and investigation documentation |

## 5. Investigation Methodology

### 5.1 Security Group Modification Analysis

Analyzed AWS CloudTrail events using Splunk Enterprise to identify Security Group modification activities.

The investigation identified three successful API operations.

| API Operation | Event Count | Purpose |
|---|---:|---|
| AuthorizeSecurityGroupIngress | 1 | Adds an inbound Security Group rule |
| RevokeSecurityGroupIngress | 1 | Removes an inbound Security Group rule |
| ModifySecurityGroupRules | 1 | Modifies an existing Security Group rule |
| Total | 3 | Security Group modification events |

These operations are security-sensitive because they can modify network access permissions for associated AWS resources.

### 5.2 Public SSH Rule Identification

Reviewed the Security Group ingress configuration and identified an inbound rule permitting SSH traffic from unrestricted IPv4 source addresses.

| Configuration Parameter | Observed Value |
|---|---|
| Service | SSH |
| Protocol | TCP |
| Port | 22 |
| Source CIDR | 0.0.0.0/0 |
| Rule Direction | Inbound |
| Security Risk | Potential Public SSH Exposure |

The CIDR range 0.0.0.0/0 permits traffic from any IPv4 address at the Security Group level.

Actual internet accessibility depends on instance state, public addressing, routing, Network ACLs, host firewall configuration, and whether the SSH service is running.

### 5.3 Actor Identity and Source IP Analysis

Reviewed the AWS identity associated with the Security Group modification events.

AccountFullAccessRole was identified as the initiating administrative role.

The modification events were correlated with a known authorized lab source IP address.

The activity was associated with controlled AWS security testing rather than an established unauthorized firewall modification.

### 5.4 Exposure Duration Analysis

Correlated the successful creation and removal events using CloudTrail records in Splunk Enterprise.

| Event | Timestamp |
|---|---|
| Public SSH Rule Added | 13 December 2026, 23:42:55 |
| Public SSH Rule Removed | 13 December 2026, 23:47:16 |
| Total Configuration Exposure Duration | 4 minutes 21 seconds |

The timestamps are based on the displayed Splunk search results. The timezone was not independently verified.

The calculated duration represents the interval between the recorded rule creation and removal events, not independently confirmed internet reachability.

### 5.5 Historical SSH Network Traffic Analysis

Reviewed historical AWS VPC Flow Logs using Splunk Enterprise to identify network traffic associated with SSH.

A total of 19 historical SSH traffic records were identified, including accepted and rejected traffic.

| Parameter | Result |
|---|---|
| Historical SSH Traffic Records | 19 |
| Destination Service | SSH |
| Destination Port | 22 |
| Traffic Actions Observed | ACCEPT and REJECT |
| Analysis Tool | Splunk Enterprise |
| Supporting Data Source | AWS VPC Flow Logs |

Historical accepted SSH traffic does not independently establish successful SSH authentication or unauthorized access.

The available evidence does not establish that all 19 historical traffic records occurred during the temporary public SSH configuration window.

### 5.6 Remediation Verification

Reviewed the corresponding RevokeSecurityGroupIngress event in AWS CloudTrail.

The investigation confirmed that the previously created public SSH inbound rule was subsequently removed.

The successful rule removal demonstrated remediation of the identified unrestricted SSH rule.

## 6. Investigation Timeline

| Date and Time | Activity |
|---|---|
| 13 December 2026, 23:42:55 | Public SSH inbound rule created |
| Temporary Exposure Window | Unrestricted IPv4 SSH rule present |
| 13 December 2026, 23:47:16 | Public SSH inbound rule removed |
| Investigation Phase | Security Group modification events analyzed |
| Identity Review | Administrative IAM role and known lab source IP correlated |
| Network Traffic Review | Historical SSH traffic records analyzed |
| Remediation Verification | Public SSH rule removal confirmed |
| Final Jira Review | Incident workflow status marked Done |

## 7. Investigation Findings

- Identified three successful Security Group modification events.
- Identified one AuthorizeSecurityGroupIngress operation.
- Identified one RevokeSecurityGroupIngress operation.
- Identified one ModifySecurityGroupRules operation.
- Identified AccountFullAccessRole as the associated administrative actor.
- Identified an unrestricted inbound SSH rule allowing IPv4 traffic through CIDR 0.0.0.0/0.
- Identified TCP port 22 as the affected destination port.
- Calculated a temporary configuration exposure duration of approximately four minutes and twenty-one seconds.
- Correlated Security Group modifications with a known lab source IP address.
- Reviewed 19 historical SSH traffic records, including accepted and rejected traffic.
- Verified the successful removal of the public SSH inbound rule through CloudTrail.
- Documented the investigation findings in Jira.

The reviewed evidence confirmed a temporary insecure Security Group configuration and its subsequent remediation.

Successful unauthorized SSH authentication or instance compromise was not established by the available evidence.

## 8. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1686.001 |
| Parent Technique | Disable or Modify System Firewall |
| Sub-technique | Cloud Firewall |
| Tactic | Defense Impairment |

Reference: https://attack.mitre.org/techniques/T1686/001/

Cloud firewall modifications may be associated with adversary attempts to weaken network security controls and enable unauthorized access to cloud resources.

An unrestricted SSH ingress rule represents a potentially insecure network configuration that could be abused if the associated resource is publicly reachable.

This mapping represents potential adversary behavior. The reviewed Security Group modification was associated with authorized lab testing rather than confirmed malicious defense impairment.

## 9. Incident Classification

| Parameter | Assessment |
|---|---|
| Detected Activity | Temporary Public SSH Exposure |
| Incident Category | Security Group Misconfiguration |
| Initial Incident Severity | Medium |
| Detection Severity | High |
| Activity Type | Authorized Security Testing |
| Investigation Assessment | Benign True Positive |
| Configuration Exposure Duration | 4 minutes 21 seconds |
| Public SSH Rule Removal | Verified |
| Successful Unauthorized SSH Authentication | Not Established |
| Instance Compromise | Not Established |
| Remediation Status | Identified Public SSH Rule Removed |
| Final Incident Severity | Not independently verified |
| Jira Status | Done |

The detection correctly identified a security-sensitive configuration change allowing unrestricted IPv4 SSH access at the Security Group level.

The activity was associated with authorized lab testing, and the identified public SSH rule was subsequently removed.

The Benign True Positive assessment reflects the authorized nature of the activity while recognizing that the insecure configuration was genuinely detected.

## 10. Response Actions

- Analyzed Security Group modification events using Splunk Enterprise.
- Reviewed AWS CloudTrail records associated with ingress rule changes.
- Identified the unrestricted public SSH inbound rule.
- Correlated the initiating IAM role and known lab source IP address.
- Calculated the temporary configuration exposure duration.
- Reviewed historical SSH network traffic using AWS VPC Flow Logs.
- Verified successful removal of the public SSH inbound rule.
- Documented investigation findings and remediation verification in Jira.

The identified unrestricted SSH rule was successfully removed.

No additional instance isolation, credential rotation, or external IP blocking is claimed without supporting evidence.

## 11. Security Recommendations

- Avoid unrestricted public SSH access through CIDR 0.0.0.0/0.
- Restrict SSH access to trusted administrative source IP addresses.
- Regularly review AWS Security Group inbound rules.
- Monitor Security Group creation and modification activities.
- Configure SIEM alerts for unrestricted remote administration ports.
- Apply least-privilege network access controls.
- Review both IPv4 and IPv6 ingress configurations.
- Correlate CloudTrail configuration changes with VPC Flow Logs.
- Investigate unexpected accepted SSH network traffic.
- Review operating system authentication logs when investigating potential SSH compromise.
- Consider AWS Systems Manager Session Manager for secure remote administration.
- Verify the removal of temporary access rules after authorized security testing.

## 12. Investigation Evidence

| Evidence | Purpose |
|---|---|
| AWSIR-5 Jira Incident Screenshot | Incident details, investigation findings, and workflow status |
| AuthorizeSecurityGroupIngress Event | Verification of public SSH rule creation |
| RevokeSecurityGroupIngress Event | Verification of public SSH rule removal |
| ModifySecurityGroupRules Event | Security Group modification analysis |
| Security Group Configuration | Identification of unrestricted SSH ingress |
| Exposure Timeline Analysis | Calculation of temporary configuration exposure duration |
| Historical VPC Flow Logs Analysis | Review of accepted and rejected SSH traffic |
| IAM Actor and Source IP Correlation | Identification of associated administrative activity |
| Public SSH Exposure Detection Rule | Implemented SPL-based detection logic |

Sensitive source IP addresses, AWS account identifiers, Security Group IDs, and confidential environment information must be sanitized before public repository publication.

## 13. Incident Labels

- aws-security
- cloudtrail
- network-security
- public-ssh
- security-group
- splunk

## 14. Final Conclusion

The investigation successfully demonstrated a SOC incident investigation workflow involving AWS Security Group monitoring, CloudTrail log analysis, SPL-based event correlation, network traffic investigation, IAM actor identification, and remediation verification.

Three successful Security Group modification events were reviewed, and a temporary unrestricted SSH inbound rule was identified.

The public SSH rule remained configured for approximately four minutes and twenty-one seconds before its successful removal.

Historical SSH network traffic was reviewed using AWS VPC Flow Logs to provide additional investigation context.

The activity was associated with authorized AWS security testing, and remediation of the identified unrestricted SSH rule was verified through CloudTrail records.

**Investigation Assessment: Benign True Positive — Authorized Security Testing.**

**Remediation Status: Public SSH Rule Successfully Removed.**

**Final Jira Status: Done.**