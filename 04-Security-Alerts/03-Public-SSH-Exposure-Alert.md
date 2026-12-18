# Security Alert Report — AWS Public SSH Exposure

## 1. Alert Overview

| Parameter | Details |
|---|---|
| Alert Name | SOC-Public-SSH-Exposure-Alert |
| Alert Category | Cloud Network Security |
| Detection Type | Public SSH Exposure |
| Severity | High |
| Monitoring Platform | Splunk Enterprise |
| Detection Source | AWS CloudTrail |
| Supporting Data Source | AWS VPC Flow Logs |
| Log Collection Source | Amazon CloudWatch Logs |
| Alert Type | Scheduled Alert |
| MITRE ATT&CK Technique | T1686.001 — Cloud Firewall |
| MITRE ATT&CK Tactic | Defense Impairment |
| Validation Status | Successfully Validated |

---

## 2. Alert Objective

The objective of this security alert is to detect successful AWS Security Group modifications that introduce unrestricted public IPv4 access to Secure Shell (SSH) services.

The detection identifies newly authorized inbound rules that permit TCP port 22 from the public IPv4 CIDR range 0.0.0.0/0.

Such configurations may expose publicly reachable EC2 instances to unauthorized connection attempts, network reconnaissance, SSH brute force attacks, and potential remote access threats.

---

## 3. Detection Data Source

| Parameter | Configuration |
|---|---|
| Splunk Index | main |
| Source Type | aws:cloudwatchlogs |
| CloudWatch Log Group | /aws/cloudtrail/soc-security-logs |
| AWS Event Name | AuthorizeSecurityGroupIngress |
| Operation Status | Successful |
| Transport Protocol | TCP |
| Target Port | 22 |
| Public IPv4 CIDR | 0.0.0.0/0 |
| Deduplication Field | eventID |

---

## 4. Security Risk Analysis

| Risk | Description |
|---|---|
| Public SSH Exposure | Unrestricted IPv4 access to SSH where the associated instance is publicly reachable |
| Network Reconnaissance | Potential discovery of exposed SSH services |
| Brute Force Attempts | Potential repeated SSH authentication attempts |
| Unauthorized Remote Access | Possible unauthorized access if authentication controls are compromised |
| Security Misconfiguration | Inbound access exceeding operational requirements |
| Increased Attack Surface | Additional exposure to external network threats |

A publicly accessible Security Group rule represents a potential security risk but does not independently establish successful remote access or account compromise.

---

## 5. Detection Logic

The implemented Splunk detection performs the following operations:

- Retrieves AWS CloudTrail events from Amazon CloudWatch Logs.
- Extracts structured JSON event fields.
- Filters AuthorizeSecurityGroupIngress events.
- Excludes operations containing recorded error codes.
- Extracts Security Group inbound permission objects.
- Expands multivalue permission records for individual analysis.
- Extracts network protocol, starting port, ending port, and IPv4 CIDR information.
- Filters TCP permissions allowing access from 0.0.0.0/0.
- Identifies port ranges that include SSH port 22.
- Extracts the Security Group ID and source IP address.
- Removes duplicate events using unique CloudTrail event IDs.
- Assigns High detection severity to matching results.
- Displays security-relevant event details for investigation.

---

## 6. Alert Configuration

| Configuration Parameter | Details |
|---|---|
| Alert Name | SOC-Public-SSH-Exposure-Alert |
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Execution Frequency | Every 5 Minutes |
| Search Time Range | Last 60 Minutes |
| Alert Expiration | 24 Hours |
| Trigger Condition | Number of Results Greater Than 0 |
| Trigger Mode | Per Result |
| Throttling | Enabled |
| Throttle Field | eventID |
| Suppression Duration | 60 Minutes |
| Alert Severity | High |
| Trigger Action | Add to Triggered Alerts |
| Scheduler Validation | Completed |
| Alert Execution Validation | Completed |

The throttling configuration reduces repeated notifications for the same CloudTrail event while allowing newly identified matching events to generate alerts.

---

## 7. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1686.001 |
| Parent Technique | Disable or Modify System Firewall |
| Sub-Technique | Cloud Firewall |
| Tactic | Defense Impairment |
| Mapping Type | Potential Adversary Behavior |

Adversaries may modify cloud firewall configurations to weaken network security controls and facilitate unauthorized access to cloud resources.

The implemented detection provides visibility into Security Group modifications that introduce unrestricted public SSH access.

An authorized firewall modification does not independently establish malicious defense impairment.

**Official Reference:** https://attack.mitre.org/techniques/T1686/001/

---

## 8. Alert Validation

The scheduled Splunk security alert was validated using historical AWS CloudTrail Security Group modification events generated during authorized laboratory testing.

Validation activities included:

- Reviewing the implemented SPL detection query.
- Verifying Security Group permission extraction.
- Confirming TCP protocol filtering.
- Verifying public IPv4 CIDR detection.
- Confirming SSH port range matching.
- Reviewing scheduled search execution.
- Verifying alert throttling configuration.
- Confirming successful alert generation.
- Correlating the detected activity with the associated incident investigation.

| Validation Parameter | Result |
|---|---|
| Detection Query | Passed |
| Security Group Event Extraction | Passed |
| Public IPv4 CIDR Detection | Passed |
| SSH Port Detection | Passed |
| Scheduled Search Execution | Passed |
| Throttling Configuration Verification | Passed |
| Triggered Alert Verification | Passed |
| Overall Validation | Successful |

---

## 9. Alert Execution Evidence

| Parameter | Details |
|---|---|
| Triggered Alert | SOC-Public-SSH-Exposure-Alert |
| Validation Date | December 16, 2026 |
| Trigger Time | 02:25:14 IST |
| Severity | High |
| Trigger Mode | Per Result |
| Matching Historical Events | 1 |
| Execution Result | Successfully Triggered |

Historical event validation demonstrated that the configured detection could identify a successful Security Group rule creation permitting unrestricted public IPv4 SSH access and generate a corresponding security alert.

---

## 10. Associated Incident Investigation

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-005 |
| Jira Ticket | AWSIR-5 |
| Incident Category | Security Group Misconfiguration |
| Initial Incident Severity | Medium |
| Detection Severity | High |
| AWS Region | ap-southeast-2 (Sydney) |
| Total Security Group Modification Events Investigated | 3 |
| AuthorizeSecurityGroupIngress Events | 1 |
| RevokeSecurityGroupIngress Events | 1 |
| ModifySecurityGroupRules Events | 1 |
| Actor Role | AccountFullAccessRole |
| Exposed Service | SSH |
| Transport Protocol | TCP |
| Destination Port | 22 |
| Public IPv4 CIDR | 0.0.0.0/0 |
| Investigation Finding | Authorized Laboratory Activity |
| Risky Rule Remediation | Completed |
| Jira Status | Done |

### Exposure Timeline

| Event | Timestamp |
|---|---|
| Public SSH Rule Added | December 13, 2026 — 23:42:55 |
| Public SSH Rule Removed | December 13, 2026 — 23:47:16 |
| Rule Exposure Duration | Approximately 4 Minutes and 21 Seconds |

Timestamps are based on the displayed Splunk search results.

### Investigation Findings

- CloudTrail records confirmed successful creation and subsequent removal of the unrestricted public SSH inbound rule.
- Security Group modifications were correlated with a known laboratory source IP address and administrative IAM role.
- Historical VPC Flow Logs analysis identified 19 SSH traffic records, including accepted and rejected traffic.
- The Security Group modification was performed as part of authorized laboratory security testing.
- The risky inbound rule was subsequently removed.
- Security Group remediation was verified.

The presence of accepted SSH network traffic does not independently establish successful SSH authentication or unauthorized access.

---

## 11. Supporting Evidence

| Evidence | Purpose |
|---|---|
| [Detection Success](../06-Evidence-Screenshots/06-Detection-Rules/Public_SSH_Exposure_Detection_Success.png) | Public SSH detection results |
| [Detection Validation](../06-Evidence-Screenshots/06-Detection-Rules/Public_SSH_Exposure_Detection_Validation.png) | SPL detection validation |
| [Scheduler Verification](../06-Evidence-Screenshots/07-Security-Alerts/Public_SSH_Exposure_Scheduler_Verification2.png) | Scheduled alert execution |
| [Throttle Verification](../06-Evidence-Screenshots/07-Security-Alerts/Public_SSH_Exposure_Throttle_Verification.png) | Duplicate alert suppression configuration |
| [Triggered Alert Verification](../06-Evidence-Screenshots/07-Security-Alerts/Public_SSH_Exposure_Triggered_Alert2.png) | Successful alert generation |
| [Risky SSH Inbound Rule](../06-Evidence-Screenshots/01-AWS-Configuration/SG_03_Risky_SSH_Inbound_Rule.png) | Temporary Security Group misconfiguration |
| [Incident Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/Public_SSH_Exposure_Incident_Investigation.png) | Detailed incident analysis |
| [Exposure Window Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/Public_SSH_Exposure_Window_Investigation.png) | Rule creation and removal timeline |
| [Network Traffic Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/Public_SSH_Network_Traffic_Investigation.png) | Supporting VPC Flow Logs analysis |
| [MITRE ATT&CK Mapping](../06-Evidence-Screenshots/11-MITRE-ATTACK/MITRE_03_Public_SSH_Exposure_T1686.001.png) | Threat technique reference |

### Triggered Alert Verification

![Public SSH Exposure Alert Validation](../06-Evidence-Screenshots/07-Security-Alerts/Public_SSH_Exposure_Triggered_Alert2.png)

---

## 12. Detection Limitations

- The detection specifically monitors AuthorizeSecurityGroupIngress events.
- Existing unrestricted SSH rules may not generate alerts unless a matching rule creation event occurs.
- The implemented detection monitors unrestricted IPv4 access through 0.0.0.0/0.
- Unrestricted IPv6 access through ::/0 is not covered by the current detection.
- SSH exposure on nonstandard ports is not covered.
- Security Group changes performed through other API operations may require additional detection rules.
- The detection does not independently verify instance reachability, routing configuration, or running SSH services.
- Additional network and authentication evidence is required to establish successful unauthorized access.

---

## 13. Security Recommendations

- Avoid unrestricted public SSH access.
- Restrict inbound SSH access to approved source IP addresses.
- Apply the principle of least privilege to Security Group rules.
- Regularly review Security Group inbound configurations.
- Monitor Security Group creation and modification events.
- Investigate unexpected public network exposure.
- Correlate CloudTrail events with VPC Flow Logs.
- Extend detection coverage to IPv6 and additional Security Group modification operations.
- Consider AWS Systems Manager Session Manager as an alternative to public SSH access.
- Maintain documented approval and remediation records for network security changes.

---

## 14. Final Conclusion

The AWS Public SSH Exposure security alert was successfully implemented and validated using Splunk Enterprise and AWS CloudTrail logs.

The detection demonstrated the ability to identify Security Group rule creation events that introduce unrestricted public IPv4 access to SSH services.

The associated incident investigation confirmed that the detected configuration change was generated during authorized laboratory testing and that the risky inbound rule was subsequently removed.

This implementation demonstrated practical SOC capabilities in cloud network security monitoring, Security Group misconfiguration detection, SPL-based detection engineering, scheduled security alerting, MITRE ATT&CK mapping, network traffic correlation, and incident investigation.

**Alert Implementation Status: Completed.**

**Alert Validation Status: Completed.**

**MITRE ATT&CK Mapping Status: Completed.**

**Security Group Remediation Status: Completed.**

**Associated Incident Investigation Status: Completed.**
