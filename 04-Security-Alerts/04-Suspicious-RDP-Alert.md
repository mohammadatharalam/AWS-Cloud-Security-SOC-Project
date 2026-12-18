# Security Alert Report — AWS Suspicious RDP Traffic

## 1. Alert Overview

| Parameter | Details |
|---|---|
| Alert Name | SOC-Suspicious-RDP-Alert |
| Alert Category | Cloud Network Security Monitoring |
| Detection Type | Suspicious RDP Traffic |
| Severity | Medium |
| Monitoring Platform | Splunk Enterprise |
| Detection Source | AWS VPC Flow Logs |
| Log Collection Source | Amazon CloudWatch Logs |
| Threat Intelligence Tool | AbuseIPDB |
| Alert Type | Scheduled Alert |
| MITRE ATT&CK Technique | T1595 — Active Scanning |
| MITRE ATT&CK Tactic | Reconnaissance |
| Validation Status | Successfully Validated |

---

## 2. Alert Objective

The objective of this security alert is to identify rejected network traffic targeting Remote Desktop Protocol (RDP) port 3389 within the monitored AWS environment.

The detection provides visibility into potential unauthorized remote access attempts, suspicious external network activity, and possible network reconnaissance targeting cloud infrastructure.

The alert supports SOC analysts in identifying suspicious source IP addresses, reviewing network security controls, and conducting further threat intelligence investigations.

---

## 3. Detection Data Source

| Parameter | Configuration |
|---|---|
| Splunk Index | main |
| Source Type | aws:cloudwatchlogs |
| CloudWatch Log Group | /aws/vpc/soc-flow-logs |
| Network Log Source | AWS VPC Flow Logs |
| Destination Port | 3389 |
| Transport Protocol | TCP |
| Protocol Number | 6 |
| Network Action | REJECT |
| Log Status | OK |
| IP Address Format | IPv4 |

---

## 4. Security Risk Analysis

| Risk | Description |
|---|---|
| Network Reconnaissance | Potential discovery of RDP services |
| Unauthorized Connection Attempts | Suspicious traffic targeting remote access services |
| RDP Brute Force | Potential authentication attacks if RDP becomes accessible |
| External Threat Activity | Connections originating from potentially suspicious IP addresses |
| Remote Access Exposure | Increased risk if network security restrictions are weakened |
| Cloud Infrastructure Compromise | Potential impact if unauthorized remote access is successfully established |

Rejected RDP traffic indicates that the observed network traffic was not permitted by applicable network controls. It does not independently establish malicious intent, successful authentication, or system compromise.

---

## 5. Detection Logic

The implemented Splunk detection performs the following operations:

- Retrieves AWS VPC Flow Logs from Amazon CloudWatch Logs.
- Uses regular expressions to extract network traffic fields.
- Extracts source and destination IPv4 addresses.
- Extracts source and destination port numbers.
- Identifies the transport protocol.
- Extracts packet counts and transferred byte counts.
- Extracts network traffic action and log status.
- Filters traffic targeting destination port 3389.
- Filters TCP traffic using protocol number 6.
- Identifies rejected network traffic.
- Includes records with an OK log status.
- Displays security-relevant network traffic details for investigation.

### Extracted Network Fields

| Field | Description |
|---|---|
| _time | Network event timestamp |
| src_ip | Source IP address |
| dest_ip | Destination IP address |
| src_port | Source port |
| dest_port | Destination port |
| protocol | Network transport protocol |
| packets | Number of packets recorded |
| bytes | Number of bytes recorded |
| action | Network traffic action |

---

## 6. Alert Configuration

| Configuration Parameter | Details |
|---|---|
| Alert Name | SOC-Suspicious-RDP-Alert |
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Execution Frequency | Every 5 Minutes |
| Search Time Range | Last 60 Minutes |
| Alert Expiration | 24 Hours |
| Trigger Condition | Number of Results Greater Than 0 |
| Trigger Mode | Once |
| Throttling | Enabled |
| Suppression Duration | 15 Minutes |
| Alert Severity | Medium |
| Trigger Action | Add to Triggered Alerts |
| Scheduler Validation | Completed |
| Alert Execution Validation | Completed |

The throttling configuration reduces repetitive alert notifications during periods of recurring rejected RDP traffic.

---

## 7. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1595 |
| Technique Name | Active Scanning |
| Tactic ID | TA0043 |
| Tactic Name | Reconnaissance |
| Mapping Type | Potential Adversary Behavior |

Adversaries may perform active scanning to identify accessible network services, exposed infrastructure, and potential attack opportunities.

Repeated or distributed network traffic targeting RDP port 3389 may be consistent with external reconnaissance activity.

The implemented detection provides visibility into potentially suspicious network behavior but does not independently confirm active scanning or malicious intent.

**Official Reference:** https://attack.mitre.org/techniques/T1595/

---

## 8. Alert Validation

The scheduled Splunk security alert was validated using historical AWS VPC Flow Logs containing rejected RDP traffic.

Validation activities included:

- Reviewing the implemented SPL detection query.
- Verifying regular expression-based field extraction.
- Confirming destination port filtering.
- Verifying TCP protocol identification.
- Confirming rejected traffic detection.
- Reviewing scheduled search execution.
- Verifying alert generation in Splunk Triggered Alerts.
- Correlating detected traffic with the associated incident investigation.

| Validation Parameter | Result |
|---|---|
| Detection Query | Passed |
| Network Field Extraction | Passed |
| RDP Port Filtering | Passed |
| TCP Protocol Filtering | Passed |
| Rejected Traffic Detection | Passed |
| Scheduled Search Execution | Passed |
| Triggered Alert Verification | Passed |
| Overall Validation | Successful |

---

## 9. Alert Execution Evidence

| Parameter | Details |
|---|---|
| Triggered Alert | SOC-Suspicious-RDP-Alert |
| Validation Date | December 16, 2026 |
| Trigger Time | 02:40:05 IST |
| Severity | Medium |
| Trigger Mode | Digest — Once per Search |
| Matching Historical Flow Records | 12 |
| Execution Result | Successfully Triggered |

Historical event validation confirmed that the configured Splunk detection could identify rejected TCP traffic targeting RDP port 3389 and generate a corresponding security alert.

---

## 10. Associated Incident Investigation

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-004 |
| Jira Ticket | AWSIR-4 |
| Incident Category | Suspicious Network Activity |
| Initial Incident Severity | Medium |
| Detection Severity | Medium |
| Total Rejected RDP Flow Records | 12 |
| Unique Source IP Addresses | 11 |
| Authorized Laboratory Traffic Records | 2 |
| External Source IP Addresses | 10 |
| External Rejected Traffic Records | 10 |
| Accepted RDP Flow Records | 0 |
| Destination Port | 3389 |
| Transport Protocol | TCP |
| Investigation Period | Last 7 Days |
| Threat Intelligence Source | AbuseIPDB |
| Jira Status | Done |

### Investigation Findings

- Identified 12 rejected RDP flow records associated with 11 unique source IP addresses.
- Identified two traffic records originating from a known authorized laboratory IP address.
- Identified ten external source IP addresses associated with rejected RDP traffic.
- Differentiated authorized laboratory-generated traffic from suspicious external network activity.
- Conducted IP reputation analysis for all ten external source IP addresses using AbuseIPDB.
- Reviewed source IP addresses, destination IP addresses, destination ports, and network traffic actions.
- Verified that no accepted RDP traffic was identified within the reviewed logs.
- Identified external traffic patterns consistent with potential network reconnaissance.

No evidence of successful RDP access was identified within the reviewed network flow records.

---

## 11. Threat Intelligence Enrichment

AbuseIPDB was used to investigate the reputation of external source IP addresses associated with rejected RDP traffic.

The investigation included reviewing:

- Abuse Confidence Scores.
- Historical abuse reports.
- Reported malicious network activity.
- IP address ownership and network information.
- Potential associations with suspicious external traffic.

Threat intelligence findings were used as supporting context during incident investigation.

IP reputation scores alone were not treated as definitive evidence of malicious intent or successful compromise.

---

## 12. Supporting Evidence

| Evidence | Purpose |
|---|---|
| [RDP Traffic Detection](../06-Evidence-Screenshots/06-Detection-Rules/Splunk_Suspicious_RDP_Traffic_Detection.png) | Initial suspicious traffic detection |
| [Detection Validation](../06-Evidence-Screenshots/06-Detection-Rules/Suspicious_RDP_Detection_Validation.png) | SPL detection verification |
| [Automated Alert Success](../06-Evidence-Screenshots/07-Security-Alerts/Splunk_Automated_RDP_Alert_Success.png) | Automated alert generation |
| [Scheduler Verification](../06-Evidence-Screenshots/07-Security-Alerts/Suspicious_RDP_Scheduler_Verification.png) | Scheduled search execution |
| [Triggered Alert Verification](../06-Evidence-Screenshots/07-Security-Alerts/Suspicious_RDP_Triggered_Alert_Verification.png) | Successful alert generation |
| [Traffic Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/Suspicious_RDP_Traffic_Investigation.png) | Detailed network traffic analysis |
| [Source IP Correlation](../06-Evidence-Screenshots/09-Incident-Investigation/Suspicious_RDP_IP_Correlation.png) | Source IP address correlation |
| [Accepted Traffic Verification](../06-Evidence-Screenshots/04-VPC-Flow-Logs/RDP_ACCEPT_Traffic_Verification.png) | Review of accepted RDP traffic |
| [AbuseIPDB Investigation](../06-Evidence-Screenshots/10-Threat-Intelligence/Splunk_Suspicious_RDP_AbuseIPDB_Investigation.png) | Threat intelligence enrichment |
| [MITRE ATT&CK Mapping](../06-Evidence-Screenshots/11-MITRE-ATTACK/MITRE_04_Suspicious_RDP_T1595.png) | Threat technique reference |

### Triggered Alert Verification

![Suspicious RDP Traffic Alert Validation](../06-Evidence-Screenshots/07-Security-Alerts/Suspicious_RDP_Triggered_Alert_Verification.png)

---

## 13. Detection Limitations

- Rejected RDP traffic does not independently confirm malicious activity.
- Authorized security testing may generate matching events.
- The implemented regular expression extracts IPv4 addresses and does not provide IPv6 detection coverage.
- The detection specifically monitors TCP traffic targeting destination port 3389.
- RDP services operating on nonstandard ports are not covered.
- Accepted RDP traffic is excluded from this detection and requires separate monitoring.
- VPC Flow Logs provide network metadata rather than application-level authentication details.
- Individual flow records do not necessarily represent individual connection attempts.
- Monitoring visibility depends on the configured VPC Flow Logs coverage.
- Additional endpoint and authentication logs are required to confirm successful remote access or compromise.

---

## 14. Security Recommendations

- Restrict RDP access to approved source IP addresses.
- Avoid exposing RDP services directly to the public internet.
- Regularly review AWS Security Group and network ACL configurations.
- Continuously monitor accepted and rejected network traffic.
- Investigate repeated external connection attempts.
- Perform threat intelligence enrichment for suspicious source IP addresses.
- Correlate VPC Flow Logs with endpoint authentication events.
- Implement separate monitoring for accepted RDP traffic.
- Consider secure remote access alternatives such as VPN-based access or AWS Systems Manager Session Manager.
- Periodically review and tune network security detection rules.

---

## 15. Final Conclusion

The AWS Suspicious RDP Traffic security alert was successfully implemented and validated using Splunk Enterprise and AWS VPC Flow Logs.

The detection demonstrated the ability to identify rejected TCP traffic targeting RDP port 3389 and generate scheduled security alerts.

The associated incident investigation differentiated authorized laboratory traffic from suspicious external network activity and incorporated AbuseIPDB threat intelligence enrichment.

No accepted RDP traffic was identified within the reviewed investigation records.

This implementation demonstrated practical SOC capabilities in cloud network security monitoring, regular expression-based log extraction, SPL detection engineering, scheduled security alerting, threat intelligence analysis, MITRE ATT&CK mapping, and incident investigation.

**Alert Implementation Status: Completed.**

**Alert Validation Status: Completed.**

**Threat Intelligence Investigation Status: Completed.**

**MITRE ATT&CK Mapping Status: Completed.**

**Associated Incident Investigation Status: Completed.**