# Incident Investigation Report — AWS Suspicious RDP Traffic

## 1. Incident Overview

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-004 |
| Jira Ticket ID | AWSIR-4 |
| Incident Title | AWS Suspicious RDP Traffic – Potential External Network Reconnaissance |
| Incident Category | Suspicious Network Activity — Potential RDP Reconnaissance |
| Initial Incident Severity | Medium |
| Detection Severity | Medium |
| Jira Priority | Medium |
| Detection Source | AWS VPC Flow Logs |
| Monitoring Tool | Splunk Enterprise |
| Threat Intelligence Tool | AbuseIPDB |
| MITRE ATT&CK Technique | T1595 — Active Scanning |
| MITRE ATT&CK Tactic | Reconnaissance |
| Jira Status | Done |

## 2. Executive Summary

Suspicious inbound TCP traffic targeting Remote Desktop Protocol (RDP) port 3389 was identified through AWS VPC Flow Logs and investigated using Splunk Enterprise.

The investigation identified 12 rejected RDP flow records associated with 11 unique source IP addresses.

Two rejected flow records were associated with authorized lab-generated traffic, while the remaining ten originated from ten external source IP addresses.

Threat intelligence and IP reputation analysis were conducted using AbuseIPDB for all ten external IP addresses.

All 12 identified RDP flows were rejected, and no accepted RDP traffic was identified within the reviewed seven-day investigation period.

The observed external traffic was consistent with potential network reconnaissance targeting RDP services.

## 3. Detection Details

| Parameter | Observed Value |
|---|---|
| Total Rejected RDP Flows | 12 |
| Unique Source IP Addresses | 11 |
| Authorized Lab Source IP | Redacted for public documentation |
| Authorized Lab Traffic Flows | 2 |
| External Source IP Addresses | 10 |
| External Rejected Traffic Flows | 10 |
| Destination IP Address | Redacted for public documentation |
| Destination Port | 3389 (RDP) |
| Transport Protocol | TCP (6) |
| Network Action | REJECT |
| Log Status | OK |
| Accepted RDP Flows | 0 |
| Investigation Period | Last 7 days |

## 4. Investigation Tools

| Tool | Purpose |
|---|---|
| AWS VPC Flow Logs | Network traffic metadata collection |
| Amazon CloudWatch Logs | Centralized network log collection |
| Splunk Enterprise | SPL-based network traffic analysis and correlation |
| AbuseIPDB | External IP reputation and threat intelligence analysis |
| Jira Cloud | Incident tracking and investigation documentation |

## 5. Investigation Methodology

### 5.1 VPC Flow Logs Analysis

Analyzed AWS VPC Flow Logs using Splunk SPL queries to identify rejected TCP traffic targeting destination port 3389.

The investigation focused on source IP addresses, destination IP addresses, network ports, transport protocols, packet counts, byte counts, and traffic actions.

A total of 12 matching rejected RDP flow records were identified.

### 5.2 Network Traffic Correlation

Correlated network activity using source IP addresses, destination IP addresses, destination ports, and traffic actions.

The investigation identified 11 unique source IP addresses associated with the reviewed RDP traffic.

### 5.3 Authorized Lab Traffic Identification

Identified two rejected RDP flow records originating from the known authorized lab IP address.

These records were separated from external network activity to avoid incorrectly classifying authorized security testing as malicious activity.

### 5.4 External Network Traffic Analysis

Identified ten rejected RDP flow records originating from ten external source IP addresses.

| Traffic Category | Flow Records | Unique Source IPs |
|---|---:|---:|
| Authorized Lab Traffic | 2 | 1 |
| Suspicious External Traffic | 10 | 10 |
| Total | 12 | 11 |

The external traffic was investigated as potential network reconnaissance or unauthorized connection attempts targeting the monitored AWS network interface.

### 5.5 Threat Intelligence and IP Reputation Analysis

Conducted IP reputation analysis using AbuseIPDB for all ten external source IP addresses.

The analysis supported the assessment of potentially suspicious external network activity.

| Parameter | Result |
|---|---|
| External IP Addresses Identified | 10 |
| External IP Addresses Investigated | 10 |
| Threat Intelligence Platform | AbuseIPDB |
| IP Reputation Analysis | Completed |

IP reputation information provides additional investigation context but does not independently establish malicious intent.

### 5.6 Accepted RDP Traffic Verification

Reviewed the available VPC Flow Logs to determine whether any TCP traffic targeting destination port 3389 was accepted during the investigation period.

| Network Action | Observed Flow Records |
|---|---:|
| REJECT | 12 |
| ACCEPT | 0 |

No accepted RDP flow records were identified within the reviewed logs.

The observed network traffic was rejected, and successful RDP authentication was not established.

## 6. Investigation Timeline

| Investigation Stage | Activity |
|---|---|
| Detection | Identified rejected TCP traffic targeting port 3389 |
| Initial Assessment | Classified activity as potential RDP reconnaissance |
| Network Analysis | Reviewed 12 rejected RDP flow records |
| Source IP Correlation | Identified 11 unique source IP addresses |
| Authorization Verification | Separated two authorized lab-generated flow records |
| Threat Intelligence Analysis | Investigated ten external IP addresses using AbuseIPDB |
| Network Access Verification | Confirmed no accepted RDP flows in the reviewed logs |
| Final Jira Review | Incident workflow status marked Done |

The investigation covered the last seven days of available logs. Exact first-seen and last-seen timestamps were not independently verified.

## 7. Investigation Findings

- Identified 12 rejected RDP network flow records.
- Identified 11 unique source IP addresses.
- Identified two authorized lab-generated traffic flows.
- Identified ten external source IP addresses.
- Identified ten rejected external traffic flows.
- Confirmed that the reviewed traffic targeted TCP destination port 3389.
- Confirmed REJECT as the recorded network action.
- Confirmed OK as the flow log recording status.
- Conducted IP reputation analysis for all ten external source IP addresses using AbuseIPDB.
- Identified no accepted RDP flow records within the reviewed investigation period.
- Identified potential external network reconnaissance targeting RDP services.
- Documented investigation findings in Jira.

The reviewed VPC Flow Logs did not establish successful unauthorized remote access or RDP authentication.

## 8. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1595 |
| Technique Name | Active Scanning |
| Tactic | Reconnaissance |
| Tactic ID | TA0043 |

Reference: https://attack.mitre.org/techniques/T1595/

External network traffic targeting exposed or potentially accessible remote administration ports may be associated with adversary reconnaissance activities.

The observed external RDP traffic was consistent with potential reconnaissance behavior.

However, rejected RDP flow records alone do not independently establish active scanning, malicious intent, or successful exploitation.

## 9. Incident Classification

| Parameter | Assessment |
|---|---|
| Detected Activity | Suspicious RDP Network Traffic |
| Initial Incident Severity | Medium |
| Authorized Lab Traffic | 2 rejected flow records |
| Suspicious External Traffic | 10 rejected flow records |
| Potential Threat | External Network Reconnaissance |
| Network Traffic Outcome | Rejected |
| Accepted RDP Traffic | None identified in reviewed logs |
| Successful RDP Authentication | Not Established |
| Successful Unauthorized Access | Not Established |
| Investigation Assessment | Potential External Reconnaissance — Rejected Traffic |
| Final Incident Classification | Not independently verified |
| Final Incident Severity | Not independently verified |
| Jira Status | Done |

The reviewed activity consisted of both authorized lab-generated traffic and suspicious external network traffic.

The detection correctly identified rejected RDP flow records. The external activity was assessed as potential reconnaissance rather than a confirmed successful attack.

## 10. Response Actions

- Analyzed AWS VPC Flow Logs using Splunk Enterprise.
- Reviewed network traffic targeting TCP port 3389.
- Correlated source and destination IP addresses.
- Identified unique external source IP addresses.
- Separated authorized lab traffic from suspicious external traffic.
- Conducted threat intelligence and IP reputation analysis using AbuseIPDB.
- Verified whether accepted RDP traffic was present in the reviewed logs.
- Documented investigation findings in Jira.

All identified RDP flow records were rejected by existing network controls.

No additional IP blocking, Security Group modification, or containment action is claimed without supporting evidence.

## 11. Security Recommendations

- Avoid unrestricted public RDP access.
- Restrict RDP access to trusted source IP addresses.
- Regularly review AWS Security Group inbound rules.
- Review Network ACL configurations.
- Continue monitoring rejected and accepted RDP network traffic.
- Investigate repeated connection attempts from suspicious external IP addresses.
- Correlate network traffic with Windows Security Event Logs where applicable.
- Maintain IP reputation and threat intelligence analysis.
- Implement threshold-based detections for repeated network connection attempts.
- Consider AWS Systems Manager Session Manager where appropriate.
- Regularly review remote administration access requirements.

## 12. Investigation Evidence

| Evidence | Purpose |
|---|---|
| AWSIR-4 Jira Incident Screenshot | Incident details, investigation findings, and workflow status |
| VPC Flow Logs Analysis | Identification of rejected RDP traffic |
| Splunk Network Traffic Correlation | Analysis of source IPs, destination IPs, and network ports |
| Authorized Lab Traffic Analysis | Differentiation between authorized and external traffic |
| AbuseIPDB IP Reputation Analysis | Threat intelligence review of ten external IP addresses |
| Accepted RDP Traffic Verification | Verification of accepted traffic within the investigation period |
| Suspicious RDP Detection Rule | Implemented SPL-based network detection logic |

Detection reference:

[Suspicious RDP Traffic Detection](../03-Detection-Rules/04-Suspicious-RDP-Traffic.md)

Sensitive IP addresses, AWS resource identifiers, and confidential environment information must be sanitized before public repository publication.

## 13. Incident Labels

- abuseipdb
- aws-security
- blocked-traffic
- network-reconnaissance
- soc-investigation
- splunk
- suspicious-rdp
- vpc-flow-logs

## 14. Final Conclusion

The investigation successfully demonstrated a SOC incident investigation workflow involving AWS network security monitoring, VPC Flow Logs analysis, SPL-based network traffic correlation, IP reputation investigation, and Jira incident documentation.

A total of 12 rejected RDP flow records were investigated, including two authorized lab-generated flows and ten suspicious external flows.

Threat intelligence analysis was completed for all ten external source IP addresses using AbuseIPDB.

All reviewed RDP flow records were rejected, and no accepted RDP traffic was identified during the investigation period.

The observed external activity was consistent with potential network reconnaissance targeting RDP services.

**Investigation Assessment: Potential External Network Reconnaissance — Rejected RDP Traffic.**

**Final Jira Status: Done.**