# Incident Investigation Report — AWS EC2 Instance Activity & Network Traffic Anomaly

## 1. Incident Overview

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-006 |
| Jira Ticket ID | AWSIR-6 |
| Incident Title | AWS EC2 Instance Activity & Network Traffic Anomaly Investigation |
| Incident Category | EC2 Instance Activity and Network Traffic Anomaly Investigation |
| Initial Incident Severity | Medium |
| Jira Priority | Medium |
| Detection Sources | AWS CloudTrail and AWS VPC Flow Logs |
| Monitoring Tool | Splunk Enterprise |
| Threat Intelligence Source | AbuseIPDB |
| Affected Instance | linux-server |
| AWS Region | ap-southeast-2 (Sydney) |
| Jira Status | Done |

## 2. Executive Summary

An investigation was conducted to assess AWS EC2 instance lifecycle operations, accepted and rejected network traffic, and potential anomalous outbound communications.

AWS CloudTrail and VPC Flow Logs were analyzed using Splunk Enterprise to identify potentially unauthorized administrative activity, suspicious network connections, and unmatched outbound traffic.

Six successful EC2 lifecycle API operations were identified, consisting of three StartInstances and three StopInstances operations. All six operations originated from the known lab IP address using AccountFullAccessRole.

A total of 1,985 network flow records targeting the monitored instance were identified, including 672 accepted and 1,313 rejected flow records.

Further investigation involved bidirectional traffic correlation, resulting in a correlation rate of 99.25% across 669 endpoint groups.

Five unmatched outbound flow records targeting UDP port 123 were identified across two destination IP addresses. Both destinations were investigated using AbuseIPDB to assess their reputation and potential security risk.

## 3. Detection Details

### 3.1 Affected AWS Resource

| Parameter | Observed Value |
|---|---|
| Instance Name | linux-server |
| Instance ID | Redacted for public documentation |
| Private IP Address | Redacted for public documentation |
| AWS Region | ap-southeast-2 (Sydney) |
| Resource Type | Amazon EC2 Instance |
| Administrative Actor | AccountFullAccessRole |

### 3.2 Investigation Metrics

| Parameter | Observed Value |
|---|---:|
| EC2 Lifecycle API Events | 6 |
| StartInstances Events | 3 |
| StopInstances Events | 3 |
| Total Network Flow Records | 1,985 |
| Accepted Flow Records | 672 |
| Rejected Flow Records | 1,313 |
| Bidirectional Analysis Flow Records | 1,347 |
| Endpoint Groups | 669 |
| Bidirectional Matches | 664 |
| Outbound-Only Groups | 5 |
| Inbound-Only Groups | 0 |
| Bidirectional Correlation Rate | 99.25% |
| Unmatched Outbound Flow Records | 5 |
| External Destination IP Addresses | 2 |

## 4. Investigation Tools

| Tool | Purpose |
|---|---|
| AWS CloudTrail | EC2 lifecycle and administrative API activity analysis |
| AWS VPC Flow Logs | Network traffic metadata collection |
| Amazon CloudWatch Logs | Centralized cloud security log collection |
| Splunk Enterprise | SPL-based event analysis, traffic classification, and correlation |
| AWS EC2 | Instance identification and resource investigation |
| AbuseIPDB | IP reputation and threat intelligence enrichment |
| Jira Cloud | Incident tracking and investigation documentation |

## 5. Investigation Methodology

### 5.1 EC2 Instance Lifecycle Activity Analysis

Reviewed AWS CloudTrail events using Splunk Enterprise to identify EC2 instance lifecycle operations.

Six successful API operations were identified.

| API Operation | Event Count | Operation Status |
|---|---:|---|
| StartInstances | 3 | Successful |
| StopInstances | 3 | Successful |
| Total | 6 | Successful |

All six operations originated from the known lab IP address using AccountFullAccessRole.

The observed lifecycle operations were consistent with known administrative activities within the AWS lab environment.

### 5.2 Network Traffic Analysis

Analyzed AWS VPC Flow Logs using Splunk Enterprise to identify accepted and rejected network traffic associated with the monitored EC2 instance.

| Network Action | Flow Records | Percentage |
|---|---:|---:|
| ACCEPT | 672 | 33.85% |
| REJECT | 1,313 | 66.15% |
| Total | 1,985 | 100% |

The investigation reviewed network traffic actions to understand permitted and rejected communications associated with the monitored instance.

An ACCEPT action indicates that traffic was permitted by the relevant network controls. It does not independently establish successful application authentication.

### 5.3 Accepted Traffic Classification

Classified the 672 accepted network flow records according to their observed traffic characteristics.

| Traffic Category | Flow Records |
|---|---:|
| Potential NTP Responses | 643 |
| Potential HTTPS Responses | 28 |
| SSH Traffic | 1 |
| Total | 672 |

The accepted SSH flow originated from the known lab IP address.

No accepted RDP traffic was identified within the reviewed records.

NTP and HTTPS classifications were based on observed network traffic characteristics. VPC Flow Logs do not independently confirm application-layer protocol content.

### 5.4 Bidirectional Traffic Correlation

Conducted bidirectional traffic correlation to identify corresponding inbound and outbound network communications.

A total of 1,347 accepted NTP and HTTPS-related flow records were analyzed across 669 endpoint groups.

| Correlation Category | Endpoint Groups |
|---|---:|
| Bidirectional Matches | 664 |
| Outbound-Only Groups | 5 |
| Inbound-Only Groups | 0 |
| Total | 669 |

Bidirectional Correlation Rate:

664 / 669 × 100 = 99.25%

The analysis identified corresponding inbound and outbound traffic within most endpoint groups.

The correlation rate represents endpoint-group matching rather than confirmation of individual application sessions or packet-level exchanges.

The bidirectional analysis used a separate traffic correlation dataset and should not be directly compared with the 672 accepted records targeting the monitored instance.

### 5.5 Outbound Traffic Anomaly Investigation

Identified five unmatched outbound flow records across two external destination IP addresses.

All five records targeted UDP destination port 123, which is commonly associated with Network Time Protocol (NTP).

| Parameter | Result |
|---|---|
| Unmatched Outbound Records | 5 |
| External Destination IPs | 2 |
| Transport Protocol | UDP |
| Destination Port | 123 |
| Potential Service | NTP |
| Investigation Type | Outbound Network Traffic Anomaly |

The observed traffic characteristics were consistent with potential NTP communications.

Unmatched outbound flow records do not independently establish malicious communications. Missing corresponding inbound records may also result from traffic timing, aggregation, filtering, or incomplete log visibility.

### 5.6 Threat Intelligence Enrichment

Investigated both external destination IP addresses using AbuseIPDB.

| Destination IP Address | Associated Organization | Abuse Confidence Score | Total Reports |
|---|---|---:|---:|
| 170.64.196.196 | DigitalOcean, LLC | 0% | 146 |
| 91.189.91.157 | Canonical Group Limited | 3% | 320 |

Additional hostname information:

| Destination IP Address | Associated Hostname |
|---|---|
| 91.189.91.157 | alphyn.canonical.com |

Both investigated destination IP addresses returned low abuse confidence scores at the time of investigation.

Historical abuse reports were present for both destinations. However, historical reports and reputation scores alone do not establish that the observed network communications were malicious.

The recorded threat intelligence results are historical investigation observations and may change over time.

### 5.7 Security Assessment

Correlated EC2 administrative activity, accepted network traffic, bidirectional traffic patterns, unmatched outbound records, and external destination reputation information.

The observed lifecycle operations were associated with known lab administrative activity.

The unmatched outbound records were consistent with potential NTP traffic and were associated with destination IP addresses that returned low abuse confidence scores.

The reviewed evidence did not independently establish malicious command-and-control communication, unauthorized administrative activity, or data exfiltration.

## 6. Investigation Timeline

| Investigation Stage | Activity |
|---|---|
| Initial Detection | Reviewed EC2 administrative activity and network traffic |
| Lifecycle Analysis | Investigated six successful EC2 lifecycle operations |
| Network Traffic Analysis | Reviewed 1,985 network flow records |
| Accepted Traffic Classification | Classified 672 accepted flow records |
| Bidirectional Correlation | Analyzed 1,347 flow records across 669 endpoint groups |
| Anomaly Identification | Identified five unmatched outbound records |
| Threat Intelligence Enrichment | Investigated two external destination IP addresses |
| Security Assessment | Correlated administrative and network activity |
| Final Jira Review | Incident workflow status marked Done |

Exact investigation timestamps were not independently verified from the available incident screenshot.

## 7. Investigation Findings

- Identified six successful EC2 lifecycle API operations.
- Identified three StartInstances and three StopInstances operations.
- Correlated all six operations with the known lab IP address and AccountFullAccessRole.
- Identified 1,985 network flow records targeting the monitored instance.
- Identified 672 accepted and 1,313 rejected flow records.
- Classified 643 accepted records as potential NTP responses.
- Classified 28 accepted records as potential HTTPS responses.
- Identified one accepted SSH flow originating from the known lab IP address.
- Identified no accepted RDP traffic within the reviewed records.
- Analyzed 1,347 accepted NTP and HTTPS-related flow records.
- Identified 669 endpoint groups and 664 bidirectional matches.
- Calculated a bidirectional correlation rate of 99.25%.
- Identified five unmatched outbound flow records.
- Identified two external destination IP addresses associated with the unmatched records.
- Confirmed that all five unmatched outbound records targeted UDP port 123.
- Conducted threat intelligence enrichment using AbuseIPDB.
- Identified abuse confidence scores of 0% and 3% for the investigated destinations.
- Documented investigation findings in Jira.

## 8. MITRE ATT&CK Assessment

| Parameter | Assessment |
|---|---|
| Investigation Focus | EC2 Administrative Activity and Network Traffic Anomalies |
| Potential Security Concern | Unauthorized Administrative Activity and Suspicious Outbound Communication |
| Confirmed Adversary Technique | Not Established |
| MITRE ATT&CK Mapping | No definitive technique assigned |

The investigation evaluated network communications and administrative activity for potential indicators of malicious behavior.

The available evidence was consistent with known administrative operations and potential NTP-related communications.

A definitive MITRE ATT&CK technique was not assigned because the reviewed evidence did not establish adversary behavior.

Unmatched outbound traffic alone is insufficient to classify communications as command-and-control or data exfiltration.

Reference: https://attack.mitre.org/

## 9. Incident Classification

| Parameter | Assessment |
|---|---|
| Initial Incident Severity | Medium |
| EC2 Lifecycle Activity | Consistent with known lab administration |
| Accepted SSH Traffic | Associated with known lab source IP |
| Accepted RDP Traffic | None identified in reviewed records |
| Bidirectional Correlation Rate | 99.25% |
| Unmatched Outbound Traffic | Five records targeting UDP port 123 |
| External Destination Reputation | Low abuse confidence scores |
| Confirmed Malicious Communication | Not Established |
| Unauthorized Administrative Activity | Not Established |
| Data Exfiltration | Not Established |
| Investigation Assessment | Likely Benign Administrative and Network Activity |
| Final Incident Classification | Not independently verified |
| Final Incident Severity | Not independently verified |
| Jira Status | Done |

The reviewed activity was consistent with known lab administration and potential legitimate network communications.

The identified outbound anomalies were investigated through traffic correlation and threat intelligence enrichment.

The available evidence did not independently establish malicious activity.

## 10. Response Actions

- Reviewed EC2 lifecycle operations using AWS CloudTrail.
- Identified the associated administrative IAM role.
- Correlated administrative activity with the known lab source IP address.
- Analyzed accepted and rejected VPC network flow records.
- Classified accepted network traffic.
- Reviewed accepted SSH traffic.
- Verified whether accepted RDP traffic was present.
- Conducted bidirectional network traffic correlation.
- Investigated unmatched outbound flow records.
- Identified external destination IP addresses.
- Conducted IP reputation enrichment using AbuseIPDB.
- Documented investigation findings in Jira.

No instance isolation, external IP blocking, credential rotation, or additional containment action is claimed without supporting evidence.

## 11. Security Recommendations

- Continue monitoring EC2 lifecycle API operations.
- Investigate unexpected instance start and stop activities.
- Monitor accepted and rejected network traffic.
- Establish baseline network communication patterns for EC2 instances.
- Review unusual outbound connections and destination IP addresses.
- Maintain bidirectional traffic correlation capabilities.
- Review Security Group outbound rules and applicable Network ACLs.
- Restrict unnecessary network communications where operationally appropriate.
- Prefer approved and trusted NTP services.
- Continue threat intelligence and IP reputation enrichment.
- Correlate network anomalies with operating system and application logs.
- Investigate unexpected SSH and RDP activity.
- Regularly review privileged IAM role usage.
- Maintain centralized security logging and incident documentation.

## 12. Investigation Evidence

| Evidence | Purpose |
|---|---|
| AWSIR-6 Jira Incident Screenshot | Incident details, investigation findings, and workflow status |
| EC2 Lifecycle Activity Analysis | Verification of StartInstances and StopInstances operations |
| IAM Actor Correlation | Identification of associated administrative activity |
| VPC Flow Logs Analysis | Review of accepted and rejected network traffic |
| Accepted Traffic Classification | Classification of potential NTP, HTTPS, and SSH traffic |
| Bidirectional Traffic Correlation | Identification of matched and unmatched endpoint groups |
| Outbound Traffic Anomaly Analysis | Investigation of unmatched outbound UDP traffic |
| AbuseIPDB Reputation Analysis | Threat intelligence enrichment of two destination IP addresses |

Sensitive lab source IP addresses, private IP addresses, AWS instance identifiers, account identifiers, and confidential environment information must be sanitized before public repository publication.

## 13. Incident Labels

- abuseipdb
- aws-security
- cloudtrail
- ec2
- network-anomaly
- soc-investigation
- splunk
- traffic-correlation
- vpc-flow-logs

## 14. Final Conclusion

The investigation successfully demonstrated a comprehensive SOC investigation workflow involving AWS EC2 lifecycle monitoring, CloudTrail log analysis, VPC Flow Logs analysis, SPL-based network traffic correlation, outbound anomaly investigation, threat intelligence enrichment, and Jira incident documentation.

Six successful EC2 lifecycle operations were reviewed and associated with known lab administrative activity.

A total of 1,985 network flow records were analyzed, including 672 accepted and 1,313 rejected records.

Bidirectional traffic correlation achieved a matching rate of 99.25% across 669 endpoint groups.

Five unmatched outbound flow records were investigated across two external destination IP addresses. The observed traffic was consistent with potential NTP communications, and both destinations returned low abuse confidence scores.

The available evidence did not establish unauthorized administrative activity, malicious outbound communication, or data exfiltration.

**Investigation Assessment: Likely Benign Administrative and Network Activity.**

**Final Jira Status: Done.**