# AWS Suspicious RDP Traffic Detection

## 1. Detection Overview

This detection identifies rejected Remote Desktop Protocol (RDP) network traffic targeting TCP port 3389 within an AWS environment.

AWS VPC Flow Logs are collected through Amazon CloudWatch Logs and analyzed using Splunk Enterprise to identify potentially suspicious connection attempts and network reconnaissance activities.

## 2. Detection Details

| Parameter | Configuration |
|---|---|
| Alert Name | SOC-Suspicious-RDP-Alert |
| SIEM Platform | Splunk Enterprise |
| Data Source | AWS VPC Flow Logs |
| Log Collection | Amazon CloudWatch Logs |
| Monitoring Level | Network Interface (ENI) |
| Index | main |
| Sourcetype | aws:cloudwatchlogs |
| Destination Port | 3389 |
| Network Protocol | TCP (6) |
| Traffic Action | REJECT |
| Log Status | OK |
| Alert Severity | Medium |
| MITRE ATT&CK Technique | T1595 — Active Scanning |
| MITRE ATT&CK Tactic | Reconnaissance |
| Tactic ID | TA0043 |

## 3. Implemented SPL Query

```spl
index=main sourcetype="aws:cloudwatchlogs" source="*/aws/vpc/soc-flow-logs:*"
| rex field=_raw "(?<src_ip>\d+\.\d+\.\d+\.\d+)\s+(?<dest_ip>\d+\.\d+\.\d+\.\d+)\s+(?<src_port>\d+)\s+(?<dest_port>\d+)\s+(?<protocol>\d+)\s+(?<packets>\d+)\s+(?<bytes>\d+)\s+\d+\s+\d+\s+(?<action>ACCEPT|REJECT)\s+(?<log_status>\w+)"
| search dest_port=3389 protocol=6 action=REJECT log_status=OK
| table _time src_ip dest_ip src_port dest_port protocol packets bytes action
```

## 4. Extracted Network Fields

| Field | Description |
|---|---|
| src_ip | Source IPv4 address |
| dest_ip | Destination IPv4 address |
| src_port | Source network port |
| dest_port | Destination network port |
| protocol | IP protocol number |
| packets | Number of packets recorded in the flow |
| bytes | Number of bytes recorded in the flow |
| action | ACCEPT or REJECT |
| log_status | Flow log recording status |
| _time | Splunk event timestamp |

## 5. Detection Conditions

| Condition | Required Value |
|---|---|
| Destination Port | 3389 |
| Protocol | 6 (TCP) |
| Traffic Action | REJECT |
| Log Status | OK |

All four conditions must match for a network flow record to appear in the detection results.

## 6. Detection Logic

| SPL Command | Purpose |
|---|---|
| index, sourcetype, source | Selects AWS VPC Flow Logs |
| rex field=_raw | Extracts network fields using a regular expression |
| search dest_port=3389 | Identifies traffic targeting the RDP port |
| protocol=6 | Filters TCP network traffic |
| action=REJECT | Identifies rejected network traffic |
| log_status=OK | Selects successfully recorded flow log entries |
| table | Displays relevant network investigation fields |

## 7. Detection Workflow

1. Network traffic targets an AWS network interface.
2. VPC Flow Logs record network traffic metadata.
3. Flow log records are delivered to CloudWatch Logs.
4. The Splunk Add-on for AWS collects the records.
5. Splunk extracts network fields using regular expressions.
6. Rejected TCP traffic targeting port 3389 is identified.
7. A Medium-severity scheduled alert is triggered when matching results exist.
8. The SOC analyst investigates the suspicious network activity.

## 8. Alert Configuration

| Parameter | Configuration |
|---|---|
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Execution Frequency | Every 5 minutes |
| Search Time Range | Last 60 minutes |
| Trigger Condition | Number of results greater than 0 |
| Trigger Mode | Once |
| Throttling | Enabled |
| Suppression Duration | 15 minutes |
| Alert Expiration | 24 hours |
| Severity | Medium |
| Alert Action | Add to Triggered Alerts |

## 9. Practical Validation

The detection was validated using AWS VPC Flow Logs collected within the authorized lab environment.

During historical detection validation, Splunk returned 12 matching rejected TCP flow records targeting destination port 3389.

The scheduled alert was successfully triggered and verified through the Splunk Triggered Alerts interface.

## 10. Incident Investigation

The SOC investigation included:

- Identifying suspicious source IP addresses.
- Reviewing destination IP addresses and ports.
- Verifying the TCP protocol.
- Reviewing packet and byte counts.
- Confirming the REJECT traffic action.
- Performing source IP reputation analysis using AbuseIPDB.
- Reviewing AWS Security Group configurations.
- Documenting investigation findings in Jira.

## 11. Investigation Outcome

| Parameter | Result |
|---|---|
| Detected Activity | Rejected RDP Network Traffic |
| Destination Port | 3389 |
| Network Protocol | TCP |
| Traffic Action | REJECT |
| Historical Matching Flow Records | 12 |
| Alert Severity | Medium |
| Potential Threat | Network Reconnaissance |
| Successful RDP Authentication | Not Established |
| Alert Validation | Successful |

The detection successfully identified rejected network traffic targeting the RDP port.

The matching records indicate rejected network flows but do not independently establish malicious scanning, successful authentication, or system compromise.

## 12. Detection Limitations

- Legitimate connection attempts may trigger the detection.
- The query does not require multiple attempts from the same source IP.
- The query does not aggregate traffic by source IP or apply a scanning threshold.
- Rejected network traffic does not independently confirm malicious activity.
- The query does not monitor accepted RDP traffic.
- RDP traffic using non-standard ports may not be detected.
- The regular expression supports IPv4 addresses but not IPv6 addresses.
- Changes to the VPC Flow Log format may affect field extraction.
- Flow records represent aggregated network traffic and do not necessarily represent individual connection attempts.
- VPC Flow Logs do not contain RDP authentication results.
- Windows Security Event Logs are required for additional authentication investigation.

## 13. Security Recommendations

- Restrict RDP access to trusted source IP addresses.
- Avoid unrestricted public RDP exposure.
- Regularly review Security Group and Network ACL configurations.
- Investigate suspicious source IP addresses.
- Correlate VPC Flow Logs with Windows authentication logs.
- Monitor both accepted and rejected RDP traffic.
- Consider threshold-based detection for repeated connection attempts.
- Consider AWS Systems Manager Session Manager where appropriate.

## 14. MITRE ATT&CK Reference

- Technique ID: T1595
- Technique Name: Active Scanning
- Tactic: Reconnaissance
- Tactic ID: TA0043
- Reference: https://attack.mitre.org/techniques/T1595/

This mapping represents potential reconnaissance behavior. A rejected RDP flow record alone does not confirm active scanning.

## 15. Validation Status

Implemented, tested, and validated within an authorized AWS security lab environment.