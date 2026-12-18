# AWS Cloud Security Monitoring Dashboard

## 1. Dashboard Overview

The AWS Cloud Security Monitoring Dashboard was developed using Splunk Enterprise to provide centralized visibility into AWS security events, authentication activities, IAM permission modifications, network traffic, and security group changes.

The dashboard supports SOC analysts in security monitoring, threat detection, alert triage, and incident investigation.

## 2. Dashboard Configuration

| Parameter | Configuration |
|---|---|
| Dashboard Name | AWS Cloud Security Monitoring Dashboard |
| SIEM Platform | Splunk Enterprise |
| Data Sources | AWS CloudTrail and VPC Flow Logs |
| Log Collection | Amazon CloudWatch Logs |
| Integration | Splunk Add-on for AWS |
| Search Language | Splunk Processing Language (SPL) |
| Global Time Range in Evidence | Last 7 days |
| KPI Panels | 6 |
| Analytical Charts | 7 |
| Total Panels | 13 |

## 3. Dashboard Objectives

- Centralize AWS security monitoring.
- Identify unauthorized API activities.
- Monitor failed AWS Console authentication attempts.
- Detect sensitive IAM permission modifications.
- Identify rejected RDP network traffic.
- Monitor public SSH exposure events.
- Visualize security activity trends.
- Support SOC alert triage and incident investigation.

## 4. KPI Panels

| Panel Name | Recorded Value | Purpose |
|---|---:|---|
| Total AWS CloudTrail Events | 17,720 | Monitor overall AWS activity |
| Unauthorized API Activity | 188 | Identify denied AWS API operations |
| Failed Login Attempts | 6 | Monitor AWS Console authentication failures |
| IAM Privilege Escalation Activity | 3 | Identify sensitive IAM policy modifications |
| Suspicious RDP Traffic | 12 | Monitor rejected TCP port 3389 traffic |
| Public SSH Exposure | 1 | Identify public SSH permission changes |

These values represent the historical dashboard snapshot for the selected seven-day time range. They do not represent confirmed malicious incidents.

## 5. Analytical Charts

### 5.1 Unauthorized API Activity Over Time

- Visualization: Line chart
- Displays hourly trends of denied AWS API operations.
- Helps identify unusual activity spikes and potential permission probing.

### 5.2 Top Unauthorized API Operations

- Visualization: Horizontal bar chart
- Displays the top ten API operations associated with unauthorized activity.
- Helps identify frequently denied AWS API requests.

### 5.3 Top Source IPs of Unauthorized API Activity

- Visualization: Horizontal bar chart
- Displays source IP addresses associated with unauthorized API activity.
- Supports source identification and IP reputation investigation.

### 5.4 Failed Login Attempts Over Time

- Visualization: Line chart
- Displays hourly AWS Console authentication failure trends.
- Supports investigation of potential brute-force activity.

### 5.5 IAM Privilege Escalation Activity Over Time

- Visualization: Line chart
- Displays trends of sensitive IAM policy modification events.
- Supports investigation of potential privilege escalation and persistence.

### 5.6 Suspicious RDP Traffic Over Time

- Visualization: Line chart
- Displays hourly rejected TCP port 3389 flow records.
- Supports investigation of suspicious network traffic and potential reconnaissance.

### 5.7 Public SSH Exposure Activity Over Time

- Visualization: Line chart
- Displays successful security group modifications allowing public IPv4 access to TCP port 22.
- Supports investigation of potentially insecure firewall configuration changes.

## 6. Dashboard Data Flow

```text
AWS CloudTrail       AWS VPC Flow Logs
      |                     |
      +----------+----------+
                 |
       Amazon CloudWatch Logs
                 |
       Splunk Add-on for AWS
                 |
         Splunk Enterprise
                 |
        SPL Search Queries
                 |
      Security Monitoring Dashboard
                 |
         SOC Investigation
                 |
          Jira Documentation
```

## 7. Associated Detection Rules

| Detection Rule | Alert Severity | MITRE ATT&CK |
|---|---|---|
| Brute Force Detection | High | T1110 |
| IAM Privilege Escalation | High | T1098.003 |
| Public SSH Exposure | High | T1686.001 |
| Suspicious RDP Traffic | Medium | T1595 |
| Unauthorized API Activity | Medium | T1526 |

MITRE ATT&CK mappings represent potential adversary behaviors and require investigation context before confirming malicious activity.

The implemented detection queries are documented in the [Detection Rules](../03-Detection-Rules/) directory.

## 8. SOC Analyst Investigation Workflow

1. Review security dashboard metrics.
2. Identify unusual security activity or event spikes.
3. Review corresponding Splunk alerts.
4. Investigate relevant CloudTrail or VPC Flow Log records.
5. Identify affected AWS identities and resources.
6. Perform IP reputation analysis where applicable.
7. Correlate relevant security events.
8. Determine whether the activity was authorized.
9. Classify the incident.
10. Document findings and response actions in Jira.

## 9. Dashboard Validation

The dashboard was validated using historical AWS security events and authorized lab activities.

Validation included:

- AWS CloudTrail log ingestion.
- VPC Flow Logs ingestion.
- Security event field extraction.
- SPL-based event filtering and aggregation.
- KPI visualization.
- Time-series visualization.
- API operation analysis.
- Source IP analysis.
- Global time-range filtering.
- Correlation with implemented security detection use cases.

## 10. Dashboard Limitations

- Dashboard values depend on the selected time range.
- Log delivery and ingestion delays may affect monitoring visibility.
- Matching security events do not independently confirm malicious activity.
- Failed login counts are not equivalent to confirmed brute-force attacks.
- IAM policy modifications do not independently prove privilege escalation.
- Rejected RDP flow records do not establish successful authentication or confirmed scanning.
- Public SSH modification events do not independently establish current internet reachability.
- Dashboard metrics and scheduled alert results may differ because of search windows and detection thresholds.

## 11. Dashboard Evidence

The exported dashboard provides visual evidence of the implemented monitoring environment, including all six KPI panels and seven analytical charts.

[View AWS Cloud Security Monitoring Dashboard (PDF)](./AWS_SOC_Security_Dashboard.pdf)
### Dashboard Source Configuration

The complete Splunk Dashboard Studio JSON configuration is available below.

[View Dashboard Source JSON](./Dashboard-Source.json)

The configuration includes:

- 13 dashboard visualizations.
- 13 SPL search data sources.
- Global time-range configuration.
- Dashboard layout and positioning.
- KPI and analytical chart configurations.
- Visualization styling and color settings.

The dashboard can be recreated in a compatible Splunk Dashboard Studio environment with the required AWS log sources and index configuration.

## 12. Security and Privacy Considerations

Sensitive AWS identifiers, credentials, personal information, and source IP addresses must be reviewed and sanitized before public repository publication.

All security testing was conducted within an authorized lab environment.

## 13. Project Outcome

Successfully developed a centralized AWS security monitoring dashboard containing 13 visualization panels.

The dashboard demonstrated practical capabilities in:

- Cloud security monitoring.
- Splunk SIEM administration.
- SPL-based security analytics.
- Authentication monitoring.
- IAM security monitoring.
- Network traffic analysis.
- Security event visualization.
- SOC alert triage.
- Incident investigation.

## 14. Implementation Status

Dashboard implementation, practical validation, and PDF evidence collection completed.