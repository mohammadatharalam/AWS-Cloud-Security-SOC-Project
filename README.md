# AWS Cloud Security Monitoring & Incident Investigation

## 1. Project Overview

This project demonstrates a hands-on cloud security monitoring and incident investigation environment designed around SOC Analyst Level 1 responsibilities.

The project integrates AWS security logging, automated security alerting, Splunk SIEM, threat intelligence, MITRE ATT&CK mapping, and Jira-based incident management to detect, investigate, and document potential security threats within an authorized AWS lab environment.

### Project Highlights

| Deliverable | Result |
|---|---|
| Scheduled Splunk security alerts | 5 validated |
| Dashboard visualizations | 13 |
| MITRE ATT&CK technique mappings | 5 |
| Jira incident investigations | 6 documented and closed |

## 2. Project Objectives

- Monitor AWS API activities and authentication events.
- Detect unauthorized IAM operations and potential privilege escalation.
- Analyze suspicious network traffic using VPC Flow Logs.
- Identify potentially exposed cloud resources.
- Integrate AWS security logs with Splunk Enterprise.
- Develop security detection rules, scheduled alerts, and dashboards.
- Investigate suspicious activities using threat intelligence platforms.
- Map security detections to the MITRE ATT&CK framework.
- Document and manage security incidents using Jira.
- Monitor AWS resource usage and operational costs.

## 3. Project Architecture

The project follows a centralized security monitoring architecture:

- AWS CloudTrail → Amazon S3 for log storage.
- AWS CloudTrail → Amazon CloudWatch Logs.
- EC2 Network Interface → VPC Flow Logs → CloudWatch Logs.
- CloudWatch Metric Filters → CloudWatch Alarms → Amazon SNS → Email Notifications.
- CloudWatch Logs → Splunk Add-on for AWS → Splunk Enterprise.
- Splunk Detection Rules → Security Alerts → SOC Investigation.
- SOC investigation → IP reputation checks and MITRE ATT&CK mapping → Jira incident documentation.

[Architecture documentation](01-Architecture/)

![AWS Cloud Security SOC Architecture](01-Architecture/AWS_Cloud_Security_SOC_Architecture.png)

## 4. Tools and Technologies

| Tool / Technology | Purpose |
|---|---|
| AWS CloudTrail | API activity and authentication monitoring |
| Amazon CloudWatch | Log collection, metric filters, and security alarms |
| Amazon SNS | Automated email security notifications |
| Amazon S3 | CloudTrail log storage and retrieval |
| Amazon EC2 | Controlled cloud security lab environment |
| Amazon VPC | Cloud network infrastructure |
| VPC Flow Logs | Network traffic monitoring and analysis |
| AWS IAM | Identity and access management |
| AWS Security Groups | Network access control |
| Amazon EBS | EC2 storage resources |
| Splunk Enterprise | SIEM monitoring, detection, and investigation |
| Splunk Add-on for AWS | AWS log ingestion |
| Splunk SPL | Security log analysis and detection queries |
| AbuseIPDB | IP reputation and threat intelligence analysis |
| MITRE ATT&CK | Security detection technique mapping |
| Jira Cloud | Incident tracking and documentation |
| AWS Cost Explorer | Cloud cost monitoring |

## 5. AWS Security Monitoring Implementation

### AWS CloudTrail

- Configured a multi-region CloudTrail trail.
- Integrated CloudTrail with CloudWatch Logs.
- Verified CloudTrail log storage in Amazon S3.
- Monitored IAM operations, authentication events, and security group modifications.
- Investigated successful and denied AWS API activities.

### Amazon CloudWatch and SNS

- Configured security log groups and metric filters.
- Implemented unauthorized IAM CreateUser activity detection.
- Implemented suspicious RDP traffic monitoring.
- Configured CloudWatch security alarms.
- Integrated Amazon SNS for automated email notifications.
- Validated security alert delivery during controlled testing.

### VPC Flow Logs

- Configured network interface-level VPC Flow Logs.
- Collected ACCEPT and REJECT network traffic records.
- Analyzed source IP addresses, destination ports, and traffic actions.
- Investigated suspicious RDP traffic.
- Performed IP reputation analysis using AbuseIPDB.

### Amazon S3

- Verified the existing CloudTrail log storage bucket.
- Verified region-wise CloudTrail log directories.
- Confirmed compressed JSON log files were stored successfully.
- Downloaded and extracted a sample CloudTrail log file.

### AWS IAM and Security Groups

- Performed authorized IAM permission and policy modification tests.
- Generated controlled failed authentication events.
- Tested unauthorized IAM API operations.
- Investigated temporary public SSH exposure.
- Removed the public SSH rule after authorized security testing.

## 6. Splunk SIEM Integration

- Configured Splunk Enterprise as the centralized SIEM platform.
- Installed and configured the Splunk Add-on for AWS.
- Integrated AWS CloudTrail and VPC Flow Logs through CloudWatch Logs.
- Verified AWS log ingestion and security field extraction.
- Developed SPL queries for security monitoring and investigation.
- Configured and validated five scheduled security alerts.

## 7. Security Detection Rules

| Detection | Data Source | Alert Severity |
|---|---|---|
| AWS Console Brute Force | CloudTrail | High |
| IAM Privilege Escalation | CloudTrail | High |
| Public SSH Exposure | CloudTrail | High |
| Suspicious RDP Traffic | VPC Flow Logs | Medium |
| Unauthorized API Activity | CloudTrail | Medium |

All five Splunk alerts were validated using available lab security events and historical log searches.

Alert severity represents the configured detection priority and does not necessarily represent the final incident severity.

### Detection Scope and Limitations

- The brute-force alert identifies at least five failed console logins within a fixed 10-minute interval; the dashboard counts individual failed logins.
- IAM policy changes and denied API calls require context before they can be classified as malicious. Dashboard IAM coverage is narrower than the scheduled alert.
- Rejected RDP flow records indicate blocked traffic, not successful access or confirmed scanning.
- Public SSH detection identifies successful IPv4 ingress rule creation, not continuous exposure or successful SSH access.
- Historical alert validation demonstrates triggering on available lab events, not measured detection accuracy.
- S3 was used for CloudTrail log storage; GuardDuty and S3 data-event monitoring were not implemented.

[Detection rules](03-Detection-Rules/) | [Alert validation](04-Security-Alerts/)

## 8. MITRE ATT&CK Mapping

| Detection | Technique ID | Technique |
|---|---|---|
| Brute Force | T1110 | Brute Force |
| IAM Privilege Escalation | T1098.003 | Additional Cloud Roles |
| Public SSH Exposure | T1686.001 | Cloud Firewall |
| Suspicious RDP Traffic | T1595 | Active Scanning |
| Unauthorized API Activity | T1526 | Cloud Service Discovery |

MITRE ATT&CK technique references were incorporated into Splunk alert descriptions.

These mappings represent potential adversary behaviors. Individual detection results require further investigation before confirming malicious activity. Cloud Service Discovery applies specifically to relevant discovery-related API operations.

## 9. Security Dashboard

Developed a centralized Splunk security monitoring dashboard with 13 visualizations: six single-value panels, five hourly trend charts, and two bar charts.

### Single-value panels

- Total CloudTrail Events
- Unauthorized API Activity
- Failed Login Attempts
- IAM Privilege Escalation
- Suspicious RDP Traffic
- Public SSH Exposure

### Trend and breakdown panels

- Unauthorized API Activity Over Time
- Failed Login Attempts Over Time
- IAM Privilege Escalation Activity Over Time
- Suspicious RDP Traffic Over Time
- Public SSH Exposure Activity Over Time
- Top Unauthorized API Operations
- Top Source IPs of Unauthorized API Activity

[Dashboard source and Splunk documentation](07-Splunk/)

The dashboard provides centralized visibility into AWS authentication, identity, API, and network security events.

## 10. Incident Investigation and Response

Performed SOC-style incident investigations involving:

- Security alert triage.
- CloudTrail and VPC Flow Logs analysis.
- Source IP reputation checks.
- Authentication event correlation.
- IAM permission change investigation.
- Security group modification analysis.
- Incident severity assessment.
- Incident classification.
- Response recommendations.
- Jira incident documentation and closure.

### Completed Jira Investigations

| Jira issue | Investigation |
|---|---|
| AWSIR-1 | AWS Console Failed Login Attempts |
| AWSIR-2 | Unauthorized API Activity |
| AWSIR-3 | IAM Privilege Escalation |
| AWSIR-4 | Suspicious RDP Traffic |
| AWSIR-5 | Public SSH Exposure |
| AWSIR-6 | EC2 Lifecycle and Network Traffic Analysis |

[Investigation reports](05-Incident-Investigation/)

### Sample Investigation Outcome

| Parameter | Result |
|---|---|
| Incident | AWS Console Failed Login Attempts |
| Failed login events investigated | 6 |
| Successful login events correlated | 8 |
| Final classification | Benign True Positive — Authorized Security Testing |
| Final severity | Informational |
| Containment | Not required |
| Investigation status | Completed |

The investigated failed authentication activity was generated during authorized lab testing. No evidence of unauthorized access was identified in this investigation.

## 11. Project Repository Structure

- [01-Architecture/](01-Architecture/) — Project architecture
- [02-AWS-Configuration/](02-AWS-Configuration/) — AWS service configurations
- [03-Detection-Rules/](03-Detection-Rules/) — Splunk security detection queries
- [04-Security-Alerts/](04-Security-Alerts/) — Alert configurations and validation
- [05-Incident-Investigation/](05-Incident-Investigation/) — Security investigation reports
- [06-Evidence-Screenshots/](06-Evidence-Screenshots/) — Sanitized practical evidence
- [07-Splunk/](07-Splunk/) — SIEM integration and dashboard
- [08-Final-Documentation/](08-Final-Documentation/) — Final project documentation

## 12. Resource and Cost Management

- Verified EC2 instance states.
- Stopped Linux and Windows EC2 instances when not required.
- Reviewed allocated Elastic IP addresses.
- Reviewed EBS storage resources.
- Reviewed CloudTrail, CloudWatch, SNS, and IAM configurations.
- Monitored AWS costs using AWS Cost Explorer.

**Lab operator-reported net AWS cost at final verification: $0.00.**

Retained AWS resources may generate additional charges. The reported cost reflects the observed billing period and does not guarantee future zero-cost operation.

## 13. Security Recommendations

- Enforce least-privilege IAM permissions.
- Prefer temporary credentials over long-term access keys.
- Enforce MFA for human administrative access.
- Avoid unrestricted public SSH and RDP access.
- Regularly review security group configurations.
- Configure appropriate log retention policies.
- Continuously monitor authentication and IAM activities.
- Review unused cloud resources to minimize operational costs.

## 14. Skills Demonstrated

- Cloud Security Monitoring
- SOC Alert Triage
- SIEM Administration
- Splunk SPL
- AWS Security Log Analysis
- IAM Security Monitoring
- Network Traffic Analysis
- Threat Intelligence Analysis
- Incident Investigation and Response
- MITRE ATT&CK Mapping
- Jira Incident Management
- Cloud Resource and Cost Management

## 15. Project Outcome

Successfully implemented and validated an AWS cloud security monitoring lab integrating cloud-native security logging, automated email alerting, centralized SIEM monitoring, security detection rules, threat intelligence analysis, and incident management.

The project demonstrates practical skills relevant to SOC Analyst Level 1 and entry-level Cloud Security roles.

## Disclaimer

All security testing was performed within an authorized personal AWS lab environment for educational and professional development purposes. Detection results represent controlled lab scenarios and observed security events rather than confirmed real-world compromises.

Sensitive credentials, personal information, and raw confidential logs must not be published in this repository.