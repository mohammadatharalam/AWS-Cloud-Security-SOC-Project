# AWS Cloud Security Monitoring — Security Alert Validation Summary

## 1. Executive Summary

As part of the AWS Cloud Security Monitoring and Incident Investigation project, five scheduled security alerts were implemented and validated using Splunk Enterprise.

The security monitoring solution integrates AWS CloudTrail and AWS VPC Flow Logs with Amazon CloudWatch Logs and Splunk Enterprise to identify potentially suspicious authentication activity, IAM permission modifications, network security misconfigurations, rejected RDP traffic, and denied AWS API operations.

All five security alerts were successfully triggered during historical event validation. Associated security incidents were investigated and documented using Jira Cloud.

---

## 2. Security Monitoring Tools

| Tool | Purpose |
|---|---|
| AWS CloudTrail | AWS API and authentication activity monitoring |
| AWS VPC Flow Logs | Network traffic monitoring |
| Amazon CloudWatch Logs | Centralized AWS log collection |
| Amazon CloudWatch Alarms | AWS-native security alerting |
| Amazon SNS | AWS-native email alert notifications |
| Splunk Enterprise | SIEM monitoring, detection engineering, and alerting |
| Splunk Add-on for AWS | AWS security log ingestion |
| AbuseIPDB | IP reputation and threat intelligence analysis |
| Jira Cloud | Security incident tracking and documentation |
| MITRE ATT&CK | Threat behavior classification and detection mapping |

---

## 3. Security Monitoring Workflow

```text
AWS CloudTrail          AWS VPC Flow Logs
       |                        |
       +-----------+------------+
                   |
        Amazon CloudWatch Logs
                   |
         Splunk Add-on for AWS
                   |
           Splunk Enterprise
                   |
          SPL Detection Rules
                   |
       Scheduled Security Alerts
                   |
          SOC Analyst Triage
                   |
       Threat Intelligence Analysis
            (Where Applicable)
                   |
          Incident Investigation
                   |
             Jira Cloud
                   |
           Incident Closure
```

AWS-native CloudWatch alarms and Amazon SNS email notifications operate as a separate alerting mechanism alongside the Splunk SIEM monitoring workflow.

---

## 4. Implemented Security Alerts

| No. | Security Alert | Detection Source | Severity | Status |
|---|---|---|---|---|
| 01 | Potential Brute Force Attack | CloudTrail | High | Validated |
| 02 | IAM Privilege Escalation | CloudTrail | High | Validated |
| 03 | Public SSH Exposure | CloudTrail | High | Validated |
| 04 | Suspicious RDP Traffic | VPC Flow Logs | Medium | Validated |
| 05 | Unauthorized API Activity | CloudTrail | Medium | Validated |

### Alert Severity Distribution

| Severity | Total Alerts | Percentage |
|---|---:|---:|
| Critical | 0 | 0% |
| High | 3 | 60% |
| Medium | 2 | 40% |
| Low | 0 | 0% |
| Informational | 0 | 0% |
| Total | 5 | 100% |

The severity distribution represents configured detection severity rather than the final severity assigned during incident investigation.

---

## 5. Detection Coverage

| Security Alert | Detection Condition |
|---|---|
| Brute Force | Five or more failed AWS Console login events from the same source IP within a fixed 10-minute interval |
| IAM Privilege Escalation | Successful security-sensitive IAM policy and permission modification operations |
| Public SSH Exposure | Successful inbound Security Group rule creation allowing TCP port 22 from 0.0.0.0/0 |
| Suspicious RDP Traffic | Rejected IPv4 TCP traffic targeting destination port 3389 |
| Unauthorized API Activity | AWS API events containing AccessDenied or UnauthorizedOperation error codes |

---

## 6. Scheduled Alert Configuration Summary

| Security Alert | Search Time Range | Trigger Mode | Throttling | Severity |
|---|---|---|---|---|
| Brute Force | Refer to configuration evidence | Digest | Refer to configuration evidence | High |
| IAM Privilege Escalation | Last 2 Hours | Per Result | Refer to configuration evidence | High |
| Public SSH Exposure | Last 60 Minutes | Per Result | 60 Minutes by eventID | High |
| Suspicious RDP Traffic | Last 60 Minutes | Once | 15 Minutes | Medium |
| Unauthorized API Activity | Last 30 Minutes | Per Result | 60 Minutes by eventID | Medium |

### Verified Cron Schedules

| Security Alert | Cron Expression | Execution Frequency |
|---|---|---|
| Public SSH Exposure | */5 * * * * | Every 5 Minutes |
| Suspicious RDP Traffic | */5 * * * * | Every 5 Minutes |
| Unauthorized API Activity | */5 * * * * | Every 5 Minutes |

Exact configuration values that were not independently confirmed are not reproduced in this summary.

---

## 7. Security Alert Validation Methodology

The following validation methodology was applied to the implemented Splunk security alerts:

1. Review the SPL detection query.
2. Verify AWS security log ingestion.
3. Execute the detection query against historical security events.
4. Review extracted event fields and matching detection results.
5. Verify scheduled alert configuration.
6. Review alert trigger conditions and configured actions.
7. Review alert throttling settings where applicable.
8. Temporarily expand the search time range for historical validation where required.
9. Verify scheduled search execution using Splunk scheduler logs.
10. Confirm alert generation in Splunk Triggered Alerts.
11. Restore the original monitoring configuration.
12. Capture supporting screenshots and document validation results.

Historical validation confirms that matching stored events can trigger the configured alerts. It does not establish a measured production detection latency or guarantee detection of every future event.

---

## 8. Final Alert Execution Results

**Validation Date:** December 16, 2026

**Time Zone:** Indian Standard Time (IST)

| No. | Alert Name | Trigger Time | Severity | Trigger Mode | Result |
|---|---|---|---|---|---|
| 01 | SOC-Brute-Force-Detection-Alert | 01:45:10 | High | Digest | Passed |
| 02 | SOC-IAM-Privilege-Escalation-Alert | 02:05:06 | High | Per Result | Passed |
| 03 | SOC-Public-SSH-Exposure-Alert | 02:25:14 | High | Per Result | Passed |
| 04 | SOC-Suspicious-RDP-Alert | 02:40:05 | Medium | Digest | Passed |
| 05 | SOC-Unauthorized-API-Activity-Alert | 02:55:09 | Medium | Per Result | Passed |

### Validation Statistics

| Validation Metric | Result |
|---|---|
| Total Security Alerts Implemented | 5 |
| Total Security Alerts Validated | 5 |
| Successfully Triggered Alert Rules | 5 |
| Failed Alert Rule Validations | 0 |
| Pending Alert Rule Validations | 0 |
| Alert Rule Validation Completion Rate | 100% |

The 100% completion rate represents successful validation of the five implemented alert rules. It does not represent detection accuracy, threat coverage, or a measured true-positive rate.

---

## 9. MITRE ATT&CK Detection Mapping

| Security Alert | Technique ID | Technique Name | Tactic |
|---|---|---|---|
| Brute Force | T1110 | Brute Force | Credential Access |
| IAM Privilege Escalation | T1098.003 | Additional Cloud Roles | Persistence, Privilege Escalation |
| Public SSH Exposure | T1686.001 | Cloud Firewall | Defense Impairment |
| Suspicious RDP Traffic | T1595 | Active Scanning | Reconnaissance |
| Unauthorized API Activity | T1526 | Cloud Service Discovery | Discovery |

### MITRE ATT&CK Integration Results

| Parameter | Result |
|---|---|
| Security Alerts Mapped | 5 |
| Unique Techniques and Sub-Techniques | 5 |
| Unique ATT&CK Tactics | 6 |
| Splunk Alert Description Integration | Completed |
| MITRE ATT&CK Documentation | Completed |

The ATT&CK mappings describe potential adversary behaviors associated with the monitored activity. They do not independently establish confirmed adversary execution.

---

## 10. Associated Incident Investigations

| Incident ID | Jira Ticket | Incident Category | Status |
|---|---|---|---|
| SOC-AWS-001 | AWSIR-1 | Failed AWS Console Authentication | Done |
| SOC-AWS-002 | AWSIR-2 | Unauthorized API Activity | Done |
| SOC-AWS-003 | AWSIR-3 | Potential IAM Privilege Escalation | Done |
| SOC-AWS-004 | AWSIR-4 | Suspicious RDP Traffic | Done |
| SOC-AWS-005 | AWSIR-5 | Public SSH Exposure | Done |
| SOC-AWS-006 | AWSIR-6 | EC2 Lifecycle and Network Traffic Investigation | Done |

Five incident categories were associated with the implemented security alerts. An additional EC2 lifecycle and network traffic investigation was conducted as part of the broader SOC monitoring project.

---

## 11. Incident Investigation Findings

| Incident Category | Investigation Findings |
|---|---|
| Brute Force | Six failed login events investigated and eight successful login events correlated. Authorized laboratory testing confirmed. |
| Unauthorized API Activity | 188 denied API events investigated, including IAM permission restrictions and SCP explicit denials. Two events remained without a confirmed denial category. |
| IAM Privilege Escalation | Three successful IAM policy modification events investigated and confirmed as authorized laboratory activities. |
| Suspicious RDP Traffic | Twelve rejected RDP flow records associated with eleven unique source IP addresses investigated. No accepted RDP traffic identified within the reviewed logs. |
| Public SSH Exposure | Temporary unrestricted public IPv4 SSH rule identified and subsequently removed following authorized laboratory testing. |
| EC2 Lifecycle and Network Traffic | Authorized EC2 start and stop operations reviewed alongside supporting network traffic and threat intelligence analysis. |

The investigation findings are limited to the reviewed laboratory datasets and available security evidence.

---

## 12. Individual Security Alert Documentation

| No. | Documentation | Status |
|---|---|---|
| 01 | [Brute Force Alert](01-Brute-Force-Alert.md) | Completed |
| 02 | [IAM Privilege Escalation Alert](02-IAM-Privilege-Escalation-Alert.md) | Completed |
| 03 | [Public SSH Exposure Alert](03-Public-SSH-Exposure-Alert.md) | Completed |
| 04 | [Suspicious RDP Traffic Alert](04-Suspicious-RDP-Alert.md) | Completed |
| 05 | [Unauthorized API Activity Alert](05-Unauthorized-API-Alert.md) | Completed |
| 06 | Overall Alert Validation Summary | Completed |

Each individual security alert report contains detection logic, alert configuration, validation results, MITRE ATT&CK mapping, associated incident investigation findings, supporting evidence, limitations, and security recommendations.

---

## 13. Consolidated Supporting Evidence

| Evidence | Purpose |
|---|---|
| [All Five Security Alerts Enabled](../06-Evidence-Screenshots/07-Security-Alerts/All_5_SOC_Security_Alerts_Enabled.png) | Enabled security alert verification |
| [All Detection Alerts Verification](../06-Evidence-Screenshots/07-Security-Alerts/Splunk_All_Detection_Alerts_Verification.png) | Consolidated detection alert verification |
| [All Triggered Alerts Validation](../06-Evidence-Screenshots/07-Security-Alerts/AWS_SOC_All_Triggered_Alerts_Validation.png) | Final alert execution verification |
| [Brute Force Alert Validation](../06-Evidence-Screenshots/07-Security-Alerts/Splunk_Brute_Force_Alert_Triggered_Verification.png) | Authentication alert execution |
| [IAM Privilege Escalation Validation](../06-Evidence-Screenshots/07-Security-Alerts/IAM_Privilege_Escalation_Triggered_Alert.png) | IAM security alert execution |
| [Public SSH Exposure Validation](../06-Evidence-Screenshots/07-Security-Alerts/Public_SSH_Exposure_Triggered_Alert2.png) | Network exposure alert execution |
| [Suspicious RDP Alert Validation](../06-Evidence-Screenshots/07-Security-Alerts/Suspicious_RDP_Triggered_Alert_Verification.png) | Suspicious network traffic alert execution |
| [Unauthorized API Alert Validation](../06-Evidence-Screenshots/07-Security-Alerts/Unauthorized_API_Triggered_Alert_Verification.png) | Denied API activity alert execution |

### All Five Security Alerts Enabled

![All Five SOC Security Alerts Enabled](../06-Evidence-Screenshots/07-Security-Alerts/All_5_SOC_Security_Alerts_Enabled.png)

### Final Triggered Alerts Validation

![AWS SOC All Triggered Alerts Validation](../06-Evidence-Screenshots/07-Security-Alerts/AWS_SOC_All_Triggered_Alerts_Validation.png)

---

## 14. Overall Detection Limitations

- The monitoring solution depends on AWS log collection and successful Splunk ingestion.
- Scheduled alerts may introduce detection delays.
- Historical alert validation does not measure production detection latency.
- Legitimate administrative activities may generate security alerts.
- The implemented detection rules cover selected security events rather than every possible AWS attack technique.
- Network flow records do not independently establish successful authentication or system compromise.
- MITRE ATT&CK mappings indicate potential adversary behaviors rather than confirmed attacks.
- Additional identity, endpoint, network, and threat intelligence context may be required.
- Detection thresholds and suppression settings require periodic review and tuning.
- IPv6 network detection coverage was not implemented.
- Continuous production monitoring availability was not independently measured.

---

## 15. Future Security Enhancements

The following enhancements are recommended for future project expansion:

- Integrate Amazon GuardDuty security findings.
- Implement AWS Security Hub integration.
- Extend detection coverage to IPv6 network activity.
- Implement dedicated Amazon S3 data event monitoring.
- Expand IAM privilege escalation detection coverage.
- Develop additional successful unauthorized activity correlation rules.
- Implement automated incident enrichment and ticket creation.
- Introduce risk-based alerting and identity activity baselining.
- Integrate endpoint authentication and security logs.
- Measure alert detection latency and false-positive rates.
- Implement automated response workflows with appropriate approval controls.

These enhancements are proposed future improvements and are not represented as completed implementations in the current project.

---

## 16. Final Security Alert Completion Status

| Project Component | Completion Status |
|---|---|
| AWS Security Log Collection | Completed |
| AWS and Splunk SIEM Integration | Completed |
| SPL Detection Engineering | Completed |
| Five Scheduled Security Alerts | Completed |
| Security Alert Execution Validation | Completed |
| Security Dashboard Implementation | Completed |
| MITRE ATT&CK Mapping | Completed |
| MITRE ATT&CK Alert Integration | Completed |
| Threat Intelligence Investigation | Completed |
| Six Jira Incident Investigations | Completed |
| Security Alert Evidence Collection | Completed |
| Security Alert Documentation | Completed |

---

## 17. Final Conclusion

The AWS Cloud Security Monitoring and Incident Investigation project successfully demonstrated the implementation of a cloud-focused SOC monitoring solution using AWS security logs and Splunk Enterprise.

All five implemented security alert rules were successfully validated through historical security event analysis and scheduled alert execution verification.

The project incorporated authentication monitoring, IAM security analysis, cloud network security monitoring, unauthorized API activity detection, threat intelligence enrichment, MITRE ATT&CK mapping, security dashboard visualization, and structured incident investigation using Jira Cloud.

The implementation demonstrates practical foundational skills relevant to SOC Analyst Level 1 and entry-level Cloud Security Analyst responsibilities.

**Total Security Alerts Implemented: 5**

**Total Security Alerts Successfully Validated: 5**

**Alert Rule Validation Completion Rate: 100%**

**Total Jira Incident Investigations Completed: 6**

**Security Alert Implementation Status: Completed.**

**Security Alert Validation Status: Completed.**

**Security Alert Documentation Status: Completed.**