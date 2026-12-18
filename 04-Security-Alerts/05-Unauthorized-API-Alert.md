# Security Alert Report — AWS Unauthorized API Activity

## 1. Alert Overview

| Parameter | Details |
|---|---|
| Alert Name | SOC-Unauthorized-API-Activity-Alert |
| Alert Category | Cloud API and Access Security Monitoring |
| Detection Type | Unauthorized API Activity |
| Severity | Medium |
| Monitoring Platform | Splunk Enterprise |
| Detection Source | AWS CloudTrail |
| Log Collection Source | Amazon CloudWatch Logs |
| Alert Type | Scheduled Alert |
| MITRE ATT&CK Technique | T1526 — Cloud Service Discovery |
| MITRE ATT&CK Tactic | Discovery |
| Validation Status | Successfully Validated |

---

## 2. Alert Objective

The objective of this security alert is to identify denied AWS API operations that may indicate unauthorized resource access attempts, insufficient IAM permissions, suspicious cloud service enumeration, or potential violations of organizational security policies.

The detection supports SOC analysts in monitoring AWS API activity, investigating permission-related security events, identifying affected IAM identities, and reviewing potential unauthorized cloud resource access attempts.

---

## 3. Detection Data Source

| Parameter | Configuration |
|---|---|
| Splunk Index | main |
| Source Type | aws:cloudwatchlogs |
| CloudWatch Log Group | /aws/cloudtrail/soc-security-logs |
| Detection Field | errorCode |
| Error Pattern 1 | AccessDenied |
| Error Pattern 2 | UnauthorizedOperation |
| Identity Field | userIdentity.arn |
| Source IP Field | sourceIPAddress |
| Deduplication Field | eventID |

---

## 4. Security Risk Analysis

| Risk | Description |
|---|---|
| Unauthorized API Activity | Attempts to execute restricted AWS operations |
| Cloud Service Discovery | Potential enumeration of cloud services and resources |
| IAM Permission Violations | Operations exceeding assigned identity permissions |
| Policy Violations | Requests restricted by organizational security policies |
| Privilege Escalation Attempts | Potential attempts to perform privileged operations |
| Suspicious Administrative Activity | Unexpected API requests associated with cloud identities |

Denied API operations do not independently confirm malicious activity. Legitimate administrative operations, insufficient permissions, automated services, and organizational restrictions may also generate matching events.

---

## 5. Detection Logic

The implemented Splunk detection performs the following operations:

- Retrieves AWS CloudTrail events from Amazon CloudWatch Logs.
- Extracts structured JSON event fields using spath.
- Normalizes multivalue errorCode fields.
- Identifies error codes containing AccessDenied or UnauthorizedOperation.
- Normalizes CloudTrail event IDs.
- Extracts AWS API operation names.
- Identifies associated AWS services.
- Extracts source IP addresses.
- Removes duplicate events using unique CloudTrail event IDs.
- Assigns Medium detection severity to matching events.
- Displays IAM identity, API operation, service, source IP address, and error information.
- Sorts detection results by event timestamp.

### Extracted Security Fields

| Field | Description |
|---|---|
| _time | Event timestamp |
| eventID | Unique CloudTrail event identifier |
| eventName | AWS API operation |
| eventSource | Associated AWS service |
| userIdentity.arn | IAM identity associated with the operation |
| sourceIPAddress | Source IP address or service identifier |
| errorCode | Recorded API error code |
| alert_type | Unauthorized API Activity |
| severity | Medium |

---

## 6. Alert Configuration

| Configuration Parameter | Details |
|---|---|
| Alert Name | SOC-Unauthorized-API-Activity-Alert |
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Execution Frequency | Every 5 Minutes |
| Search Time Range | Last 30 Minutes |
| Alert Expiration | 24 Hours |
| Trigger Condition | Number of Results Greater Than 0 |
| Trigger Mode | Per Result |
| Throttling | Enabled |
| Throttle Field | eventID |
| Suppression Duration | 60 Minutes |
| Alert Severity | Medium |
| Trigger Action | Add to Triggered Alerts |
| Scheduler Validation | Completed |
| Alert Execution Validation | Completed |

The throttling configuration reduces repeated alerts associated with the same CloudTrail event while allowing newly identified denied API operations to generate alerts.

---

## 7. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1526 |
| Technique Name | Cloud Service Discovery |
| Tactic ID | TA0007 |
| Tactic Name | Discovery |
| Mapping Type | Potential Adversary Behavior |

Adversaries may attempt to identify available cloud services, resources, configurations, and permissions to understand a target cloud environment.

Denied AWS API operations involving service enumeration, resource discovery, and configuration inspection may be associated with this technique.

The implemented detection provides broader visibility into denied API operations. Not every AccessDenied or UnauthorizedOperation event represents cloud service discovery or malicious activity.

**Official Reference:** https://attack.mitre.org/techniques/T1526/

---

## 8. Alert Validation

The scheduled Splunk security alert was validated using historical AWS CloudTrail events containing denied API operations.

Validation activities included:

- Reviewing the implemented SPL detection query.
- Verifying CloudTrail event field extraction.
- Confirming AccessDenied error filtering.
- Confirming UnauthorizedOperation error filtering.
- Verifying unique event deduplication.
- Reviewing IAM identity and source IP information.
- Verifying scheduled search execution.
- Reviewing alert throttling configuration.
- Confirming configured trigger actions.
- Verifying successful alert generation in Splunk Triggered Alerts.

| Validation Parameter | Result |
|---|---|
| Detection Query | Passed |
| CloudTrail Field Extraction | Passed |
| Access Denial Detection | Passed |
| Event Deduplication | Passed |
| Scheduled Search Execution | Passed |
| Throttling Configuration Verification | Passed |
| Alert Trigger Action | Passed |
| Triggered Alert Verification | Passed |
| Overall Validation | Successful |

---

## 9. Alert Execution Evidence

| Parameter | Details |
|---|---|
| Triggered Alert | SOC-Unauthorized-API-Activity-Alert |
| Validation Date | December 16, 2026 |
| Trigger Time | 02:55:09 IST |
| Severity | Medium |
| Trigger Mode | Per Result |
| Historical Detection Results | 190 |
| Execution Result | Successfully Triggered |

Historical event validation demonstrated that the configured Splunk detection could identify denied AWS API operations and generate corresponding security alerts.

The historical search window was temporarily expanded for validation and subsequently restored to the configured monitoring window.

The 190 historical detection results represent the validation search dataset and are separate from the 188 events reviewed during the associated incident investigation.

---

## 10. Associated Incident Investigation

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-002 |
| Jira Ticket | AWSIR-2 |
| Incident Category | Unauthorized API Activity |
| Detection Severity | Medium |
| Total Denied API Events Investigated | 188 |
| Investigation Platform | Splunk Enterprise |
| Supporting Log Source | AWS CloudTrail |
| Incident Tracking Platform | Jira Cloud |
| Jira Status | Done |

### Access Denial Classification

| Access Denial Category | Event Count |
|---|---:|
| SCP Explicit Deny | 89 |
| Missing IAM Permission | 34 |
| Other Access Denial | 63 |
| Category Pending Verification | 2 |
| Total | 188 |

### Investigation Findings

- Investigated denied AWS API operations recorded in CloudTrail.
- Reviewed affected AWS services and API operation names.
- Correlated IAM identities with associated source IP addresses.
- Investigated IAM permission restrictions.
- Reviewed Service Control Policy explicit denial events.
- Analyzed recorded API error messages.
- Differentiated permission-related errors from potentially suspicious API activity.
- Documented investigation findings in Jira.

The investigation demonstrated that AWS authorization controls restricted the reviewed denied operations.

Denied API events were not independently treated as evidence of successful unauthorized resource access or confirmed cloud compromise.

---

## 11. Supporting Evidence

| Evidence | Purpose |
|---|---|
| [SPL Detection Validation](../06-Evidence-Screenshots/06-Detection-Rules/Unauthorized_API_SPL_Detection_Validation.png) | Unauthorized API detection verification |
| [Alert Schedule Configuration](../06-Evidence-Screenshots/07-Security-Alerts/Unauthorized_API_Alert_Schedule_Configuration.png) | Scheduled alert configuration |
| [Alert Throttle Configuration](../06-Evidence-Screenshots/07-Security-Alerts/Unauthorized_API_Alert_Throttle_Configuration.png) | Duplicate alert suppression configuration |
| [Alert Trigger Actions](../06-Evidence-Screenshots/07-Security-Alerts/Unauthorized_API_Alert_Trigger_Actions.png) | Configured alert actions |
| [Scheduler Verification](../06-Evidence-Screenshots/07-Security-Alerts/Unauthorized_API_Scheduler_Verification.png) | Scheduled search execution |
| [Triggered Alert Verification](../06-Evidence-Screenshots/07-Security-Alerts/Unauthorized_API_Triggered_Alert_Verification.png) | Successful alert generation |
| [Unauthorized API Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/Unauthorized_API_Investigation.png) | Detailed incident investigation |
| [IAM Identity and IP Correlation](../06-Evidence-Screenshots/09-Incident-Investigation/Unauthorized_API_IP_Role_Correlation.png) | Identity and source IP analysis |
| [API Operations Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/Unauthorized_API_Operations_Investigation.png) | Denied API operation analysis |
| [Access Denial Reason Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/Unauthorized_API_Denial_Reason_Investigation.png) | Permission restriction analysis |
| [API Error Message Investigation](../06-Evidence-Screenshots/09-Incident-Investigation/Unauthorized_API_Error_Message_Investigation.png) | Detailed error message analysis |
| [Jira Incident Closure](../06-Evidence-Screenshots/09-Incident-Investigation/AWSIR-2_Unauthorized_API_Incident_Closed.png) | Incident closure verification |
| [MITRE ATT&CK Mapping](../06-Evidence-Screenshots/11-MITRE-ATTACK/MITRE_T1526_Cloud_Service_Discovery.png) | Threat technique reference |

### Triggered Alert Verification

![Unauthorized API Activity Alert Validation](../06-Evidence-Screenshots/07-Security-Alerts/Unauthorized_API_Triggered_Alert_Verification.png)

---

## 12. Detection Limitations

- Denied API operations do not necessarily indicate malicious activity.
- Legitimate users and AWS services may generate matching events.
- The detection focuses on error codes containing AccessDenied or UnauthorizedOperation.
- Successful unauthorized API operations are not directly identified by this detection.
- Not every detected API operation corresponds to MITRE ATT&CK technique T1526.
- Broad access denial monitoring may generate a high volume of alerts.
- Source IP information may contain AWS service identifiers rather than individual user IP addresses.
- Additional IAM policy and identity context is required for accurate incident classification.
- The detection depends on CloudTrail logging coverage and successful log ingestion.
- Additional correlation is required to distinguish administrative errors from potential adversary activity.

---

## 13. Security Recommendations

- Enforce the principle of least privilege across AWS identities.
- Regularly review IAM policies and assigned permissions.
- Monitor denied and successful security-sensitive API operations.
- Investigate unexpected API activity associated with privileged identities.
- Review Service Control Policy restrictions.
- Enforce MFA for human administrative access.
- Establish baseline AWS API activity for legitimate users and services.
- Correlate denied API requests with authentication and IAM modification events.
- Implement additional detection rules for repeated cloud resource enumeration.
- Tune detection logic to reduce unnecessary service-generated alerts.
- Maintain documented incident investigation and remediation records.
- Periodically review AWS CloudTrail logging coverage.

---

## 14. Final Conclusion

The AWS Unauthorized API Activity security alert was successfully implemented and validated using Splunk Enterprise and AWS CloudTrail logs.

The detection demonstrated the ability to identify denied AWS API operations, extract security-relevant event information, and generate scheduled security alerts.

The associated incident investigation reviewed 188 denied API events, including IAM permission restrictions, Service Control Policy explicit denials, and other access denial events.

The implementation demonstrated practical SOC capabilities in AWS API security monitoring, IAM permission analysis, SPL-based detection engineering, scheduled security alerting, MITRE ATT&CK mapping, event correlation, and incident investigation.

**Alert Implementation Status: Completed.**

**Alert Validation Status: Completed.**

**MITRE ATT&CK Mapping Status: Completed.**

**Associated Incident Investigation Status: Completed.**