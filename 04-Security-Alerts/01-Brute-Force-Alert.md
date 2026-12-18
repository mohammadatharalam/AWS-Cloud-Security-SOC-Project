# Security Alert Report — AWS Potential Brute Force Detection

## 1. Alert Overview

| Parameter | Details |
|---|---|
| Alert Name | SOC-Brute-Force-Detection-Alert |
| Alert Category | Authentication Security Monitoring |
| Detection Type | Potential Brute Force Attack |
| Severity | High |
| Monitoring Platform | Splunk Enterprise |
| Detection Source | AWS CloudTrail |
| Log Collection Source | Amazon CloudWatch Logs |
| Alert Type | Scheduled Alert |
| MITRE ATT&CK Technique | T1110 — Brute Force |
| MITRE ATT&CK Tactic | Credential Access |
| Validation Status | Successfully Validated |

---

## 2. Alert Objective

The objective of this security alert is to identify repeated failed AWS Console authentication attempts originating from the same source IP address within a defined time interval.

The detection supports early identification of potential brute force attacks, suspicious authentication behavior, and unauthorized attempts to access AWS resources.

---

## 3. Detection Data Source

| Parameter | Configuration |
|---|---|
| Splunk Index | main |
| Source Type | aws:cloudwatchlogs |
| CloudWatch Log Group | /aws/cloudtrail/soc-security-logs |
| AWS Event Name | ConsoleLogin |
| Authentication Result | Failure |
| Correlation Field | sourceIPAddress |
| Deduplication Field | eventID |

---

## 4. Detection Logic

The implemented Splunk detection performs the following operations:

- Retrieves AWS CloudTrail authentication events.
- Extracts structured JSON event fields.
- Filters failed AWS Console login attempts.
- Normalizes multivalue event fields.
- Removes duplicate events using unique CloudTrail event IDs.
- Converts CloudTrail event timestamps into Splunk-compatible timestamps.
- Groups authentication failures into 10-minute intervals.
- Counts unique failed authentication events by source IP address.
- Identifies source IP addresses associated with five or more failed login attempts within a 10-minute interval.
- Assigns High detection severity to matching results.

---

## 5. Alert Configuration

| Configuration Parameter | Details |
|---|---|
| Alert Name | SOC-Brute-Force-Detection-Alert |
| Alert Type | Scheduled |
| Detection Threshold | Five or more failed login attempts |
| Correlation Window | 10 minutes |
| Alert Severity | High |
| Trigger Condition | Detection search returns matching results |
| Trigger Mode | Digest |
| Trigger Action | Add to Triggered Alerts |
| Scheduler Validation | Completed |
| Alert Execution Validation | Completed |

The detection correlation window represents the event aggregation interval and is separate from the scheduled search time range.

---

## 6. MITRE ATT&CK Mapping

| Parameter | Details |
|---|---|
| Technique ID | T1110 |
| Technique Name | Brute Force |
| Tactic ID | TA0006 |
| Tactic Name | Credential Access |
| Mapping Type | Potential Adversary Behavior |

Repeated authentication failures may indicate attempts to obtain unauthorized access through password guessing or other brute force techniques.

The detection identifies suspicious authentication patterns but does not independently establish malicious intent or successful account compromise.

**Official Reference:** https://attack.mitre.org/techniques/T1110/

---

## 7. Alert Validation

The scheduled Splunk security alert was validated using historical AWS CloudTrail authentication events.

Validation activities included:

- Reviewing the implemented SPL detection query.
- Verifying failed authentication event extraction.
- Confirming source IP address correlation.
- Reviewing scheduled search execution.
- Verifying alert trigger actions.
- Confirming successful alert generation in Splunk Triggered Alerts.
- Reviewing the associated authentication investigation.

| Validation Parameter | Result |
|---|---|
| Detection Query | Passed |
| Event Correlation | Passed |
| Scheduled Search Execution | Passed |
| Alert Trigger Action | Passed |
| Triggered Alert Verification | Passed |
| Overall Validation | Successful |

---

## 8. Alert Execution Evidence

| Parameter | Details |
|---|---|
| Triggered Alert | SOC-Brute-Force-Detection-Alert |
| Validation Date | December 16, 2026 |
| Trigger Time | 01:45:10 IST |
| Severity | High |
| Trigger Mode | Digest |
| Execution Result | Successfully Triggered |

Historical event validation demonstrated that the configured detection and scheduled alerting mechanism could identify matching authentication failure patterns and generate a security alert.

---

## 9. Associated Incident Investigation

| Parameter | Details |
|---|---|
| Incident ID | SOC-AWS-001 |
| Jira Ticket | AWSIR-1 |
| Incident Category | Authentication Failure |
| Failed Login Events Investigated | 6 |
| Successful Login Events Correlated | 8 |
| Final Classification | Benign True Positive — Authorized Security Testing |
| Final Incident Severity | Informational |
| Containment Required | No |
| Jira Status | Done |

The associated incident investigation confirmed that the reviewed failed authentication attempts originated from authorized laboratory testing.

No evidence of unauthorized account access or compromise was identified within the reviewed events.

The incident severity was reduced following investigation. This classification does not change the configured High severity of the detection rule.

**Related Report:** [Brute Force Incident Investigation](../05-Incident-Investigation/01-Brute-Force-Investigation.md)

---

## 10. Supporting Evidence

| Evidence | Purpose |
|---|---|
| [Alert Configuration](../06-Evidence-Screenshots/07-Security-Alerts/Splunk_Brute_Force_Alert_Configuration.png) | Scheduled alert configuration |
| [SPL Verification](../06-Evidence-Screenshots/06-Detection-Rules/Splunk_Brute_Force_Alert_SPL_Verification.png) | Detection query validation |
| [Scheduler Verification](../06-Evidence-Screenshots/07-Security-Alerts/Splunk_Brute_Force_Alert_Scheduler_Verification.png) | Scheduled search execution |
| [Trigger Actions](../06-Evidence-Screenshots/07-Security-Alerts/Splunk_Brute_Force_Alert_Trigger_Actions.png) | Alert action verification |
| [Triggered Alert](../06-Evidence-Screenshots/07-Security-Alerts/Splunk_Brute_Force_Alert_Triggered_Verification.png) | Successful alert generation |
| [Detection Success](../06-Evidence-Screenshots/06-Detection-Rules/Brute_Force_Detection_Success.png) | Authentication detection results |
| [MITRE ATT&CK Mapping](../06-Evidence-Screenshots/11-MITRE-ATTACK/MITRE_01_Brute_Force_T1110.png) | Threat technique reference |

### Triggered Alert Verification

![Brute Force Alert Validation](../06-Evidence-Screenshots/07-Security-Alerts/Splunk_Brute_Force_Alert_Triggered_Verification.png)

---

## 11. Detection Limitations

- Failed authentication attempts do not necessarily indicate malicious activity.
- Legitimate users may generate repeated authentication failures.
- Source IP addresses may be shared by multiple users.
- Fixed 10-minute aggregation intervals may miss attempts distributed across interval boundaries.
- Distributed brute force activity originating from multiple IP addresses may evade the configured threshold.
- Additional identity and authentication context is required to confirm malicious activity.

---

## 12. Security Recommendations

- Enforce MFA for human administrative access.
- Continuously monitor AWS Console authentication events.
- Investigate repeated authentication failures.
- Correlate failed and successful authentication events.
- Review unfamiliar source IP addresses.
- Monitor privileged IAM identities.
- Periodically review and tune detection thresholds.
- Maintain incident investigation and alert validation evidence.

---

## 13. Final Conclusion

The AWS Potential Brute Force Detection alert was successfully implemented and validated using Splunk Enterprise and AWS CloudTrail logs.

The detection demonstrated practical capabilities in authentication monitoring, SPL-based detection engineering, event correlation, scheduled security alerting, MITRE ATT&CK mapping, and SOC incident investigation.

**Alert Implementation Status: Completed.**

**Alert Validation Status: Completed.**

**Associated Incident Investigation Status: Completed.**