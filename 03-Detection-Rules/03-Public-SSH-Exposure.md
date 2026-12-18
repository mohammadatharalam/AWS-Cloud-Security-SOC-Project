# AWS Public SSH Exposure Detection

## 1. Detection Overview

This detection identifies potentially insecure AWS Security Group modifications that allow inbound SSH traffic from any IPv4 address.

The detection monitors successful AuthorizeSecurityGroupIngress API operations using AWS CloudTrail logs ingested into Splunk Enterprise.

## 2. Detection Details

| Parameter | Configuration |
|---|---|
| Alert Name | SOC-Public-SSH-Exposure-Alert |
| SIEM Platform | Splunk Enterprise |
| Data Source | AWS CloudTrail |
| Log Collection | Amazon CloudWatch Logs |
| Index | main |
| Sourcetype | aws:cloudwatchlogs |
| Monitored API | AuthorizeSecurityGroupIngress |
| Network Protocol | TCP |
| Target Port | 22 |
| Source CIDR | 0.0.0.0/0 |
| Alert Severity | High |
| MITRE ATT&CK Technique | T1686.001 — Cloud Firewall |
| MITRE ATT&CK Tactic | Defense Impairment |

## 3. Implemented SPL Query

```spl
index=main sourcetype="aws:cloudwatchlogs"
source="*/aws/cloudtrail/soc-security-logs:*"
| spath
| eval eventName=mvindex(eventName,0)
| search eventName="AuthorizeSecurityGroupIngress"
| where isnull(errorCode)
| spath path=requestParameters.ipPermissions.items{} output=permission
| mvexpand permission
| spath input=permission path=ipProtocol output=protocol
| spath input=permission path=fromPort output=fromPort
| spath input=permission path=toPort output=toPort
| spath input=permission path=ipRanges.items{}.cidrIp output=cidr
| search protocol="tcp" cidr="0.0.0.0/0"
| where tonumber(fromPort)<=22 AND tonumber(toPort)>=22
| eval eventID=mvindex(eventID,0)
| eval groupId=mvindex('requestParameters.groupId',0)
| eval sourceIPAddress=mvindex(sourceIPAddress,0)
| dedup eventID
| eval severity="High"
| eval alert_type="Public SSH Exposure"
| table _time eventID eventName groupId sourceIPAddress protocol fromPort toPort cidr severity alert_type
| sort - _time
```

## 4. Detection Conditions

| Condition | Required Value |
|---|---|
| API Operation | AuthorizeSecurityGroupIngress |
| Error Code | Null |
| Protocol | TCP |
| Source CIDR | 0.0.0.0/0 |
| Starting Port | Less than or equal to 22 |
| Ending Port | Greater than or equal to 22 |

The detection identifies both individual SSH rules and TCP port ranges that include port 22.

## 5. Detection Logic

| SPL Command | Purpose |
|---|---|
| index, sourcetype, source | Selects AWS CloudTrail logs |
| spath | Extracts JSON event fields |
| mvindex | Normalizes multivalue fields |
| search eventName | Identifies inbound Security Group rule creation |
| where isnull(errorCode) | Excludes operations with recorded errors |
| spath ipPermissions | Extracts nested Security Group permissions |
| mvexpand | Separates individual permission objects |
| spath ipProtocol | Extracts the network protocol |
| spath fromPort and toPort | Extracts the permitted port range |
| spath cidrIp | Extracts the allowed IPv4 CIDR |
| search protocol and cidr | Identifies unrestricted public TCP access |
| tonumber | Converts port values into numeric values |
| where port condition | Identifies port ranges containing SSH port 22 |
| dedup eventID | Removes duplicate event results |
| eval severity | Assigns High detection severity |
| table | Displays relevant investigation fields |
| sort | Displays recent events first |

## 6. Detection Workflow

1. An inbound Security Group rule is added.
2. AWS CloudTrail records the API activity.
3. CloudTrail delivers the event to CloudWatch Logs.
4. Splunk collects and processes the event.
5. The detection extracts individual Security Group permissions.
6. The rule checks for unrestricted IPv4 access to TCP port 22.
7. A High-severity detection result is generated.
8. The SOC analyst investigates the Security Group modification.

## 7. Alert Configuration

| Parameter | Configuration |
|---|---|
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Execution Frequency | Every 5 minutes |
| Search Time Range | Last 60 minutes |
| Trigger Condition | Number of results greater than 0 |
| Trigger Mode | Per result |
| Throttling | Enabled |
| Suppression Field | eventID |
| Suppression Duration | 60 minutes |
| Alert Expiration | 24 hours |
| Severity | High |
| Alert Action | Add to Triggered Alerts |

## 8. Practical Validation

The detection was validated through authorized AWS Security Group modification testing.

A temporary inbound SSH rule allowing TCP port 22 from 0.0.0.0/0 was created within the lab environment.

The corresponding CloudTrail event was identified using Splunk.

The scheduled Splunk alert was subsequently validated using historical security events and verified through the Triggered Alerts interface.

## 9. Incident Investigation

The SOC investigation included:

- Identifying the Security Group modification event.
- Reviewing the event timestamp and event ID.
- Identifying the affected Security Group.
- Reviewing the source IP address of the API request.
- Verifying the network protocol and permitted port range.
- Confirming the unrestricted IPv4 CIDR.
- Verifying whether the activity was authorized.
- Confirming removal of the temporary public SSH rule.
- Documenting the investigation in Jira.

## 10. Investigation Outcome

| Parameter | Result |
|---|---|
| Detected Activity | Public SSH Security Group Rule |
| Protocol | TCP |
| Port | 22 |
| Source CIDR | 0.0.0.0/0 |
| Authorization | Authorized Security Testing |
| Classification | Benign True Positive |
| Remediation | Temporary Public SSH Rule Removed |
| Investigation Status | Completed |

The detection successfully identified the intended Security Group modification.

The event confirmed that a public SSH permission was added. It did not independently establish successful SSH access or system compromise.

## 11. Detection Limitations

- Authorized administrative changes may trigger the detection.
- The query monitors IPv4 exposure but does not detect IPv6 exposure through ::/0.
- Security Group rules using an all-protocol configuration are not covered.
- Existing public SSH rules created before the monitored search period may not be detected.
- The query monitors rule creation and does not independently verify current exposure.
- Security Group modifications performed through other API operations may not be detected.
- Public SSH permission does not necessarily mean an EC2 instance is reachable from the internet.
- Deduplication by eventID may retain only one matching permission from an API event containing multiple permissions.
- Additional network and authentication logs are required to confirm unauthorized access.

## 12. Security Recommendations

- Avoid unrestricted public SSH access.
- Restrict administrative access to trusted source IP addresses.
- Consider AWS Systems Manager Session Manager where appropriate.
- Regularly review Security Group inbound rules.
- Monitor Security Group creation and modification activities.
- Review both IPv4 and IPv6 exposure.
- Correlate Security Group changes with VPC Flow Logs.
- Remove unnecessary inbound permissions.

## 13. MITRE ATT&CK Reference

- Technique ID: T1686.001
- Technique Name: Disable or Modify System Firewall — Cloud Firewall
- Tactic: Defense Impairment
- Reference: https://attack.mitre.org/techniques/T1686/001/

This mapping represents potential adversary behavior involving cloud firewall modification. Authorized Security Group changes do not independently establish malicious activity.

## 14. Validation Status

Implemented, tested, and validated within an authorized AWS security lab environment.