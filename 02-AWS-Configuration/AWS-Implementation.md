# AWS Security Monitoring Implementation

## 1. Lab Environment

| Component | Configuration |
|---|---|
| Primary AWS Region | Asia Pacific (Sydney) |
| Region Code | ap-southeast-2 |
| EC2 Instances | Linux and Windows |
| Instance Type | m7i-flex.large |
| VPC CIDR | 172.31.0.0/16 |
| EBS Storage | 80 GiB (30 GiB + 50 GiB) |
| SIEM | Splunk Enterprise |
| Environment | Authorized Security Testing Lab |

## 2. AWS CloudTrail Configuration

- Trail Name: SOC-Security-Trail
- Multi-region Trail: Enabled
- Logging Status: Active
- CloudWatch Log Group: /aws/cloudtrail/soc-security-logs
- Amazon S3 Log Storage: Configured
- CloudTrail Insights: Disabled

CloudTrail was used to monitor AWS API operations, authentication activities, IAM permission modifications, and security group changes.

## 3. Amazon S3 Configuration

- Verified the existing CloudTrail log storage bucket.
- Verified log directories for ap-southeast-2, eu-north-1, and us-east-1.
- Verified 129 stored log objects for December 16, 2026, in the Sydney region directory.
- Downloaded and extracted a sample compressed JSON log file.

Separate S3 security detection and object-level data event monitoring were outside the project scope.

## 4. Amazon CloudWatch Configuration

### Log Groups

| Log Group | Retention |
|---|---|
| /aws/cloudtrail/soc-security-logs | Never expire |
| /aws/vpc/soc-flow-logs | 1 day |

### Security Alarms

| Alarm Name | Purpose | Final Observed State |
|---|---|---|
| SOC-Unauthorized-IAM-CreateUser-Alarm | Detect denied IAM user creation | OK |
| SOC-Suspicious-RDP-Alarm | Monitor suspicious RDP traffic | OK |

Both alarms had actions enabled during final verification.

## 5. Amazon SNS Configuration

- Topic Name: SOC-Security-Alerts
- Subscription Protocol: Email
- Subscription Status: Confirmed

Automated security email notifications were validated during authorized lab testing.

## 6. VPC Flow Logs Configuration

- Monitoring Level: Network Interface (ENI)
- Traffic Filter: ALL
- Destination: Amazon CloudWatch Logs
- Log Group: /aws/vpc/soc-flow-logs

Network traffic records were analyzed to identify accepted and rejected connections, suspicious source IP addresses, and RDP traffic targeting TCP port 3389.

## 7. AWS IAM Security Monitoring

Performed authorized security testing involving:

- Unauthorized CreateUser API activity.
- IAM policy attachment and detachment.
- IAM permission modification.
- Failed AWS Console authentication attempts.
- Unauthorized API operation monitoring.

The SOC-Splunk-Integration IAM user was used for AWS log ingestion into Splunk.

## 8. Security Group Monitoring

- Investigated public SSH exposure on TCP port 22.
- Monitored security group modifications using CloudTrail.
- Removed the temporary public SSH rule after controlled testing.
- Reviewed security group configurations during final verification.

## 9. Splunk Integration

AWS CloudTrail and VPC Flow Logs were collected through CloudWatch Logs using the Splunk Add-on for AWS.

The collected logs were used for security monitoring, SPL-based detection, scheduled alerting, dashboard visualization, and incident investigation.

## 10. Resource and Cost Management

- Both EC2 instances were stopped during final verification.
- Two allocated Elastic IP addresses were identified.
- Two gp3 EBS volumes totaling 80 GiB were identified.
- CloudWatch log retention settings were reviewed.
- Reported net AWS cost at final verification: $0.00.

Retained resources may continue to generate charges. Resource cleanup was not completed as part of this verification.

## 11. Security Recommendations

- Implement least-privilege IAM permissions.
- Prefer temporary credentials where supported.
- Enforce MFA for human administrative access.
- Restrict public SSH and RDP access.
- Review CloudWatch log retention policies.
- Monitor unused Elastic IP addresses and EBS volumes.
- Protect sensitive log data and credentials.

## 12. Implementation Outcome

Successfully established an AWS security monitoring environment with centralized logging, automated email alerting, Splunk SIEM integration, network traffic analysis, and SOC-style incident investigation.

All security testing was performed within an authorized lab environment.