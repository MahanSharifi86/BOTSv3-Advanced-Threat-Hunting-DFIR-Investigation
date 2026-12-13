# 8. Conclusion and Lessons Learned

## 8.1. Investigation Overview

This project conducted a structured threat hunting and investigation exercise using the Splunk Boss of the SOC (BOTSv3) dataset.

The primary objective was to identify suspicious activity across the available telemetry, prioritize potentially compromised or high-value systems, investigate suspicious network communications, and reconstruct relevant attacker behaviors using host-based and cloud-based evidence.

The investigation followed an evidence-driven workflow:

1. Identify available hosts and their associated telemetry.
2. Prioritize systems based on their security relevance and access to sensitive resources.
3. Review internal and external network communications.
4. Identify and prioritize suspicious source IP addresses.
5. Investigate relevant events across available log sources.
6. Reconstruct activity timelines and correlate related evidence.
7. Map observed behaviors to MITRE ATT&CK.
8. Document confirmed findings, unsuccessful attempts, limitations, and defensive recommendations.

The investigation used multiple telemetry sources, including Windows Event Logs, Sysmon, Linux authentication and system logs, network traffic records, AWS CloudTrail, and Microsoft Entra ID sign-in events.

Rather than relying exclusively on security alerts or isolated indicators, the analysis focused on correlating events across hosts, users, network connections, and cloud services.

---

## 8.2. Key Investigation Findings

The investigation identified several distinct categories of suspicious activity.

### 8.2.1. Endpoint Compromise and Data Exfiltration — `45.77.53.176`

The investigation of `45.77.53.176` revealed a sequence of suspicious activities involving the Windows endpoints `ABUNGST-L` and `FYODOR-L`.

The observed activity included:

- Encoded PowerShell execution.
- User Account Control bypass behavior associated with `fodhelper.exe`.
- Creation of a local account named `svcvnc`.
- Addition of the account to a privileged local group.
- Internal network scanning activity.
- Retrieval of a remote file from the suspicious infrastructure.
- Netcat-based network communication.
- Creation and use of a named pipe connected to a shell process.
- Archive creation and subsequent network transfer activity.

Network telemetry identified an outbound transfer from `FYODOR-L` to `45.77.53.176:3333`, totaling **11,300,967 bytes across two events**.

The associated traffic was assessed as evidence of data exfiltration within the investigation.

This case demonstrated how endpoint execution telemetry, Windows security events, process activity, and network records can be correlated to reconstruct a broader intrusion sequence.

**Assessment:** Confirmed malicious activity within the investigated scenario, including evidence of data exfiltration.

### 8.2.2. Suspicious Multi-Service Access and Cloud IAM Activity — `157.97.121.131`

The investigation of `157.97.121.131` identified activity involving multiple services and authentication contexts.

The observed evidence included:

- Failed SSH authentication attempts against the Linux EC2 host `mars.i-08e52f8b5a034012d`.
- Successful public-key SSH authentication as `ec2-user`.
- An active SSH session associated with the source IP.
- A successful AWS Console login under the identity `bstoll`.
- Multiple AWS IAM discovery API requests.
- An observed `UpdateAccessKey` API operation whose exact target and resulting state could not be established.
- Microsoft Entra ID sign-in activity associated with the account `bgist`.
- Later sign-in failures indicating that the account was disabled at the time of those attempts.

The investigation also identified HTTP activity involving `www.brewertalk.com`, which appeared consistent with ordinary browser resource loading and was not included in the malicious activity chain.

Although the common source IP provides a useful correlation point, it does not independently prove that every observed event was performed by the same human operator or represented one continuous attack sequence.

The exact impact of the `UpdateAccessKey` operation, the commands executed during the SSH session, and the reason for the disabled Entra ID account remained unresolved.

**Assessment:** Suspicious multi-service access and cloud IAM discovery activity. Several authentication and API operations were successful, but the available evidence was insufficient to establish the full impact or attribute all related activity to a single operator.

### 8.2.3. AWS Identity Discovery and Attempted IAM Manipulation — `35.153.154.221`

The investigation of `35.153.154.221` identified six AWS CloudTrail events associated with the IAM identity `web_admin`.

The activity consisted of:

- Successful `GetCallerIdentity` execution.
- Successful `GetSessionToken` execution.
- An unsuccessful `ListAccessKeys` request.
- An unsuccessful attempt to create the IAM user `my_db_user`.
- An unsuccessful `CreateAccessKey` request.
- An unsuccessful `DeleteAccessKey` request.

All four IAM operations were rejected with `AccessDenied`.

The evidence indicates an attempt to inspect and modify AWS identities and credentials. However, the available events do not establish successful IAM user creation, access key creation, or access key deletion.

The subsequent use of the requested temporary credentials was also not established.

**Assessment:** Suspicious AWS identity reconnaissance and attempted IAM manipulation. The observed IAM changes were denied in the reviewed event set.

---

## 8.3. Cross-Investigation Analysis

The investigated source IP addresses produced different behavioral patterns and levels of evidence.

| Source IP | Primary Area | Key Observations | Investigation Assessment |
|---|---|---|---|
| `45.77.53.176` | Windows endpoints and network activity | PowerShell execution, privilege-related activity, account creation, scanning, shell communication, archive creation, and data transfer | Confirmed malicious activity within the investigated scenario |
| `157.97.121.131` | Linux, AWS, and Microsoft Entra ID | Successful SSH authentication, AWS Console login, IAM discovery, `UpdateAccessKey`, and Entra ID sign-ins | Suspicious multi-service activity; impact partially unresolved |
| `35.153.154.221` | AWS STS and IAM | Successful STS requests followed by four denied IAM operations | Suspicious identity discovery and attempted IAM manipulation |
| `107.77.212.175` | Pending investigation | Identified during initial suspicious IP prioritization | Not assessed in the completed investigation sections |

The findings demonstrate that suspicious activity in a cloud-connected environment can involve several independent attack surfaces, including operating system authentication, endpoint execution, cloud identity services, and network communication.

However, shared presence in the same dataset or similar cloud-related behavior does not establish common ownership, infrastructure, or operator identity.

No definitive attribution linking the investigated source IP addresses to one another was established through the evidence documented in these sections.

---

## 8.4. False Positive Reduction and Analytical Validation

An important part of the investigation was distinguishing suspicious activity from legitimate infrastructure behavior.

Two initially interesting indicators were excluded from the malicious activity findings after further validation:

| Indicator | Initial Observation | Final Assessment |
|---|---|---|
| `34.215.24.225` | High-volume traffic involving port `9997` | Associated with Splunk log collection infrastructure, not established as attacker activity |
| `54.67.127.227` | Suspicious-looking cloud-related network activity | Associated with normal process activity; not established as malicious |

These cases highlight why an indicator should not be classified as malicious based solely on traffic volume, external IP reputation, unusual ports, or an isolated event.

Reliable threat hunting requires contextual validation through:

- Host ownership and role identification.
- Process and service context.
- Authentication records.
- Network connection direction and purpose.
- Correlation with other telemetry.
- Validation against known monitoring and logging infrastructure.

The exclusion of false positives improved the reliability of the investigation and reduced the risk of attributing legitimate operational activity to an attacker.

---

## 8.5. Detection and Defensive Recommendations

The following recommendations are derived from the behaviors observed during the investigation. They represent defensive improvements and detection opportunities, not claims that these controls were implemented or tested in the investigated environment.

### 8.5.1. Windows Endpoint Monitoring

Prioritize monitoring for:

- Encoded or obfuscated PowerShell execution.
- Suspicious parent-child process relationships.
- Unexpected execution of administrative utilities.
- UAC bypass behavior involving auto-elevated Windows components.
- Creation of unexpected local accounts.
- Addition of users to privileged local groups.
- Execution of network utilities such as Netcat in unusual contexts.
- Named pipe creation and suspicious shell-to-network relationships.
- Archive creation followed by unusual outbound transfers.

Relevant Windows Security Event IDs include:

| Event ID | Security-Relevant Activity |
|---|---|
| `4688` | Process creation |
| `4720` | User account creation |
| `4732` | Member added to a security-enabled local group |
| `4672` | Special privileges assigned to a new logon |
| `4624` | Successful account logon |
| `4625` | Failed account logon |

Detection logic should correlate process execution, account changes, logon activity, and network connections rather than alerting on individual events in isolation.

### 8.5.2. Linux Authentication and Session Monitoring

For Linux systems, monitor:

- Repeated SSH authentication failures.
- Successful SSH access following suspicious authentication activity.
- Unexpected public-key authentication.
- SSH sessions originating from unfamiliar external addresses.
- Privileged command execution.
- Changes to SSH configuration and authorized keys.
- Unexpected persistence mechanisms.
- Outbound connections initiated by interactive shell sessions.

Where possible, authentication records should be correlated with process auditing and network telemetry to establish what occurred during an authenticated session.

### 8.5.3. AWS CloudTrail and IAM Monitoring

Enable centralized monitoring for sensitive AWS identity and credential operations, including:

- `CreateUser`
- `CreateAccessKey`
- `DeleteAccessKey`
- `UpdateAccessKey`
- `AttachUserPolicy`
- `AttachRolePolicy`
- `PutUserPolicy`
- `CreateLoginProfile`
- `UpdateLoginProfile`
- `ListAccessKeys`
- `GetCallerIdentity`
- `GetSessionToken`

Recommended detection scenarios include:

1. IAM user creation from an unfamiliar source IP.
2. Access key creation outside approved administrative workflows.
3. Access key status changes that are inconsistent with normal operations.
4. Multiple IAM permission failures within a short period.
5. A sequence of identity discovery followed by credential manipulation attempts.
6. Unusual API activity from identities that normally have limited administrative responsibilities.
7. Successful cloud authentication followed by unexpected IAM enumeration.

A single API event should not automatically be classified as malicious. Detection logic should incorporate identity role, source context, API sequence, and historical behavior.

### 8.5.4. Microsoft Entra ID Authentication Monitoring

Recommended monitoring areas include:

- Sign-ins from unfamiliar source IP addresses.
- Repeated authentication failures.
- Successful sign-ins followed by suspicious cloud activity.
- Authentication attempts against disabled accounts.
- Unusual authentication patterns across applications.
- Changes to account status and authentication methods.

Sign-in failures involving disabled accounts should be correlated with directory audit events and account lifecycle records before assigning a cause or attributing the action to an incident response process.

### 8.5.5. Network Monitoring and Exfiltration Detection

Network monitoring should focus on:

- Unusual outbound data transfer volume.
- Long-lived connections to unfamiliar external infrastructure.
- Connections involving uncommon destination ports.
- Suspicious shell-related network communication.
- Archive creation followed by outbound transfer activity.
- Unexpected communication between internal hosts.
- Connections that deviate from the normal behavior of a system's assigned role.

Outbound volume alone is insufficient to confirm data exfiltration. Stronger conclusions require correlation with endpoint activity, file access, process execution, and network flow evidence.

### 8.5.6. Identity and Access Management Hardening

Recommended AWS security controls include:

- Enforce least-privilege IAM policies.
- Avoid assigning unnecessary IAM management permissions to application identities.
- Prefer temporary role-based credentials over long-lived access keys where applicable.
- Monitor access key creation, deletion, and status changes.
- Rotate exposed or compromised credentials.
- Require multi-factor authentication for privileged identities.
- Review unused IAM users and access keys.
- Alert on unexpected changes to privileged identities and policies.

These controls reduce the potential impact of compromised credentials and limit unauthorized identity manipulation.

---

## 8.6. Lessons Learned

### Lesson 1 — Host Prioritization Must Consider Security Context

Event volume alone is not a reliable measure of investigation priority.

Systems should be prioritized according to their access to sensitive resources, administrative responsibilities, authentication activity, and potential impact on the environment.

### Lesson 2 — Network Indicators Require Contextual Validation

A suspicious IP address or unusual network connection is an investigation lead, not a final verdict.

The investigation of `34.215.24.225` demonstrated the importance of identifying legitimate logging infrastructure before assigning malicious attribution.

### Lesson 3 — Cross-Source Correlation Provides Stronger Evidence

Individual logs often reveal only one part of an activity sequence.

Correlating process execution, authentication events, account changes, network traffic, and cloud API activity provides a more reliable basis for reconstructing suspicious behavior.

### Lesson 4 — Successful Authentication Does Not Equal Confirmed Compromise

A successful SSH login, AWS Console login, or STS request establishes that authentication or request processing succeeded.

It does not independently prove malicious intent, privilege escalation, persistence, or subsequent unauthorized activity.

### Lesson 5 — Denied Operations Are Still Valuable Security Evidence

The four `AccessDenied` IAM events associated with `35.153.154.221` revealed attempted identity and credential manipulation.

Although the operations were unsuccessful, their sequence provided meaningful evidence of suspicious intent and demonstrated the defensive value of permission enforcement and CloudTrail monitoring.

### Lesson 6 — Impact Assessment Must Follow the Evidence

The investigation of `157.97.121.131` included an `UpdateAccessKey` event whose exact target and resulting state could not be established.

Rather than assuming that a key was enabled, disabled, or otherwise manipulated, the finding was documented as an observed API operation with unresolved impact.

This distinction is essential for producing defensible incident reports.

### Lesson 7 — Absence of Evidence Is Not Proof of Absence

The absence of a particular event in the reviewed telemetry does not establish that the activity never occurred.

It may indicate that the activity was not logged, was outside the available time range, was not collected, or was not identified during the investigation.

All negative findings should therefore be scoped to the data sources and time periods actually reviewed.

### Lesson 8 — ATT&CK Mapping Should Reflect Observed Behavior

MITRE ATT&CK provides a common framework for describing adversary behavior.

However, a technique mapping should not imply that an operation succeeded when the underlying event shows `AccessDenied` or when the available evidence is incomplete.

Observed behavior, attempted behavior, and confirmed impact must remain distinct throughout the report.

---

## 8.7. Investigation Limitations and Outstanding Questions

The findings in this project are bounded by the telemetry available in the BOTSv3 dataset and the scope of the completed investigations.

The following limitations remain relevant:

| Area | Limitation or Outstanding Question |
|---|---|
| `45.77.53.176` | The documented evidence supports the investigated activity and exfiltration assessment, but does not establish the full scope of data exposure or the identity of the operator. |
| `157.97.121.131` | The exact target and resulting state of `UpdateAccessKey` remain unresolved. Commands executed during the SSH session were not established from the reviewed evidence. |
| `157.97.121.131` | The relationship between SSH, AWS Console, and Entra ID activity is based on source IP correlation; common operator identity is not proven. |
| `35.153.154.221` | Subsequent use of the temporary STS credentials and access to other AWS resources were not established. |
| `107.77.212.175` | Identified during initial IP prioritization but not covered by the completed detailed investigation sections. |
| Dataset coverage | The available logs may not contain every relevant event or provide complete visibility into all systems and services. |
| Attribution | No definitive human or threat group attribution was established. |

These limitations should be considered when interpreting the investigation's conclusions.

The project does not claim complete visibility into the entire environment or a definitive reconstruction of every action performed by every suspicious source.

---

## 8.8. Final Conclusion

The BOTSv3 investigation demonstrated the value of structured, evidence-driven threat hunting across endpoint, operating system, network, and cloud telemetry.

The analysis identified confirmed malicious behavior involving Windows endpoints and data exfiltration, suspicious multi-service access involving Linux, AWS, and Microsoft Entra ID, and attempted AWS IAM manipulation that was blocked by authorization controls.

The investigation also identified legitimate infrastructure and normal process activity that initially appeared suspicious but was excluded after contextual validation.

The most important outcome was not simply the identification of suspicious IP addresses. It was the reconstruction of observable behavior, validation of security-relevant events, separation of successful operations from denied attempts, and documentation of what could and could not be established from the available evidence.

The findings reinforce several core principles of effective SOC and DFIR operations:

- Prioritize investigations based on asset criticality and security context.
- Correlate endpoint, authentication, network, and cloud telemetry.
- Validate suspicious indicators before assigning malicious attribution.
- Distinguish attempted actions from successful execution.
- Assess impact only when supported by evidence.
- Document uncertainty and telemetry gaps explicitly.
- Translate investigation findings into actionable detection and hardening recommendations.

**Overall Assessment:** The investigation successfully identified and analyzed multiple categories of suspicious activity within the BOTSv3 dataset. The documented evidence supports distinct findings across endpoint compromise, cloud access, and IAM manipulation. However, the available evidence does not establish a common operator across all investigated IP addresses, and some activity remains unresolved or outside the scope of the completed investigations.

**Project Status:** Core investigation sections completed for the documented IP addresses. Additional investigation of outstanding indicators and validation of unresolved findings remain separate follow-up activities.

---

## 8.9. Final Investigation Statement

This report documents an evidence-based threat hunting and DFIR investigation conducted against the Splunk BOTSv3 dataset.

All conclusions are limited to the telemetry reviewed and the specific investigation scope described in the preceding sections. Observed events, analytical assessments, unsuccessful operations, and unresolved questions have been distinguished to preserve the accuracy and defensibility of the findings.

No unsupported attribution, unverified compromise claim, or unconfirmed impact assessment should be inferred beyond what is explicitly documented in this report.
  
