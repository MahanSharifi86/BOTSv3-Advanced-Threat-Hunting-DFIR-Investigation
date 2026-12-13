# Executive Summary

## Project Overview

This project presents a multi-source threat hunting and investigation exercise conducted using the Splunk Enterprise platform and the official Boss of the SOC (BOTSv3) dataset.

The investigation focused on identifying, analyzing, and assessing suspicious network and host-related activities across Windows, Linux, and cloud environments. The objective was to reconstruct observable attacker behavior, evaluate potentially compromised accounts and systems, identify security-relevant activity, and distinguish confirmed findings from unverified assumptions.

## Investigation Scope

The investigation examined three suspicious IP addresses:

- `45.77.53.176` — Associated with suspicious activity involving Windows and Linux endpoints, including privilege escalation, account manipulation, internal network discovery, remote shell activity, and potential data exfiltration.
- `157.97.121.131` — Associated with SSH access to a Linux host, AWS account activity, cloud resource discovery, and Microsoft Entra ID (Azure AD) sign-in events.
- `35.153.154.221` — Associated with AWS CloudTrail activity involving identity validation, temporary session credential requests, and attempted IAM account and access-key operations.

The analysis incorporated endpoint telemetry, authentication records, network traffic metadata, AWS CloudTrail events, and Microsoft Entra ID sign-in logs available within the dataset.

## Key Findings

The investigation identified several security-relevant behaviors across the examined environments:

- **Host compromise indicators:** Evidence associated with `45.77.53.176` included encoded PowerShell execution, UAC bypass behavior, creation of a local account, modification of local group membership, network discovery, and reverse-shell activity.
- **Data collection and exfiltration:** Archive creation and outbound network transfer activity were identified on `FYODOR-L`. The observed network telemetry recorded approximately 11.3 MB of outbound data associated with the suspicious IP.
- **Cloud account activity:** The investigation of `157.97.121.131` identified successful SSH authentication, AWS console access, and multiple IAM discovery operations. An `UpdateAccessKey` API event was also observed and requires interpretation within its available event context.
- **Unauthorized IAM operation attempts:** Activity associated with `35.153.154.221` included attempts to enumerate IAM access keys, create an IAM user, and create or delete access keys. These IAM operations were denied by AWS, while two STS requests completed successfully.

## Assessment and Limitations

The findings demonstrate multiple forms of suspicious activity across endpoint, network, and cloud telemetry. However, the available evidence does not establish that all three IP addresses belonged to the same threat actor or formed part of a single coordinated intrusion.

The investigation distinguishes successful operations from denied requests, observed behavior from analytical interpretation, and confirmed findings from activities that could not be fully substantiated.

No unsupported claims of successful account creation, privilege escalation, lateral movement, or data exfiltration are made beyond what the available telemetry supports.

## Project Outcome

This project demonstrates a structured Blue Team investigation workflow involving multi-source log analysis, threat hunting, attack behavior reconstruction, cloud activity analysis, timeline development, and evidence-based security assessment.

It also documents investigation limitations and opportunities for defensive improvement, providing a reproducible technical case study for SOC, Threat Hunting, and DFIR practices.
