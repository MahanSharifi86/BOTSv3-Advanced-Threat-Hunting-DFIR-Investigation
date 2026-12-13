 # 2. Information Collection & Investigation Scope

## 2.1. Investigation Overview

The initial phase of the investigation focused on identifying the available hosts within the Boss of the SOC Version 3 (BOTSv3) dataset, examining their telemetry coverage, and establishing an investigation priority based on the importance and sensitivity of the resources represented by their logs.

Rather than prioritizing hosts solely by event volume, the assessment considered the security relevance of the collected telemetry, particularly authentication activity, administrative access, system monitoring, cloud resources, and network-related records.

The investigation used the available BOTSv3 dataset timeframe, with the Splunk search environment configured to search across the available dataset.

## 2.2. Host Identification and Telemetry Assessment

The following hosts were identified and organized according to the initial investigation priority. The reported event counts represent the host-level counts recorded during the initial collection process.

| Priority | Host | Event Count | Relevant Telemetry |
|---:|---|---:|---|
| 1 | `splunk.froth.ly` | 17,549 | Cloud activity, authentication, Microsoft-related telemetry |
| 2 | `serverless` | 247,791 | Cloud activity, Amazon RDS |
| 3 | `gacruxes` | ~200,000* | Linux resources, administrative accounts, access-related activity, SQL |
| 4 | `mars` | 158,512 | Command-line activity, authentication, network telemetry |
| 5 | `hoth` | 382,718 | Linux activity, user accounts, ports, Bash history |
| 6 | `bstoll` | 240,882 | Windows telemetry, AppLocker, Sysmon, system monitoring |
| 7 | `fyodor` | 65,138 | Sysmon, PowerShell, DNS, HTTP |
| 8 | `abungst` | 52,335 | Sysmon, PowerShell, system information |

\* The Gacrux event count was initially provided as an approximate grouped figure. Earlier host-level records separately identified the following instances:

| Gacrux Hostname | Previously Recorded Event Count |
|---|---:|
| `gacrux.i-0920036c8ca91e501` | 3,670 |
| `gacrux.i-06fea586f3d3c8ce8` | 941 |
| `gacrux.i-09cbc261e84259b54` | 911 |
| `gacrux.i-0cc93bade2b3cba63` | 777 |

These previously recorded per-host figures are retained as separate observations and are not treated as a verified breakdown of the approximate grouped count.

## 2.3. Host Prioritization Criteria

Host prioritization was based primarily on the importance of the resources and security-relevant information accessible through each host's telemetry.

The assessment considered the following areas:

- **Authentication and access activity:** Records that could provide visibility into user authentication, access patterns, and account usage.
- **Administrative resources:** Telemetry related to administrative accounts, privileged access, and account management.
- **Cloud infrastructure:** Records associated with cloud services, cloud resources, and related management activity.
- **Endpoint visibility:** Windows and Linux telemetry, including Sysmon, AppLocker, PowerShell, command-line activity, and Bash history.
- **Network visibility:** Network connections, ports, DNS activity, and HTTP communications.
- **Database-related resources:** SQL and Amazon RDS telemetry that could provide visibility into database-related activity.

This approach helped establish an investigation order based on the potential investigative value of each host's available telemetry rather than event volume alone.

## 2.4. IP Address Extraction

After identifying and prioritizing the hosts, the investigation moved to IP address extraction.

IP addresses associated with the identified hosts were collected to establish the network entities that would be examined during the subsequent investigation stages.

This step provided the basis for correlating host-level observations with network-level activity and identifying potentially relevant communication relationships.

The extracted IP addresses were retained for subsequent classification and investigation. At this stage, IP identification alone was not considered sufficient evidence of malicious activity.

## 2.5. Internal and External Network Communication Analysis

Following IP extraction, internal and external network communications were examined to identify the IP address pairs with the highest communication frequency.

The purpose of this analysis was to establish communication relationships between network entities and identify frequently communicating source and destination IP addresses for further investigation.

This analysis served as a preliminary prioritization step. Frequent communication was treated as a reason for further examination, not as an independent indicator of compromise.

The resulting communication relationships were used as input for the next investigation phase, where suspicious IP addresses were identified, classified, and prioritized for deeper analysis.

## 2.6. Investigation Workflow

The initial information-collection process followed this sequence:

1. **Host Identification:** Identify the hosts represented in the BOTSv3 dataset.
2. **Telemetry Assessment:** Review the available log categories and security-relevant information associated with each host.
3. **Host Prioritization:** Rank hosts according to the importance of their resources and the investigative value of their telemetry.
4. **IP Extraction:** Extract IP addresses associated with the identified hosts.
5. **Communication Analysis:** Examine internal and external network communications and identify frequently communicating IP pairs.
6. **Investigation Handoff:** Use the collected IP and communication information as the foundation for suspicious IP identification and prioritization.

## 2.7. Scope and Limitations

This phase established the initial visibility and investigation scope for the subsequent threat-hunting activities.

The following limitations apply:

- Host event counts indicate telemetry volume and do not independently establish malicious activity.
- The presence of an IP address in host or network records does not establish that the address is malicious.
- High communication frequency is not, by itself, evidence of command-and-control activity or data exfiltration.
- The exact SPL queries and individual sourcetypes used for the IP communication analysis are not documented in this section.
- The approximate grouped Gacrux event count and previously recorded per-host counts have not been reconciled.

The findings from this phase were therefore used to guide further investigation rather than to establish incident conclusions.

---

**End of Section 2 — Information Collection & Investigation Scope**
