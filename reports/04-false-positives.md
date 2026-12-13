# 4. False Positives & Benign Findings

## 4.1. Overview

During the investigation, several network indicators initially appeared potentially suspicious due to their communication volume, destination addresses, or observed network activity.

However, further contextual analysis demonstrated that two of these indicators were associated with legitimate activity rather than malicious operations.

This phase was important to prevent legitimate infrastructure and normal system behavior from being incorrectly classified as attacker activity.

The two indicators reviewed and classified as false positives were:

- `34.215.24.225`
- `54.67.127.227`

Both indicators were removed from the list of malicious investigation targets.

## 4.2. False Positive 01 — `34.215.24.225`

### Initial Observation

During the network and data-transfer review, `34.215.24.225` was identified as a destination receiving a substantial volume of traffic over TCP port `9997`.

The initial investigation recorded approximately 200 MB of received data associated with this address.

Because of the transfer volume, the address was initially considered relevant to the data-extraction investigation and retained for further examination.

### Investigation and Contextual Analysis

Further investigation established that `34.215.24.225` was associated with the Splunk log-collection infrastructure.

The historical network records showed multiple internal hosts communicating with this destination over port `9997`.

The previously examined traffic included connections from:

| Internal Source IP | Observed Data Volume |
|---|---:|
| `192.168.247.129` | ~86.24 MB |
| `192.168.3.130` | ~45.39 MB |
| `172.16.133.131` | ~39.35 MB |
| `192.168.70.186` | ~29.42 MB |
| `192.168.247.131` | ~26.89 MB |
| `172.16.197.137` | ~14.09 MB |
| `192.168.24.128` | ~12.48 MB |

The relevant network records were examined using the `stream:tcp` sourcetype.

The communication pattern was consistent with internal systems forwarding telemetry to a Splunk receiving endpoint, rather than an external attacker-controlled destination receiving stolen information.

### Final Assessment

<badge color="success">False Positive — Confirmed Benign Context</badge>

`34.215.24.225` was classified as legitimate Splunk infrastructure.

The observed traffic volume was associated with log collection and forwarding activity. Therefore, the communication was not considered evidence of malicious data exfiltration.

**Disposition:** Removed from the suspicious IP investigation list.

## 4.3. False Positive 02 — `54.67.127.227`

### Initial Observation

During the host-based investigation and cloud-related IP identification process, `54.67.127.227` was identified as a potentially suspicious external destination.

The previously examined network records showed communication between:

- Source: `192.168.3.130`
- Destination: `54.67.127.227`
- Destination port: `80`

The historical traffic analysis included approximately 17.99 MB of transferred data across 1,011 events.

The relevant records were observed in `stream:http` and `stream:tcp`.

Due to the external destination and communication volume, the address was retained for additional investigation.

### Investigation and Contextual Analysis

Further examination established that the observed communication was associated with a normal process rather than malicious activity.

The traffic was therefore assessed in its operational context instead of being classified as malicious solely because it involved an external IP address and a substantial volume of network communication.

No confirmed malicious behavior was established from the reviewed activity.

### Final Assessment

<badge color="success">False Positive — Confirmed Benign Activity</badge>

`54.67.127.227` was classified as a benign network indicator associated with normal process activity.

The observed communication was not retained as evidence of attacker infrastructure or malicious data extraction.

**Disposition:** Removed from the suspicious IP investigation list.

## 4.4. Impact on Investigation Prioritization

The review of these two indicators refined the investigation scope and reduced the risk of false attribution.

| IP Address | Initial Concern | Final Classification | Investigation Outcome |
|---|---|---|---|
| `34.215.24.225` | High-volume traffic over TCP/9997 | Legitimate Splunk infrastructure | Excluded from malicious indicators |
| `54.67.127.227` | External HTTP communication and data volume | Normal process activity | Excluded from malicious indicators |

These findings demonstrate why network volume, external connectivity, and unusual-looking destinations must be evaluated alongside infrastructure roles and host-level context.

A high-volume connection does not independently establish data exfiltration, and an external IP address does not automatically represent malicious infrastructure.

## 4.5. Lessons Learned

The false-positive review reinforced several investigation principles:

1. **Validate infrastructure roles:** Before classifying a destination as malicious, determine whether it belongs to legitimate organizational or monitoring infrastructure.
2. **Correlate network and host telemetry:** Network observations should be evaluated alongside the activity of the originating host and the purpose of the communication.
3. **Avoid volume-based conclusions:** Large transfers require investigation, but volume alone cannot establish data theft.
4. **Preserve investigative accuracy:** Indicators that are confirmed to represent benign activity should be explicitly documented and excluded from malicious attribution.
5. **Maintain evidence-based classification:** Suspicious, benign, and confirmed malicious activity must remain distinct throughout the investigation.

---

**End of Section 4 — False Positives & Benign Findings**
  
