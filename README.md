# Network Forensics Investigation

 **Analyst:** Rasaq
 
 **Date:** June 2026
 
 **Incident Type:** Malware Infection / Network Forensics
 
 **Severity:** High
 
 **Status:** Investigated and Escalated to L2 Analyst 
 
 **Environment:** Windows Endpoint

---

# Executive Summary

A network forensic investigation was conducted after suspicious outbound communications were detected from an internal workstation. Analysis of packet capture (PCAP) data revealed communication with malicious infrastructure associated with the **DanaBot malware family**.

The investigation determined that the victim host downloaded an obfuscated JavaScript payload disguised as a PHP file from attacker-controlled infrastructure. Further analysis revealed that the script leveraged **Windows Script Host (WScript.exe)** to retrieve a secondary DLL payload and execute it using **rundll32.exe**, a legitimate Windows utility commonly abused by threat actors.

The investigation included:

* DNS analysis
* HTTP object extraction
* Malware artifact recovery
* JavaScript deobfuscation
* Threat intelligence enrichment
* IOC extraction
* MITRE ATT&CK mapping
* Containment recommendations

Analysis confirmed a multi-stage malware delivery chain consistent with DanaBot infection activity.

---

# Incident Overview

| Category        | Details               |
| --------------- | --------------------- |
| Attack Type     | Malware Delivery      |
| Malware Family  | DanaBot               |
| Delivery Method | Obfuscated JavaScript |
| Initial Vector  | HTTP Download         |
| Objective       | Malware Execution     |
| Impact          | Endpoint Compromise   |
| Severity        | High                  |

---

# Investigation Timeline

| Time  | Event                                         |
| ----- | --------------------------------------------- |
| 00:00 | DNS query for portfolio.serveirc.com observed |
| 00:15 | Domain resolved to 62.173.142.148             |
| 00:34 | HTTP connection established                   |
| 00:34 | login.php downloaded                          |
| 00:52 | Obfuscated JavaScript executed                |
| 00:52 | resources.dll downloaded                      |
| 00:52 | DLL executed via rundll32.exe                 |

---

# Initial Triage

## Why Was This Suspicious?

Several indicators immediately suggested malicious activity:

* Communication with suspicious external infrastructure
* Download of executable content via HTTP
* Obfuscated JavaScript delivery
* Abuse of Windows-native binaries
* Multi-stage malware deployment

---

# DNS Investigation

## Suspicious Domain Resolution

Packet analysis identified a DNS request for:

```text
portfolio.serveirc.com
```

The DNS response resolved the domain to:

```text
62.173.142.148
```

Threat intelligence validation identified the domain as malicious and associated with malware delivery activity.

### DNS Evidence

<img width="1294" height="600" alt="1" src="https://github.com/user-attachments/assets/fe82c4ef-32aa-42a5-8fca-a05d3eaa0aa7" />

### Analyst Notes

The domain `portfolio.serveirc.com` successfully resolved to `62.173.142.148`. This infrastructure was later identified as attacker-controlled infrastructure responsible for hosting the initial malware stage.

---

# Malicious File Discovery

## HTTP Object Analysis

Using Wireshark's HTTP Object Export feature:

```text
File → Export Objects → HTTP
```

A suspicious object was identified:

| Field        | Value                    |
| ------------ | ------------------------ |
| Filename     | login.php                |
| Content Type | application/octet-stream |
| Size         | 5558 Bytes               |

The MIME type `application/octet-stream` commonly indicates binary or encoded content and is frequently observed during malware delivery operations.

### HTTP Object Evidence

<img width="1919" height="920" alt="3" src="https://github.com/user-attachments/assets/ed49978e-dee2-4419-a042-76d2d31e3dd1" />

### Analyst Notes

The file extension suggested a PHP resource; however, further analysis revealed the file was actually obfuscated JavaScript designed to execute malicious actions on the victim system.

---

# Malware Analysis

## Initial Payload Validation

The downloaded file was named:

```text
login.php
```

However, analysis revealed it was actually a JavaScript file.

### Linux Validation

```bash
file login.php
```

Output:

```text
JavaScript source
```

The use of misleading file extensions is a common evasion technique used by threat actors to disguise malicious payloads and bypass security controls.

### Evidence

<img width="1919" height="920" alt="4" src="https://github.com/user-attachments/assets/3fa2d4b7-079b-4e27-b8a2-57c788113c13" />

---

# JavaScript Deobfuscation

The extracted JavaScript was heavily obfuscated and required deobfuscation to determine its true functionality.

Analysis revealed the following behavior:

### Observed Actions

* Creates ActiveX objects
* Downloads a secondary payload
* Executes the downloaded DLL
* Deletes artifacts after execution

### Secondary Payload

```text
resources.dll
```

### Download Source

```text
soundata.top
```

### Execution Method

```text
rundll32.exe
```

### Deobfuscation Evidence

<img width="1920" height="918" alt="6" src="https://github.com/user-attachments/assets/23e706de-89d0-4dba-b785-3dcaa8febedf" />

### Analyst Notes

The script leveraged legitimate Windows functionality to download and execute additional malware while attempting to reduce forensic evidence through self-deletion.

---

# HTTP Stream Analysis

Inspection of the HTTP stream revealed the original malware delivery mechanism.

### Request

```http
GET /login.php HTTP/1.1
```

### Response Headers

```http
Content-Type: application/octet-stream
Content-Disposition: attachment; filename=allegato_708.js
```

The response confirms the file delivered was actually a JavaScript payload disguised as another file type.

### Evidence

<img width="1919" height="920" alt="7" src="https://github.com/user-attachments/assets/1b1c97ad-652c-4b9b-96fa-032f70abe8fc" />

---

# Execution Analysis

## Process Chain

The deobfuscated script leveraged:

```text
WScript.exe
```

to process and execute the malicious JavaScript.

The script subsequently launched:

```text
rundll32.exe
```

to execute the downloaded DLL payload.

### Malware Execution Flow

```text
Victim Host
      │
      ▼
portfolio.serveirc.com
      │
      ▼
login.php (Obfuscated JavaScript)
      │
      ▼
WScript.exe
      │
      ▼
resources.dll
      │
      ▼
rundll32.exe
      │
      ▼
DanaBot Execution
```

---

# File Hash Analysis

## Initial Payload

### Filename

```text
login.php
```

### SHA256

```text
847b4ad90b1daba2d9117a8e05776f3f902dda593fb1252289538acf476c4268
```

---

## Secondary Payload

### Filename

```text
resources.dll
```

### MD5

```text
e758e07113016aca55d9eda2b0ffeebe
```
<img width="1922" height="920" alt="10" src="https://github.com/user-attachments/assets/421e43c3-eb37-4e28-b479-8b234304ef06" />
<img width="1920" height="919" alt="8" src="https://github.com/user-attachments/assets/d0b2f9b2-7f75-4779-8a87-db3011d6513d" />

---

# Indicators of Compromise (IOCs)

| Type    | Indicator                                                        | Context           |
| ------- | ---------------------------------------------------------------- | ----------------- |
| IPv4    | 62.173.142.148                                                   | Malware Host      |
| Domain  | portfolio.serveirc.com                                           | Initial Access    |
| Domain  | soundata.top                                                     | Payload Delivery  |
| File    | login.php                                                        | Initial Payload   |
| File    | allegato_708.js                                                  | Downloaded Script |
| File    | resources.dll                                                    | Secondary Payload |
| SHA256  | 847b4ad90b1daba2d9117a8e05776f3f902dda593fb1252289538acf476c4268 | Initial Payload   |
| MD5     | e758e07113016aca55d9eda2b0ffeebe                                 | Secondary Payload |
| Process | WScript.exe                                                      | Script Execution  |
| Process | rundll32.exe                                                     | DLL Execution     |

---

# MITRE ATT&CK Mapping

| Tactic            | Technique ID | Technique Name                            | Observed Behavior             |
| ----------------- | ------------ | ----------------------------------------- | ----------------------------- |
| Execution         | T1059.007    | JavaScript                                | Obfuscated JS execution       |
| Execution         | T1204        | User Execution                            | User executed downloaded file |
| Defense Evasion   | T1027        | Obfuscated Files or Information           | Obfuscated JavaScript         |
| Defense Evasion   | T1218.011    | Rundll32                                  | DLL execution                 |
| Command & Control | T1071.001    | Application Layer Protocol: Web Protocols | HTTP Communication            |
| Command & Control | T1105        | Ingress Tool Transfer                     | DLL Download                  |

---

# Threat Assessment

## Potential Impact

If successfully executed, DanaBot could facilitate:

* Credential theft
* Banking information theft
* Data exfiltration
* Remote command execution
* Additional malware deployment
* Long-term persistence

The observed behavior demonstrates a multi-stage malware delivery chain designed to evade detection through obfuscation and abuse of legitimate Windows binaries.

---

# Mitigation

* [ ] Block IP address `62.173.142.148`
* [ ] Block domains `portfolio.serveirc.com` and `soundata.top`
* [ ] Search environment for identified file hashes
* [ ] Hunt for `WScript.exe` spawning `rundll32.exe`
* [ ] Quarantine affected endpoints
* [ ] Reset credentials associated with compromised hosts
* [ ] Deploy IOC detections across SIEM and EDR platforms
* [ ] Review historical DNS and proxy logs for related activity

---

# Recommendations

## Network Security

* Monitor newly observed domains
* Alert on suspicious DNS activity
* Block known malicious infrastructure

## Endpoint Security

* Restrict WScript execution where possible
* Monitor rundll32 abuse
* Alert on JavaScript execution from user-writable directories

## Threat Hunting

* Hunt for identified IOCs
* Review historical endpoint telemetry
* Investigate similar HTTP download patterns

---

# Lessons Learned

* Obfuscated JavaScript remains an effective malware delivery mechanism.
* DNS telemetry provides valuable early detection opportunities.
* Living-Off-The-Land Binaries (LOLBins) continue to be heavily abused by threat actors.
* File extension mismatches remain a strong indicator of malicious activity.

---

# Tools Used

* Wireshark
* VirusTotal
* Linux CLI
* JavaScript Deobfuscator
* MITRE ATT&CK
* Threat Intelligence Sources

---

# Skills Demonstrated

* Network Traffic Analysis
* PCAP Investigation
* DNS Analysis
* HTTP Stream Analysis
* Malware Artifact Extraction
* JavaScript Deobfuscation
* Threat Intelligence Correlation
* IOC Development
* MITRE ATT&CK Mapping
* Incident Documentation
* Threat Hunting Methodology

---

*Lab completed as part of Network Forensics and SOC Analyst training.*
