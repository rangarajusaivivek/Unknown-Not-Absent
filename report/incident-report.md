# Incident Investigation Report — NetSupport RAT Infection on DESKTOP-5OMVI3L

**Report reference:** INC-2026-1110-001 *(reference number assigned for this report only)*  
**Report version:** v1.2, 4 December 2026 (v1.0: 3 December 2026; changes in the revision history at the end)  
**Analyst:** Sai Vivek Rangaraju  
**Incident date:** 10 November 2026 (UTC)  
**Report date:** 3 December 2026  
**Incident type:** Remote Access Trojan (RAT) infection — NetSupport RAT, command-and-control over plaintext HTTP  
**Affected host:** DESKTOP-5OMVI3L — `10.11.10[.]147`, MAC `00:12:f0:e5:17:43`  
**Affected user:** `edward.winslow`  
**Status:** Investigation complete — containment, eradication, and recovery steps are a proposed plan (see Section 6), not actions that were executed

**IMPORTANT — READ FIRST: what this report is.** This report reconstructs a documented public training exercise — the Malware-Traffic-Analysis.net traffic analysis exercise of 2026-11-10, "The Lucky Turkey". **It is NOT a live production incident.** No real organisation was attacked, no real employee's machine was infected, and no containment, eradication, or recovery action described in Section 6 was actually carried out. The purpose of this report is to demonstrate the full incident-response process — triage, scoping, impact assessment, containment planning, and lessons learned — using verified evidence from a real infection capture, in the format a SOC would write for a real incident. Every fact in it comes from project 3's packet analysis of that capture (`~/workspace/your_files/wireshark-pcap-analysis-project.md`) or from the exercise's published answers document. Anything that is an inference, an attribution to the answers document, or a proposed (not executed) action is labelled as such wherever it appears.

**Verdict: CONFIRMED NETSUPPORT RAT INFECTION — HIGH severity.** A domain-joined Windows host beaconed to an external NetSupport gateway over plaintext HTTP on port 443 for 2 hours 2 minutes (125 POSTs, ~60-second intervals), after fetching its loader via PowerShell from `vericheckusgo[.]com`. No bulk data exfiltration was observed in the network traffic — but the RAT gives the attacker interactive remote control, so what the attacker *saw or did* on the host during those two hours cannot be established from network evidence alone. That distinction drives the entire response plan.

**Evidence base:** malware-traffic-analysis.net exercise 2026-11-10 — PCAP SHA-256 `b52bd2a4ec9d747266206e10df01283197cc3e8ace8af20f1c1e5fb8f0b61533` (31,077,208 bytes, 30,182 packets, 2026-11-10 18:19:52–20:24:53 UTC). Published answers: https://malware-traffic-analysis.net/2026/11/10/page2.html

**Safety note:** all attacker-controlled indicators in this report are **defanged** (`[.]`, `hxxp`) except inside detection code in Section 5, where exact values are required for the rules to function — the same convention as projects 1–3. The two malware-traffic-analysis.net links are left live because they point to a public research/training site, not to attacker infrastructure.

## 1. Objective

Write a complete, formal SOC incident investigation report for the NetSupport RAT infection analysed in project 3, and answer the questions a real incident report must answer:

1. What triggered the investigation, and what did the alert actually say?

2. What happened, in order — from first malicious step to the end of the observed activity?

3. How bad is it — severity, scope, blast radius, and impact — and what is the reasoning, not just the label?

4. What should be done about it — containment, eradication, recovery, and communication, in the order they should happen?

5. What does this incident teach the SOC about its own detection and response?

This report does **not** re-analyse the packet capture. Project 3 did that work — every headline number here was produced by scapy and cross-checked with tshark there, and verified against the exercise's published answers (all five published answers matched exactly). This report builds on that evidence and adds the incident-response layer on top: triage logic, severity reasoning, impact assessment, and a response plan. Where project 3 asked "what is in the traffic?", this report asks "what does it mean, and what do we do next?"

**Scope of this report.** One host (`DESKTOP-5OMVI3L`), one user (`edward.winslow`), one network segment (`10.11.10[.]0/24`, domain `theluckyturkey[.]com`), one observation window (2026-11-10 18:19:52–20:24:53 UTC). Nothing beyond that window is covered — the capture ends at 20:24:53 UTC while the C2 channel is still active, so the incident's actual end is unknown from this evidence. That is itself a finding (Section 6).

## 2. Tools and technologies used

| **Tool / resource** | **What it contributed to this report** |
| --- | --- |
| Project 3 — Wireshark PCAP analysis (`~/workspace/your_files/wireshark-pcap-analysis-project.md`) | The entire evidence base: host/user identification, delivery chain, C2 characterisation, timeline, beacon timing, IOC list, and the Suricata/Splunk detection content carried over into Section 5 |
| Raw capture `2026-11-10-traffic-analysis-exercise.pcap` + tshark outputs (E1–E5) | The primary evidence, referenced by ID in Section 4; one number re-verified for this report — the NetSupport POST count in `tshark_netsupport_count.txt` reads **125**, matching project 3 |
| Malware-Traffic-Analysis.net exercise page + published answers PDF (E7) | The exercise premise (the alert that started the investigation), the cross-check target for project 3, and the source of two attributed findings: the HTML page's script being flagged malicious on VirusTotal, and the `5555.mp4` file not being malicious on its own. Neither was independently verified by me — both are labelled as attributed wherever they appear |
| MITRE ATT&CK | Technique mapping for the detection rules and the incident timeline (Section 5) |
| Incident-response framing (severity matrix, IR phases) | The structure of Section 6 — severity reasoning, scope, impact, containment/eradication/recovery/communication planning, lessons learned, follow-ups |

**What was NOT done for this report:** no new packet analysis, no payload extraction, no indicator submitted to any live reputation service, no contact with any malicious host, and no response action executed. The containment, eradication, recovery, and communication steps in Section 6 are a **proposed plan** for a real incident of this shape — written so a reader can see what the response would be, and labelled as proposed throughout.

## 3. Step-by-step investigation

### Step 1 — The trigger: what fired, and when

The investigation was triggered by an alert for NetSupport RAT traffic to `93.152.209[.]36:443` — that alert is the premise of the exercise itself, and it is also exactly what the detection layer in Section 5 would produce in a real deployment. Reconstructed as a SOC triage, the alert sequence would have been:

| **#** | **Alert (as the detection layer would produce it)** | **Fires at (UTC)** | **What it means** |
| --- | --- | --- | --- |
| 1 | **DNS lookup for** `dasiiiitt[.]com` (Suricata sid 1000002) | 18:22:05.893 | An internal host resolved a domain that is a known NetSupport RAT C2 domain. This is the earliest signal — it fires ~2 seconds *before* any C2 traffic exists. |
| 2 | **HTTP POST to** `/fakeurl.htm` **with NetSupport Manager User-Agent** (Suricata sid 1000001) | 18:22:07.728 | The same host is now posting to the C2 server over plaintext HTTP on port 443. This is the confirmation, not a second suspicion — it fires on the first beacon, 0 seconds into the C2 channel. |
| 3 | **Fixed-interval beaconing** (Splunk hunting query, Section 5) | Would surface on retrospective hunt | The same host, same destination, ~60-second intervals for 2 hours. This is the behavioural confirmation that does not depend on any IOC — it catches the next RAT that changes its domain and User-Agent but keeps the metronome. |

**Why this was escalated, not closed as a false positive:** two independent signals (a known-bad DNS lookup, then an HTTP POST whose User-Agent literally identifies the software as "NetSupport Manager") point at the same host, the same external IP, within two seconds of each other. A single DNS hit can be a misconfiguration or a research lookup; a DNS hit followed by a self-identifying RAT beacon cannot. The triage decision at this point is: **confirmed malicious activity, escalate to incident response immediately** — do not wait for a third signal.

### Step 2 — Scope the host: who and what are we dealing with

Before touching the payload, the analyst establishes identity — because every later decision (isolation, credential reset, notification) depends on it:

- **Host:** `DESKTOP-5OMVI3L`, `10.11.10[.]147`, MAC `00:12:f0:e5:17:43` — established from DHCP (Discover/Request 18:19:52.691–18:19:52.747), confirmed by DNS SOA and NetBIOS announcements. (Evidence: project 3, Step 2; E2.)

- **User:** `edward.winslow` — established from Kerberos traffic: the `kerberos.CNameString contains edward` filter matches 9 frames, and a raw byte search finds the name in 7 DC-to-host packets at 18:20:14 UTC. Logon at 18:20:14, two minutes before the first malicious step. (Evidence: project 3, Step 2; E4.)

- **Environment:** LAN `10.11.10[.]0/24`, domain `theluckyturkey[.]com`, AD `THELUCKYTURKEY`, domain controller `10.11.10[.]10`, gateway `10.11.10[.]1`. The host is domain-joined and authenticated to the DC by Kerberos (machine logon `desktop-5omvi3l$` at 18:19:56). This matters for blast radius: the infected host is *inside* the trusted network, not an isolated guest device. (Evidence: project 3, Step 1.)

**What is NOT known from the network evidence, and must not be assumed:** `edward.winslow`'s privilege level (no evidence in the capture of administrative rights — treat as a standard domain user until host forensics proves otherwise); what software is installed on the host; whether the RAT established persistence (no persistence mechanism is visible in network traffic — that is a host-forensics question); and whether any other host is infected (this capture covers one segment and one window — the IOC hunt in Section 6 is how that question gets answered).

### Step 3 — Reconstruct the timeline

The full incident timeline, taken verbatim from project 3's verified timeline (Step 7) — every timestamp UTC, 2026-11-10:

| **Time** | **Event** | **Significance** |
| --- | --- | --- |
| 18:19:52 | Capture starts; DHCP — DESKTOP-5OMVI3L gets `10.11.10[.]147` | Baseline: host joins the network clean |
| 18:19:53–18:19:57 | LDAP/SMB to DC `10.11.10[.]10`; machine logon (`desktop-5omvi3l$`) | Normal domain-join activity |
| 18:19:54 | WPAD queries begin (38 total, all NXDOMAIN) | Normal noise — no WPAD server present |
| 18:20:14 | User logon — Kerberos traffic naming `edward.winslow` | The user session that will be compromised begins |
| 18:20:27 | Edge browser activity begins | Normal user browsing |
| 18:20:43–18:20:44 | DNS + TLS burst to ad domains (`crownherliving[.]com`, `wuntred[.]com`, `adsmanagertgo[.]click`, `manageradsforsites[.]com`) | Likely malvertising lure *(inference — TLS content not visible; see project 3, Step 3)* |
| **18:21:49** | **PowerShell UA GET** `vericheckusgo[.]com/` **→ 16 KB HTML page** | **First directly observable malicious step: delivery** |
| 18:21:52–18:21:58 | 11.5 MB download from `www.python.org` (TLS) | Background activity, not attributed to the attack (project 3, Step 5) |
| 18:21:59 | GET `/5555.mp4` from `96.62.224[.]200` → 6,045,311 bytes | Second file from the delivery server; not malicious on its own *(per published answers)* |
| 18:22:05 | DNS `dasiiiitt[.]com` → `93.152.209[.]36` | C2 domain resolved — the alert in Step 1 fires here |
| **18:22:07** | **First SYN to** `93.152.209[.]36:443` **; first POST** `CMD=POLL` **— C2 starts** | **Infection confirmed: 18 seconds after delivery, 2h02m of beaconing begins** |
| 18:22:07–18:22:08 | Server replies twice (`NetSupport Gateway/1.92`); then ACKs only | The gateway goes quiet — the signal from here on is outbound only |
| 18:22:08–20:24:25 | 60-second `CMD=ENCD` beacons, same TCP stream, 125 POSTs total | The dwell: 2 hours of attacker access |
| 18:30 onward | Legitimate Windows Update / Defender traffic interleaved | Normal activity continues alongside the infection — the user keeps working |
| 20:24:53 | Capture ends — C2 channel still active | **The incident's actual end is unknown from this evidence** |

**Three timeline facts that shape the response:**

1. **Delivery to C2 took 18 seconds.** From the PowerShell fetch (18:21:49) to the first C2 SYN (18:22:07) is 18 seconds. There was no meaningful window in which to catch this *before* the RAT phoned home — detection has to fire on the C2 channel itself, not on a pre-infection stage.

2. **The infection was active for the entire remaining capture.** C2 ran from 18:22:07 to 20:24:25 and was still going when the capture ended. Any response plan must assume the attacker had the full 2 hours, and that the channel was still open at the end of observation.

3. **Normal activity continued throughout.** Windows Update, Defender definitions, Edge browsing, and Microsoft telemetry all run alongside the beacons. The infection did not break the host or alert the user — which is exactly why a RAT is dangerous: nothing on the desktop says anything is wrong.

### Step 4 — Characterise the C2 channel (what the attacker had)

From project 3, Step 6 — the facts that determine impact:

- **Protocol:** plaintext HTTP, not TLS, on port 443. First client payload is `POST http://93.152.209[.]36/fakeurl.htm HTTP/1.1`, User-Agent `NetSupport Manager/1.3`. No SNI, no certificate, no TLS anywhere on the flow. A TLS-based detection rule would miss this entirely.

- **Volume:** 256 packets on a single TCP connection (stream 132). Client→C2: 128 packets / 36,172 bytes. C2→client: 128 packets / 7,450 bytes, almost all bare ACKs — the server sent only **2 HTTP responses**, both in the first second (`Server: NetSupport Gateway/1.92 (Windows NT)`).

- **Cadence:** 125 POSTs — 1× `CMD=POLL` (first, `INFO=1 ACK=1`, 218 bytes) and 124× `CMD=ENCD` (opaque encoded blobs). After an initial burst of 5 packets in the first second, one post every **~60 seconds (median gap 60.1 s, range 60.0–60.3 s)**. 122 of the 124 ENCD posts carry the identical 252-byte body — the heartbeat. *(v1.2 correction, Appendix 2, R9: in the real capture those 122 requests carry a 232-byte TCP payload with a 36-byte body; 252 bytes is the TCP segment including its 20-byte header.)*

- **What the attacker could do:** NetSupport is a remote-control tool — screen viewing, remote control, file transfer, command execution. The capture shows check-ins, not file transfers, and 36 KB of upload over 2 hours is beacon-sized, not data theft. But the *capability* was present for the full 2 hours, and the capture cannot show what the attacker did interactively. That gap between "what we observed" and "what was possible" is the core of the impact assessment in Section 6.

### Step 5 — Rule out the distractors

A good investigation records what was *not* the attack, so the report is not later re-opened on a false lead:

- **The 11.5 MB python.org download (18:21:52–58)** is the largest single flow in the capture and sits inside the infection window — but its SNI is a legitimate site, it starts *after* the PowerShell delivery request, and the C2 channel starts after the vericheckusgo[.]com downloads, not after this one. Recorded as background activity, not attributed. (Project 3, Step 5.)

- **The 38 NXDOMAIN WPAD queries** are normal Windows auto-discovery with no WPAD server present. Noise.

- **Windows Update / Defender traffic from 18:30 onward** is legitimate (Windows-Update-Agent, Microsoft-Delivery-Optimization, Microsoft-CryptoAPI user-agents; 200/206/304 responses). Noise — but useful: it proves the host's update mechanism was working, which matters for the recovery plan.

- **The four ad domains** are associated with the infection window by timing only (1.5-second burst, 18:20:43–44, immediately before delivery). Their TLS content is not visible, so they are listed as the *likely* lure, not a proven one. *(Inference.)*

### Step 6 — Verdict

**Confirmed NetSupport RAT infection on DESKTOP-5OMVI3L, user** `edward.winslow` **, active 18:22:07–20:24:25 UTC (at least 2h02m), delivered via PowerShell fetch from** `vericheckusgo[.]com` **, C2 to** `93.152.209[.]36:443` **(** `dasiiiitt[.]com` **).** Every element of the verdict is directly observed in the traffic except the malicious nature of the HTML page's script, which is attributed to the published answers document's VirusTotal finding. No lateral movement was observed in the network evidence; no bulk exfiltration was observed; the attacker's interactive activity, if any, is not visible in network traffic and is therefore **unknown, not absent**.

## 4. Screenshots and evidence

No screenshots were fabricated for this report. The evidence is the packet capture and the analysis outputs from project 3, referenced by ID below. The incident-report exhibits (Exhibits A–D) are described precisely so each can be produced from the existing evidence when the report is published — they are not claimed to exist yet.

**Evidence carried over from project 3 (by ID — full descriptions in project 3, Section 4):**

| **#** | **Evidence** | **Location / status** |
| --- | --- | --- |
| E1 | Raw capture `2026-11-10-traffic-analysis-exercise.pcap` (31,077,208 bytes, 30,182 packets) | `~/workspace/wireshark-project/2026-11-10-traffic-analysis-exercise.pcap` — SHA-256 `b52bd2a4ec9d747266206e10df01283197cc3e8ace8af20f1c1e5fb8f0b61533` |
| E2 | Protocol hierarchy (tshark `-z io,phs`) | `~/workspace/wireshark-project/tshark_proto_hierarchy.txt` |
| E3 | Full HTTP request list (tshark) | `~/workspace/wireshark-project/tshark_http_requests.txt` — includes the PowerShell delivery GET and the 125 NetSupport POSTs |
| E4 | Kerberos `edward.winslow` filter output (tshark) | `~/workspace/wireshark-project/tshark_kerberos_edward.txt` — 9 frames |
| E5 | NetSupport POST count (tshark) — 125 | `~/workspace/wireshark-project/tshark_netsupport_count.txt` — re-verified for this report: reads **125** |
| E6 | Analysis scripts + text outputs (scapy) | `~/workspace/wireshark-project/analyze_overview.py`, `analyze_deep.py`, `analyze_deep2.py`, `analyze_deep3.py`, `analyze_deep4.py`, `overview.txt`, `deep_dive.txt`, `deep_dive2.txt`, `deep_dive3.txt`, `deep_dive4.txt` |
| E7 | Exercise page + answers PDF | https://malware-traffic-analysis.net/2026/11/10/ — exercise `index.html`, answers `page2.html` + answers PDF (`~/workspace/wireshark-project/2026-11-10-traffic-analysis-exercise-answers.pdf`, `answers.txt`) |

**Additional exhibits for this incident report (described precisely — to be produced from the evidence above, not yet captured):**

> **Status (v1.1):** Exhibits A–D have been produced from the evidence above and are in **Appendix 1**. Exhibit D was corrected in v1.2 (Appendix 2, R8).

- **Exhibit A — Incident timeline graphic.** A horizontal timeline from 18:19:52 to 20:24:53 UTC built from the table in Section 3, Step 3: host join and user logon in green (normal), the malvertising burst in amber (inferred lure), delivery at 18:21:49 and C2 start at 18:22:07 in red, the 2-hour beaconing bar in red, and the capture end marked "C2 still active — end unknown". This is the one exhibit a manager will actually read.

- **Exhibit B — C2 flow diagram.** `DESKTOP-5OMVI3L (10.11.10[.]147)` → single TCP connection, stream 132 → `93.152.209[.]36:443` (`dasiiiitt[.]com`), annotated with: 125 POSTs, `POST /fakeurl.htm`, UA `NetSupport Manager/1.3`, 60.1 s median gap, 36,172 bytes up / 7,450 bytes down, 2 server responses then ACKs only. A second, smaller flow: host → `96.62.224[.]200` (`vericheckusgo[.]com`) for delivery. The diagram's point is the shape of the channel — one long-lived connection, tiny outbound volume, almost nothing inbound — which is what a beacon looks like.

- **Exhibit C — Scope diagram.** The infected host and user in the centre; the DC (`10.11.10[.]10`), gateway (`10.11.10[.]1`), and the `10.11.10[.]0/24` segment around it; the two external IOCs outside the boundary. Unknowns drawn as dashed lines: whether the RAT reached any other host (no evidence either way in this capture), and what the account could access (privileges unknown). A scope diagram that shows its own unknowns is more honest than one that pretends the boundary is known.

- **Exhibit D — Alert triage flowchart.** DNS alert (18:22:05) → HTTP alert (18:22:07) → host identification → timeline reconstruction → verdict → containment. Each box annotated with the evidence that satisfies it (E3, E4, E5) and the decision it supports. This is the exhibit that shows *how the SOC thought*, not just what it found — and it is the one most useful to an interviewer.

**Chain of custody note (for the exercise context):** the PCAP was downloaded from a public training site, extracted with the site's published password scheme, and hashed on receipt (SHA-256 recorded above and in project 3). No evidence was altered after download. In a real incident this section would record who handled the evidence and where it is stored; here the point is that the habit — hash on receipt, record the hash, work from copies — is demonstrated even on training data.

## 5. Detection queries or rules

<div class="banner" markdown="1">

**Superseded detection content — read Appendix 2 before using anything in this section.** The rules and queries below are reproduced exactly as first published (v1.0), because the report records what the detection layer was. Testing them afterwards found faults: **Splunk query 2 cannot see this beacon** (Appendix 2, R1), **sid 1000002 matches lookalike domains** (R2), **both C2 rules fail once the User-Agent changes** (R3), and **Splunk query 1's exact `uri` match can miss absolute-form requests** (R4). The corrected, tested versions are in Appendix 2 and in [detection-as-code](https://github.com/rangarajusaivivek/detection-as-code) (PR #3, with CI).

</div>

### The detection layer (carried over from project 3, Section 5)

These are the rules that would have fired the alerts in Section 3, Step 1. They are reproduced here so this report is self-contained as a detection record; the full rationale for each clause is in project 3.

**Suricata rule 1 — NetSupport RAT C2 over HTTP (sid 1000001).** Fires on the first beacon, 0 seconds into the C2 channel. Deliberately does **not** match on destination port — the traffic is on 443, and a port-443-only rule would be the wrong lesson. A `tls`-based rule would miss this traffic entirely, because there is no TLS.

```
alert http any any -> any any (
  msg:"MALWARE [NetSupport RAT] HTTP POST to fakeurl.htm with NetSupport Manager UA";
  flow:established,to_server;
  http.method; content:"POST";
  http.uri; content:"/fakeurl.htm";
  http.user_agent; content:"NetSupport Manager";
  classtype:trojan-activity;
  sid:1000001; rev:1;
  reference:url,malware-traffic-analysis.net/2026/11/10/index.html;
)
```

**Suricata rule 2 — DNS lookup for the C2 domain (sid 1000002).** Fires ~2 seconds before the first C2 packet, at the DNS lookup stage. The same pattern covers the delivery domain (`vericheckusgo[.]com`) — add it as a second content match or a companion rule.

```
alert dns any any -> any any (
  msg:"MALWARE [NetSupport RAT] DNS lookup for dasiiiitt.com (C2 domain)";
  dns.query; content:"dasiiiitt.com"; nocase; endswith;
  classtype:trojan-activity;
  sid:1000002; rev:1;
  reference:url,malware-traffic-analysis.net/2026/11/10/index.html;
)
```

**Splunk query 1 — NetSupport beacons in Zeek/HTTP logs.** Fires on the same two indicators as the Suricata rules (URI `/fakeurl.htm` or User-Agent `NetSupport Manager*`).

```
index=network sourcetype="zeek:http"
    (uri="/fakeurl.htm" OR user_agent="NetSupport Manager*")
| stats count, earliest(_time) AS first_seen, latest(_time) AS last_seen,
    values(dest_ip) AS c2_ips, values(host) AS http_hosts
    by src_ip, user_agent, uri
| eval duration_min=round((last_seen-first_seen)/60, 1)
| sort -count
```

**Splunk query 2 — fixed-interval beaconing (the behavioural hunting query).** Catches the next RAT that changes its domain and User-Agent but keeps the metronome. **Labelled as a candidate, not a validated production rule** — in a real network it needs tuning and an allowlist (software updaters and telemetry also beacon). Query 1 is the high-confidence one; query 2 is the hunting query.

```
index=network sourcetype="zeek:conn" dest_port=443
| bucket _time span=60s
| stats count AS reqs, sum(orig_bytes) AS up_bytes by src_ip, dest_ip, _time
| where reqs >= 1 AND up_bytes < 2000
| stats count AS intervals_hit, values(_time) AS times by src_ip, dest_ip
| where intervals_hit >= 20
| sort -intervals_hit
```

### MITRE ATT&CK mapping (only what was actually observed — from project 3)

| **Technique** | **ID** | **How it appears in this incident** |
| --- | --- | --- |
| Drive-by Compromise | **T1189** | Malvertising burst (4 ad domains, 18:20:43–44) immediately before delivery — *inference, TLS content not visible* |
| PowerShell | **T1059.001** | Delivery request carries User-Agent `WindowsPowerShell/5.1.26100.971` — observed |
| Ingress Tool Transfer | **T1105** | 16 KB HTML page + 6 MB `5555.mp4` retrieved from `vericheckusgo[.]com` / `96.62.224[.]200` — observed |
| Application Layer Protocol: Web Protocols | **T1071.001** | C2 over plaintext HTTP POSTs to `93.152.209[.]36:443` — observed, 125 POSTs over 2h02m |
| Obfuscated Files or Information | **T1027** | `CMD=ENCD` payloads are opaque encoded blobs (one value repeated 122×) — observed |
| Remote Access Software | **T1219** | NetSupport Manager client beaconing to a NetSupport Gateway — observed in UA + server banner |

### Alert-triage logic — what fires first, what the analyst checks next

This is the part project 3 did not cover: the *order* of the triage, written as the procedure the on-call analyst follows when these alerts fire.

**Triage step 1 — Validate the earliest alert (DNS, ~18:22:05).** Check: which internal host resolved the domain? Is the domain on a threat feed, or is this the first time it has been seen? Did the host make a connection to the resolved IP afterwards? In this incident the answers are: `10.11.10[.]147`, the domain is a known NetSupport C2 domain, and yes — a connection follows 2 seconds later. A DNS-only hit with no follow-on connection would be a lower-priority hunt, not an incident.

**Triage step 2 — Confirm with the HTTP alert (~18:22:07).** Check: is the traffic actually HTTP, or is the rule matching on something else? What is the User-Agent? Is the pattern repeating? Here the answers are decisive: plaintext HTTP on port 443, UA `NetSupport Manager/1.3`, and the POSTs repeat every 60 seconds. Two independent signals, same host, same IP, two seconds apart — this is confirmation, and the triage moves to incident response.

**Triage step 3 — Scope before diving deeper.** Identify the host and user (DHCP + Kerberos, as in Section 3, Step 2), then hunt the IOCs historically: has any other host resolved `dasiiiitt[.]com` or `vericheckusgo[.]com`, or posted to `/fakeurl.htm`? Has this host contacted either IP before today? In this exercise the capture covers one host and one window, so the hunt is a procedure to run, not a result to report — the report records the hunt as a required follow-up (Section 6), not as a completed check.

**Triage step 4 — Decide severity and escalate.** Apply the severity reasoning in Section 6. A confirmed interactive RAT on a domain-joined host is HIGH and goes to incident response immediately — it does not wait for the next shift, and it does not wait for evidence of data theft, because the *capability* for data theft is already established.

**Escalation criteria — when this incident gets worse:**

- A second host matches any IOC → scope expands; severity stays HIGH but the incident becomes multi-host, and the response scales to a coordinated containment.

- Evidence of lateral movement (new host, new credentials, SMB/PSExec-style activity from the infected host) → severity rises to **Critical**, and the investigation becomes an enterprise-wide hunt.

- Evidence of bulk exfiltration or of access to sensitive data (file access logs, DLP alerts, large uploads) → severity rises to **Critical** and the data-breach process starts (legal, compliance, notification assessment).

- None of these were observed in this capture. The criteria are written here so the next analyst knows exactly what would change the call.

## 6. Findings and recommendations

### Severity classification: HIGH

**Assigned severity: HIGH.** The reasoning, in the open, because a severity label without its reasoning is not defensible in a review:

| **Factor** | **Observation** | **Pulls severity** |
| --- | --- | --- |
| Malicious activity confirmed? | Yes — NetSupport RAT C2, self-identifying User-Agent, 125 beacons | Up |
| Attacker capability | Interactive remote control (NetSupport: screen, control, file transfer, commands) | Up |
| Duration of access | 2h02m continuous, still active at end of observation | Up |
| Scope | One host, one user | Down |
| Lateral movement observed? | None in network evidence | Down |
| Bulk exfiltration observed? | None — 36 KB C2 upload over 2 hours | Down |
| Data accessed? | **Unknown** — interactive access cannot be ruled out from network traffic | Up (uncertainty) |
| Account privilege | Unknown from this evidence; treated as standard domain user until proven otherwise | Neutral |

**Why not Critical:** Critical requires either wider scope (multiple hosts), observed lateral movement, observed bulk exfiltration, or compromise of a privileged account. *(v1.2 note, Appendix 2, R8: this conflicts with the escalation criteria in Section 5, which keep a second host at HIGH as a multi-host incident. The escalation criteria are the adopted rule; multiple hosts alone do not make this Critical.)* None of those is present in the evidence. Assigning Critical on a single host with no observed exfiltration would inflate the label and train the organisation to ignore it.

**Why not Medium:** Medium is for a blocked attempt, a low-confidence detection, or a threat with no established access. Here the attacker *had* interactive access to a domain-joined host for two hours. A Medium label would understate a confirmed RAT and delay the response that a RAT requires.

**The severity is HIGH because of capability plus uncertainty, not because of observed damage.** The observed damage is small (no exfiltration, no lateral movement, one host). The capability is large (full remote control) and the uncertainty is real (we cannot see what the attacker did interactively). HIGH is the honest label for "confirmed access, unknown extent". If host forensics later shows the attacker did nothing beyond beaconing, the severity can be revised down in the final report — and if it shows file access or credential theft, it goes up. The report records the reasoning so the revision is traceable.

### Scope and blast radius

**Confirmed scope: one host, one user.** `DESKTOP-5OMVI3L` (`10.11.10[.]147`), user `edward.winslow`, on the `10.11.10[.]0/24` segment. That is the full extent of what the network evidence shows.

**Potential blast radius — what that user and host could reach:** this is where the report must be careful, because the capture does not answer it. What is known: the host is domain-joined, it authenticated to the DC by Kerberos, and it carried on normal LDAP/SMB traffic to the DC during the window. What is **not** known: `edward.winslow`'s group memberships and privileges, which file shares or systems the account can access, whether the RAT harvested credentials (no credential-theft traffic is visible, but NetSupport's interactive access would not necessarily produce network-visible credential theft), and whether any other host in the environment is infected (this capture covers one segment and one window).

The honest statement of blast radius is therefore: **confirmed — one host; potential — whatever** `edward.winslow` **'s credentials can reach, until host forensics and AD log review bound it.** The containment plan below is built on that statement: isolate the one confirmed host, reset the one confirmed account, and *hunt* for the rest rather than assuming there is nothing else.

### Impact assessment

**Data exposure: no bulk exfiltration observed; interactive access not excludable.** The numbers: C2 upload 36,172 bytes over 2 hours — beacon-sized. The largest uploads from the host in the window were Microsoft telemetry (98,781 bytes) and Google (80,613 bytes) — both legitimate. There is no large outbound transfer to any attacker-controlled destination. On network evidence alone, no data left the organisation in bulk.

But that sentence must be followed immediately by its limit: **NetSupport gives the attacker a live desktop session.** In two hours, an interactive attacker could view files, read emails, open internal applications, run commands, and copy small amounts of data — none of which would necessarily appear as a bulk transfer in network traffic, and none of which this capture can rule out. So the impact assessment is two-part, and both parts belong in the report:

- **What we can say:** no bulk data exfiltration was observed; no lateral movement was observed; no other host was observed to be infected.

- **What we cannot say:** that no data was accessed, that no credentials were harvested, or that the attacker did nothing beyond beaconing. Those are host-forensics and log-review questions, not network questions.

**Operational impact:** the host itself kept working normally throughout — Windows Update, Defender, browsing, and telemetry all continued. The impact is not downtime; it is the compromise of a trusted endpoint inside the network. The business impact is therefore a security impact (a foothold inside the trust boundary for 2+ hours), not an availability impact.

**What this does NOT prove:** it does not prove a data breach (no exfiltration observed); it does not prove the wider environment is clean (one segment, one window); and it does not prove the attacker was idle (interactive access is invisible here). A report that claims any of those three things would be overstating its evidence.

### Containment plan (proposed — not executed)

Ordered. The order matters: cut the attacker's access first, then remove their foothold, then deal with the credentials — resetting credentials while the RAT is still live risks the attacker observing the reset.

1. **Block the IOCs at the network edge (immediate).** Block `dasiiiitt[.]com` and `93.152.209[.]36` and `vericheckusgo[.]com` and `96.62.224[.]200` at the proxy and DNS layers (validate the blocks first — the C2 and delivery indicators are confirmed malicious by direct observation; the four ad domains are suspected lure infrastructure by timing only and should be blocked on suspicion, not treated as confirmed). This cuts the C2 channel even before the host is touched.

2. **Isolate the host from the network (immediate, after step 1).** Remove `DESKTOP-5OMVI3L` from the network — disable its switch port or quarantine it in the NAC, rather than shutting it down. Keep it powered on: shutting down loses volatile memory evidence, and the RAT's persistence mechanism is still unknown.

3. **Hunt the IOCs across the estate (same day).** Historical search: any host that resolved `dasiiiitt[.]com` or `vericheckusgo[.]com`, posted to `/fakeurl.htm`, or connected to either IP. Any match becomes a new in-scope host and follows the same containment. A hunt with zero additional hits is itself a finding — it bounds the scope.

4. **Reset** `edward.winslow` **'s credentials and revoke sessions (after isolation).** Password reset plus revocation of active Kerberos tickets and sessions, so any session the attacker holds dies with the reset. Review the account's recent authentication history for logons from unusual hosts or at unusual times.

5. **Preserve evidence.** Image the host's disk and capture memory *before* any cleaning starts. The PCAP (E1) is already preserved with its hash; the host image and memory capture complete the evidence set.

### Eradication plan (proposed — not executed)

1. **Re-image the host.** A RAT with 2 hours of interactive-access capability cannot be cleaned by killing a process or deleting a file — the persistence mechanism is unknown, and NetSupport can reinstall itself from a scheduled task, a service, or a registry run key. Full re-image from a known-clean build is the only defensible eradication. (This is project 3's recommendation, carried over unchanged.)

2. **Identify the persistence mechanism during forensics** (autoruns, scheduled tasks, services, registry run keys, WMI subscriptions) and record it, so the next detection can look for it — but do not let the search delay the re-image. The re-image happens on the schedule; the forensics findings feed the follow-up actions.

3. **Remove the delivery vector's foothold:** confirm the malicious script's artefacts are gone with the re-image, and check whether the user downloaded anything else from the delivery domain in the same window (the two observed files are the HTML page and the `5555.mp4`; the mp4 is not malicious on its own per the answers document, but it came from the same server and goes with the re-image).

4. **Validate the blocks and rules:** confirm the Suricata rules (Section 5) fire on a replay of the PCAP in the test environment, and confirm the DNS blocks resolve to the block page. A rule that has never been tested against the traffic it is meant to catch is a hope, not a control.

### Recovery plan (proposed — not executed)

1. **Return the host to service from the clean image**, with the user's data restored from a known-clean backup (not from the infected host's disk).

2. **Re-issue credentials** for `edward.winslow` (already reset in containment) and confirm the user can sign in and work normally.

3. **Enhanced monitoring for 30 days** on the rebuilt host and on the user account: the beaconing hunt query (Section 5, query 2) run daily, plus alerting on any repeat of the IOCs. Thirty days is a recommendation, not a standard — it covers the window in which a missed persistence mechanism or a second infection would most likely re-appear.

4. **Close the incident** only when: the host is re-imaged and back in service, the IOC hunt has returned no additional hosts, the credentials are reset, and the monitoring period has run without a repeat. The report is then updated to a final version recording the actual outcomes.

### Communication plan (proposed — not executed)

This is a training reconstruction, so none of these notifications happened. The plan below is what the communication *would* be, written so the report demonstrates the skill. Owners are roles, not invented names.

| **When** | **Who is told** | **What they are told** | **Owner (role)** |
| --- | --- | --- | --- |
| T+0 — on confirmation (18:22-ish in a live response) | SOC lead; IT operations | Confirmed RAT on DESKTOP-5OMVI3L, user edward.winslow, C2 active — isolation and IOC blocks starting now | SOC analyst (on-call) |
| T+0–1 hour | The user (`edward.winslow`) | Stop using the host; do not power it off; IT will collect it; your password will be reset and you will be issued a new one. No blame, no technical detail beyond what they need to do. | IT operations / service desk |
| T+0–1 hour | Identity / AD administration | Credential reset + session revocation for `edward.winslow`; review the account's recent logons | SOC lead |
| Same business day | IT management / CISO | One-page summary: what happened, severity HIGH and why, scope (one host), what is being done, what is still unknown (interactive activity, blast radius pending forensics), and when the next update comes | SOC lead / incident commander |
| Post-containment | All staff (if the lure warrants it) | Short awareness note: the malvertising lure and the PowerShell delivery — what to watch for, without naming the user | Security awareness (role) |
| After recovery | Incident review attendees (SOC, IT ops, identity, management) | Lessons-learned review: detection gaps, what worked, what to change — feeding the follow-up actions below | SOC lead |

**What is NOT communicated, and why:** the user's name is not shared beyond the response team (privacy); the IOCs are not broadcast to all staff (they belong in the SOC and at the edge, not in an all-hands email); and no external party is notified — on the evidence in this report there is no observed data breach and no regulatory notification trigger. If forensics later shows data was accessed, that assessment changes and the notification question is re-opened with legal/compliance, not decided by the SOC alone.

### Lessons learned (organisational — from this incident)

1. **A port number is not a protocol — and the detection stack proved it.** The C2 channel ran on port 443 with no TLS at all. Any detection that keys on "TLS on 443" or that only inspects TLS handshakes would have missed 125 beacons over two hours. The lesson is a rule-writing standard: match on the application protocol actually observed (HTTP method + URI + User-Agent), never on the port.

2. **The earliest signal was DNS, and it fired 2 seconds before the damage started.** The DNS lookup for `dasiiiitt[.]com` preceded the first C2 packet. DNS-layer detection and blocking is the cheapest early warning this incident offers, and it belongs in the detection set alongside the HTTP rule — not as an afterthought.

3. **A PowerShell User-Agent on an outbound HTTP request is a high-value signal.** Browsers do not identify as PowerShell. The delivery tell (18:21:49) was visible in plain text in the very first malicious packet. Hunting for non-browser User-Agents on outbound HTTP is a cheap, high-yield rule the SOC did not have.

4. **Beaconing detection must not depend on IOCs.** The 60-second regularity is detectable without knowing the domain, the IP, or the User-Agent. The hunting query (Section 5, query 2) exists because the next campaign will change all three IOCs and keep the metronome.

5. **The server going quiet is itself a signal — and a gap.** After two replies the gateway only ACKed for two hours. A SOC that watches for suspicious *responses* would see almost nothing inbound for the whole incident. Detection and triage must be built around the outbound pattern, not the inbound one.

6. **The capture ended with the incident still active.** The observation window closed at 20:24:53 UTC with the C2 channel running. An incident report must state plainly when its evidence ends, and the response plan must assume the activity continued past that point until containment proves otherwise.

7. **Two hours of dwell on a single host is a detection-speed problem, not just a malware problem.** The RAT was active for the full capture window. Whether the alert fired at 18:22 or hours later is unknown from this evidence — but the exercise's structure (an alert *about* the traffic, investigated after the fact) is a reminder that detection without a fast triage path is only half the control. The triage procedure in Section 5 exists to close that gap.

### Follow-up actions

| **#** | **Action** | **Owner (role)** | **Target** | **Why** |
| --- | --- | --- | --- | --- |
| 1 | Deploy Suricata rules 1000001 + 1000002 (Section 5) to production IDS, and validate them against a replay of the PCAP | SOC / detection engineering | Within 1 week of the incident review | The rules exist and are written for this traffic; untested rules are not controls |
| 2 | Deploy the DNS block for `dasiiiitt[.]com`, `vericheckusgo[.]com`, and their IPs at the proxy/DNS layers; add the four ad domains as suspected (validate before blocking) | Network security / SOC | Immediate (containment) | Cuts the C2 channel and the delivery domain |
| 3 | Run the historical IOC hunt across the estate (DNS logs, proxy logs, Zeek) and record the result — including a zero-hit result | SOC | Same day as containment | Bounds the scope; an unrecorded hunt is an unanswered question |
| 4 | Re-image DESKTOP-5OMVI3L from a known-clean build; restore user data from clean backup | IT operations | Within 1 week | Only defensible eradication for a RAT with 2h interactive access |
| 5 | Reset `edward.winslow` credentials, revoke sessions, review the account's logon history | Identity / AD administration | Same day as containment | Closes the credential-exposure path the network evidence cannot rule out |
| 6 | Host forensics on the preserved image: persistence mechanism, files created/modified in the window, any credential access | Forensics / SOC | Within 2 weeks | Answers the open questions (blast radius, data accessed) that network evidence cannot |
| 7 | Build the PowerShell User-Agent hunting query and the beaconing hunting query (Section 5, query 2) into the regular hunt schedule; tune with an allowlist | SOC / detection engineering | Within 2 weeks | The two behavioural detections this incident justifies |
| 8 | Short user-awareness note on the malvertising lure (no user named) | Security awareness (role) | Within 2 weeks | The delivery path was a lure, not a vulnerability — awareness is the control for it |
| 9 | Update the incident report to a final version recording actual outcomes (forensics findings, hunt results, monitoring period) | SOC lead | After the 30-day monitoring period | A report that is never closed is a report that never proves the incident ended |

*Targets are recommendations for a real response to an incident of this shape, not deadlines that were met — this is a training reconstruction and no action was executed.*

### IOC list (condensed — full list with caveats in project 3, Section 6)

All defanged. The C2 and delivery indicators are confirmed malicious by direct observation; the four ad domains are associated by timing only.

| **Indicator** | **Type** | **Role** |
| --- | --- | --- |
| `93.152.209[.]36` | IPv4 | NetSupport RAT C2 server (port 443, plaintext HTTP) |
| `dasiiiitt[.]com` | Domain | C2 domain → `93.152.209[.]36` |
| `96.62.224[.]200` | IPv4 | Delivery server (`vericheckusgo[.]com`) |
| `vericheckusgo[.]com` | Domain | Delivery domain (PowerShell fetch + mp4 download) |
| `hxxp://93.152.209[.]36/fakeurl.htm` | URL | C2 endpoint (POST target) |
| `NetSupport Manager/1.3` | User-Agent | RAT client identifier (all 125 beacons) |
| `NetSupport Gateway/1.92 (Windows NT)` | Server banner | RAT gateway identifier (2 responses) |
| `crownherliving[.]com`, `wuntred[.]com`, `adsmanagertgo[.]click`, `manageradsforsites[.]com` | Domains | Suspected malvertising lure *(inference — timing only)* |
| `10.11.10[.]147` / `DESKTOP-5OMVI3L` /`00:12:f0:e5:17:43` | Internal host | Infected host (for scoping, not blocking) |
| `edward.winslow` | Username | Logged-on user (for scoping, not blocking) |

## 7. What you learned

These are incident-response lessons — distinct from project 3's network-analysis lessons (a port is not a protocol; regularity is a signal; reassembly matters). Those were about reading traffic. These are about running an incident.

- **Triage order matters more than triage speed.** The correct order in this incident was: validate the earliest alert, confirm with the second signal, scope the host and user, *then* reconstruct the timeline. Reversing that order — diving into the payload before knowing whose machine it is — produces a technically interesting report that cannot drive a response, because every containment step needs a host and a user first.

- **Severity is about capability plus uncertainty, not about observed damage.** The observed damage here is small: no exfiltration, no lateral movement, one host. The severity is HIGH anyway, because the attacker had interactive remote control for two hours and the network evidence cannot show what they did with it. Learning to assign severity on capability and uncertainty — and to write the reasoning down so it can be revised when forensics lands — is the difference between a severity label and a severity judgement.

- **"No exfiltration observed" is not "no data accessed".** This is the single most important sentence in the report, and the easiest one to get wrong under pressure. Network evidence can prove a bulk transfer happened; it cannot prove an interactive attacker read nothing. The impact assessment must carry both halves — what was observed and what cannot be excluded — or it will mislead whoever reads it.

- **Containment has an order, and the order is a decision.** Block the IOCs, isolate the host, hunt the estate, then reset the credentials. Resetting credentials while the RAT is still live risks the attacker watching the reset; isolating before blocking risks the attacker noticing the isolation and acting first. There is no order with zero risk — the skill is choosing one, stating why, and recording it so it can be defended.

- **A report must show its own unknowns.** This report's scope diagram has dashed lines, its impact assessment has a "cannot say" paragraph, and its severity reasoning has an explicit "revise when forensics lands" clause. That is not hedging — it is the difference between a report that is useful to the next person and one that has to be re-opened the moment a new fact appears.

- **Write the timeline first, then write the narrative.** The timeline (Section 3, Step 3) is the skeleton of the whole report: severity, impact, containment, and lessons all hang off it. An incident report written without a verified timeline is an opinion piece; one written from a timeline is evidence.

- **The communication plan is part of the response, not an afterthought.** Who is told what, and when, is a decision with real consequences — telling the user too late leaves them working on a compromised host; telling everyone too much leaks the user's name and the IOCs. Writing the plan into the report, with owners as roles, is what makes it executable instead of aspirational.

- **A training exercise is a legitimate incident to report — if you say so.** The discipline this project practised is not pretending a PCAP is a production breach; it is doing the full response process honestly on documented evidence, labelling what is reconstructed, what is attributed, what is inferred, and what was never executed. That labelling is itself the skill being demonstrated.

<div class="landscape" markdown="1">

## Appendix 1 — Exhibits A–D

Section 4 described these exhibits as *to be produced, not yet captured*. They were produced on 3 December 2026 using only figures already in this report; they are diagrams, not screenshots. Attacker indicators are defanged throughout. Exhibit D was corrected in v1.2 (Appendix 2, R8) and Exhibit B in v1.2 (R9).

<div class="ex" markdown="1">

### Exhibit A — Incident timeline

Two panels: the first 2 min 20 s hold eleven events, and the remaining two hours hold one long beacon.

![Exhibit A — incident timeline](../exhibits/Exhibit_A.png)

</div>

<div class="ex" markdown="1">

### Exhibit B — C2 flow diagram

Two flows from the host: the short delivery flow and the long-lived C2 channel. Bytes per direction are drawn to scale.

![Exhibit B — C2 flow diagram](../exhibits/Exhibit_B.png)

</div>

<div class="ex" markdown="1">

### Exhibit C — Scope diagram

Solid lines are what the capture shows; dashed lines are what it cannot show. The unknowns are drawn on purpose.

![Exhibit C — scope diagram](../exhibits/Exhibit_C.png)

</div>

<div class="ex" markdown="1">

### Exhibit D — Alert triage flowchart

How the SOC thought, not just what it found. Each box carries the evidence ID that satisfies it and the decision it supports. **v1.2:** a second host no longer leads to Critical. It stays HIGH as a multi-host incident, per the escalation criteria in Section 5.

![Exhibit D — alert triage flowchart](../exhibits/Exhibit_D.png)

</div>

---

## Appendix 2 — Detection self-review

**Dates:** 3 December 2026 (v1.1, R1–R8), 4 December 2026 (v1.2: R9 and the real-capture cross-check) · **Scope:** the detection content in Section 5, the detection-related follow-ups in Section 6, and the exhibits · **Reviewer:** report author

> **Why this appendix exists.** Section 6 says that "a rule that has never been tested against the traffic it is meant to catch is a hope, not a control." This appendix applies that standard to the report's own rules. The Suricata rules were run in Suricata 7.0.3, and the Splunk hunt logic was reproduced in Python because Splunk was not available. Both were first tested against **synthetic test captures** that copy the documented shape of the C2 traffic. Those captures are test fixtures, **not evidence**, and they change none of the incident facts in Sections 3–6. In v1.2, the beaconing hunt was also run on the **real capture's** 125 request times, and the rules were compared with equivalent rules that were run on the real capture (see *Real-capture cross-check* below).

### Findings

| # | Severity | Finding | Fix | Test result |
| --- | --- | --- | --- | --- |
| R1 | High | **Splunk query 2 (beaconing hunt) would not have detected this incident.** It runs on `zeek:conn`. Zeek writes conn.log entries only when a connection terminates or its inactivity timeout expires. This C2 was *one* TCP connection lasting 2h02m, so the query sees one record in one 60-second bucket, where it needs ≥ 20. That connection's upload also fails the query's `up_bytes < 2000` filter. The query pins `dest_port=443` too, contradicting lesson learned 1 ("a port is not a protocol"). | Rewritten on per-request records (`zeek:http`, whose `ts` is documented as the time the request happened). It measures regularity directly: the share of gaps within ±5% of the median gap. No port filter; allowlist lookup. | Original: **missed** (one record). Rewrite on the synthetic capture: detected (125 requests, median gap 60.1 s, regularity 0.99). **Rewrite on the real capture's request times: detected** (125 requests, median 60.1 s, regularity 0.98). Irregular-browsing control: no hit. |
| R2 | Medium | **Suricata sid 1000002 matches lookalike domains.** `content:"dasiiiitt.com"; endswith;` also matches `notdasiiiitt[.]com`. | `dotprefix; content:".dasiiiitt.com"; endswith;` matches the domain and its subdomains only (rev 2). | rev 1 alerted on `notdasiiiitt[.]com`; rev 2 alerted only on `cdn.dasiiiitt[.]com`. |
| R3 | Medium | **Both C2 detections depend on the User-Agent or the IOC.** If the attacker changes the UA string, sid 1000001 is blind, and sid 1000002 only covers this one domain. | New sid 1000004 matches a POST body that starts with the NetSupport verb `CMD=POLL` or `CMD=ENCD`. New sid 1000005 matches the `NetSupport Gateway` server banner. | Capture with UA changed and a non-443 port: v1 **0 alerts**; v1.1 **4 + 1 alerts**. The same body match fired on **125/125** real C2 requests (cross-check below). |
| R4 | Low | **Splunk query 1 uses an exact `uri="/fakeurl.htm"`.** The C2 requests use the absolute form (`POST http://<ip>/fakeurl.htm`), and the real capture's request list records the URI that way. A sensor that does the same makes this branch miss; the UA branch still matches. | `uri="*/fakeurl.htm"`; no longer grouped by URI. | Absolute form confirmed in the real request list. Zeek's own `uri` field not checked here. |
| R5 | Gap | **Content promised but not written.** Section 5 mentions a "companion rule" for the delivery domain; lesson 3 and follow-up 7 call for a PowerShell User-Agent hunt. Neither exists in the report. | sid 1000003 (delivery domain), sid 1000006 (PowerShell UA), Splunk hunt 3 (PowerShell UA), hunt 4 (DNS, lookalike-safe). | 1000006 fired once on the delivery request in the synthetic capture; the equivalent rule fired once on the real capture. |
| R6 | Note | **Suricata timestamps are unusable for this RAT's timing.** Suricata wrote the HTTP records for unanswered requests when the flow ended: 126 records carried 4 distinct timestamps. This gateway stops replying after two responses, so timing analytics on those records see a burst, not a metronome. | The beaconing hunt targets Zeek `http.log`. | Observed in Suricata 7.0.3 replaying a pcap; live-sensor behaviour not tested. |
| R7 | Framing | **Section 3, Step 1 says sids 1000001/1000002 "would have" fired, but they were written *from* this incident.** On a genuine first occurrence they wouldn't have existed. The realistic first triggers are a vendor or community NetSupport signature (public ones date back to at least 2017) or the IOC-free beaconing hunt — which makes R1 more serious. | Read Step 1 as what the *current* rule set would produce, not what triggered the original investigation. | — |
| R8 | Consistency | **Section 6 contradicts itself on multiple hosts.** "Why not Critical" lists wider scope (multiple hosts) as a Critical trigger, but the escalation criteria in Section 5 keep a second host at HIGH as a multi-host incident. Exhibit D (v1.1) followed the Critical reading. The report also never defines Low. | The escalation criteria are the adopted rule. v1.2 adds an inline note to "Why not Critical" and corrects Exhibit D. Low remains undefined. | The severity calculator and the tabletop exercise follow the adopted rule. |
| R9 | Accuracy | **Section 3, Step 4 says 122 ENCD posts "carry the identical 252-byte body".** The real capture's request list shows those 122 requests with a **232-byte TCP payload** and a **36-byte body** (`Content-Length: 36`). 252 bytes matches the TCP segment including its 20-byte header. The same sentence gives the POLL request as 218 bytes, which is its TCP payload, so the units are mixed. | Inline correction in Section 3, Step 4; Exhibit B corrected. The 125-request count, the 60.1 s median and the 60.0–60.3 s range all match the real data. | Checked against `c2_requests.tsv` from the real capture: tcp.len 232 ×122, Content-Length 36 ×122. |

### What did not change

The incident facts, timeline, verdict, severity (HIGH) and response plan in Sections 3–6 are unchanged. R1–R7 are about the detection layer, R8 is a wording conflict in the severity rules, and R9 is a byte-count unit error. One lesson is new: **a hunt on connection-level logs is structurally blind to a beacon that reuses one long-lived connection.** NetSupport did exactly that here. Long-connection logging (Zeek's `conn_long` package, for example) or per-request logs close that gap.

### Real-capture cross-check (v1.2)

The rules have so far been run against synthetic captures. The real capture was processed separately, in the [portproof](https://github.com/rangarajusaivivek/portproof/tree/main/evidence/real_capture) project (same SHA-256 as E1). That run produced two artefacts this review can use without the pcap:

| Check | Real data used | Result |
| --- | --- | --- |
| Beaconing hunt v1 (Section 5, query 2) | one TCP connection, 29,248 B of C2 payload | **misses**: one record, and it fails `up_bytes < 2000` |
| Beaconing hunt v2 (rewrite) | the 125 real C2 request times | **detects**: median 60.1 s, regularity 0.98 (same at ±1%), 122 min |
| Body rule (sid 1000004) | portproof sid 1000012, `pcre:"/^CMD=(POLL\|ENCD)/"` | **125/125** real C2 requests. v1.2 adopts that exact match; v1.1 required a newline after the verb, which was never confirmed |
| Check-in rule (sid 1000001) | portproof sid 1000001 (stricter `endswith` / `startswith` version) | 125 |
| Gateway banner (sid 1000005) | portproof sid 1000003 | 2 |
| C2 and delivery DNS (sids 1000002, 1000003) | portproof sids 1000002, 1000004 | 1 and 1 |
| PowerShell User-Agent (sid 1000006) | portproof sid 1000011 | 1 |

**Still open:** replaying the real pcap through *these* rule files. The table above is equivalent-rule evidence plus real request data, not that run. It is one command on the analysis VM:

```
python tools/test_suricata.py --real ~/workspace/wireshark-project/2026-11-10-traffic-analysis-exercise.pcap
```

Expected, from the counts above: sid 1000001 = 125, 1000004 = 125, 1000005 = 2, and 1 each for 1000002, 1000003 and 1000006.

### Corrected rule set (exact values required, so not defanged)

```
alert dns any any -> any any (msg:"MALWARE [NetSupport RAT] DNS lookup for dasiiiitt.com (C2 domain)"; dns.query; dotprefix; content:".dasiiiitt.com"; nocase; endswith; classtype:trojan-activity; sid:1000002; rev:2;)
alert dns any any -> any any (msg:"MALWARE [NetSupport RAT] DNS lookup for vericheckusgo.com (delivery domain)"; dns.query; dotprefix; content:".vericheckusgo.com"; nocase; endswith; classtype:trojan-activity; sid:1000003; rev:1;)
alert http any any -> any any (msg:"MALWARE [NetSupport RAT] HTTP POST body starts with NetSupport CMD= verb"; flow:established,to_server; http.method; content:"POST"; http.request_body; content:"CMD="; startswith; pcre:"/^CMD=(POLL|ENCD)/"; classtype:trojan-activity; sid:1000004; rev:2;)
alert http any any -> any any (msg:"MALWARE [NetSupport RAT] NetSupport Gateway server banner in HTTP response"; flow:established,to_client; http.server; content:"NetSupport Gateway"; classtype:trojan-activity; sid:1000005; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"POLICY PowerShell User-Agent on outbound HTTP request"; flow:established,to_server; http.user_agent; content:"WindowsPowerShell/"; classtype:policy-violation; sid:1000006; rev:1;)
```

sid 1000001 keeps its logic (rev 2 adds metadata only). The rewritten Splunk hunts, three Sigma rules and the tests are in [detection-as-code](https://github.com/rangarajusaivivek/detection-as-code).

### Test results (synthetic captures, Suricata 7.0.3)

| Capture | Rule set | Expected | Alerts by SID | Result |
| --- | --- | --- | --- | --- |
| 01 incident shape | v1 (report) | 1000001×125, 1000002×1 | 1000001: 125 · 1000002: 1 | PASS |
| 01 incident shape | corrected | + 1000004×125, 1000005×2, 1000006×1 | 125 · 1 · 125 · 2 · 1 | PASS |
| 02 negatives / lookalikes | v1 (report) | 1000002×2 (documents the false positive) | 1000002: 2 | PASS |
| 02 negatives / lookalikes | corrected | 1000002×1 (subdomain only) | 1000002: 1 | PASS |
| 03 UA changed, port 8080 | v1 (report) | nothing (documents the blind spot) | — | PASS |
| 03 UA changed, port 8080 | corrected | 1000004×4, 1000005×1 | 1000004: 4 · 1000005: 1 | PASS |

6 of 6 cases pass, and they run in CI on every push.

---

## Revision history

| Version | Date | Changes |
| --- | --- | --- |
| v1.0 | 3 December 2026 | Report, Sections 1–7 |
| v1.1 | 3 December 2026 | Appendix 1 (Exhibits A–D); Appendix 2, detection self-review R1–R8 |
| v1.2 | 4 December 2026 | Markdown source published (`report/incident-report.md`); banner on Section 5 pointing to the corrections; inline notes on R8 and R9; Exhibit D corrected (a second host stays HIGH); Exhibit B byte figure corrected; R9 added; real-capture cross-check added; sid 1000004 rev 2 |

</div>
