# Unknown, Not Absent

A SOC incident report on a NetSupport RAT infection: triage, severity, scope,
impact, containment, recovery, communication and lessons learned. It also
includes the audit I ran afterwards on my own detections, which showed that the
one behavioural hunt in the report would not have caught the incident it was
written for.

> **This reconstructs a documented public training exercise, not a production
> incident.** The evidence is the
> [Malware-Traffic-Analysis.net exercise of 2026-11-10](https://malware-traffic-analysis.net/2026/11/10/index.html)
> ("The Lucky Turkey"). No real organisation or employee was affected, and no
> response action in the report was carried out. The packet analysis behind it
> is [portproof](https://github.com/rangarajusaivivek/portproof).

## The name

Network evidence showed no bulk data leaving the host. It could not show what
an attacker with two hours of interactive remote control looked at. The report
treats that as **unknown, not absent**, and the severity follows from it.

## The case in one screen

![Incident timeline](exhibits/Exhibit_A.png)

- **Host and user:** `DESKTOP-5OMVI3L` (10.11.10[.]147), `edward.winslow`, domain-joined.
- **Delivery:** a PowerShell fetch from `vericheckusgo[.]com` at 18:21:49 UTC.
- **C2:** 18 seconds later, plaintext HTTP on TCP 443 to `93.152.209[.]36`
  (`dasiiiitt[.]com`). There were 125 POSTs to `/fakeurl.htm`, one every ~60 s,
  over **one TCP connection lasting 2h02m**. The channel was still open when the
  capture ended.
- **Not observed:** lateral movement or bulk exfiltration. The C2 upload was
  36,172 bytes in two hours, which is check-in size.

**Severity: HIGH.** The rating rests on capability plus uncertainty, not
observed damage. The attacker had confirmed interactive access to a host inside
the trust boundary, and the network can't show what was done with it. That is
why it isn't Medium. It isn't Critical because there was one host, no lateral
movement, no bulk exfiltration and no privileged account. The rating is to be
revised either way when host forensics lands.

## What's here

| Path | What it is |
| --- | --- |
| [`report/incident-report.md`](report/incident-report.md) | **The report's source**: Sections 1–7, Appendix 1 (Exhibits A–D), Appendix 2 (detection self-review), revision history |
| [`report/INC-2026-1110-001_incident_report_v1.2.pdf`](report/INC-2026-1110-001_incident_report_v1.2.pdf) | The same report rendered to PDF (31 pages), built from the source by [`report/render.py`](report/render.py) |
| [`exhibits/`](exhibits/) | Timeline, C2 flow, scope and triage diagrams, as SVG and PNG. Built only from figures in the report |
| [`calculator/`](calculator/) | The report's severity rules as an interactive page: change a factor and watch the rating and its reasons move |
| [`kit/01-executive-brief.md`](kit/01-executive-brief.md) | One page for leadership: bottom line, why HIGH, what's unknown, decisions needed |
| [`kit/02-tabletop-exercise.md`](kit/02-tabletop-exercise.md) | 10 injects at the real timestamps, with facilitator answers |
| [`kit/03-rmm-abuse-playbook.md`](kit/03-rmm-abuse-playbook.md) | The same response, generalized to any abused remote-access tool |
| [`kit/04-nist-csf-mapping.md`](kit/04-nist-csf-mapping.md) | Report sections mapped to NIST SP 800-61r3 / CSF 2.0 |
| [`kit/05-staff-awareness-note.md`](kit/05-staff-awareness-note.md) | Plain-language note on paste-a-command lures |

The detection rules live in one place, with CI:
[detection-as-code](https://github.com/rangarajusaivivek/detection-as-code)
([PR #3](https://github.com/rangarajusaivivek/detection-as-code/pull/3)): six
Suricata rules, three Sigma rules, Splunk hunts, and the tests that prove them.

## Auditing my own report

Section 6 says that "a rule that has never been tested against the traffic it
is meant to catch is a hope, not a control." So I tested mine. Appendix 2 has
nine findings. Section 5 still prints the original rules, as published, under a
banner that points to the corrections. These are the findings that matter:

- **The beaconing hunt was blind to this beacon.** It ran on Zeek `conn.log`,
  which writes one record per connection when the connection ends. This RAT
  held one connection for two hours, so the hunt saw one record where it needed
  twenty. The rewritten hunt reads per-request `http.log` and measures how
  regular the gaps are: 125 requests, median gap 60.1 s, regularity 0.99.
- **The C2-domain rule matched lookalikes.** It also fired on
  `notdasiiiitt[.]com`. Fixed with Suricata's `dotprefix`.
- **Every C2 rule depended on the User-Agent or an IOC.** Two new rules key on
  the NetSupport protocol itself: the `CMD=POLL|ENCD` request body and the
  `NetSupport Gateway` server banner. They still fire after the User-Agent is
  changed and the port moved.
- **The report contradicts itself on multiple hosts.** One section treats more
  than one host as a Critical trigger; the escalation criteria keep a second
  host at HIGH. I found this while encoding the rules into the calculator.
- **One byte figure in the report was wrong.** It said the 122 heartbeat
  requests carry a 252-byte body. The real capture shows a 232-byte TCP payload
  with a 36-byte body; 252 is the TCP segment including its header. Corrected
  inline and in Exhibit B.
- **The original rules couldn't have triggered the original investigation.**
  They were written *from* this incident. On a first occurrence, the IOC-free
  hunt is the only control that had to work, and it was the one that failed.

## Status

The rules have been tested three ways, and one way is still open:

| Test | Data | Result |
| --- | --- | --- |
| Suricata replay | synthetic captures with the documented shape of the C2 | 6/6 cases pass, in CI |
| Beaconing hunt | the **real** capture's 125 C2 request times ([from portproof](https://github.com/rangarajusaivivek/portproof/tree/main/evidence/real_capture)) | original hunt misses; rewrite detects (median 60.1 s, regularity 0.98), in CI |
| Equivalent rules on the **real** capture | portproof's rules, same matches | 125 / 125 / 2 / 1 / 1 / 1, the counts these rules are built to produce |
| **Replay of the real pcap through these exact rule files** | the real capture | **not yet run.** One command, in the detection-as-code README |

## Building the PDF

The Markdown is the source; the PDF is generated from it.

```bash
pip install markdown
NOTO_DIR=/path/to/noto-sans/woff2 python report/render.py report/incident-report.md report/INC-2026-1110-001_incident_report_v1.2.pdf
```

`render.py` uses headless Chrome. The exhibits come from [`exhibits/`](exhibits/).

## Why this case matters beyond the exercise

- **Remote-access tool abuse is surging.** Huntress reports RMM abuse up 277%
  year on year in 2025 ([report](https://www.huntress.com/threat-report)).
  NetSupport is a legitimate product, so signatures alone struggle with it.
- **Paste-a-command lures deliver NetSupport.** Unit 42 tracked a prolific
  ClickFix campaign distributing NetSupport RAT
  ([Unit 42](https://unit42.paloaltonetworks.com/preventing-clickfix-attack-vector/)).
  This case's PowerShell fetch is consistent with that pattern, but the
  exercise does not prove the lure was ClickFix.
- **Long-lived connections hide from connection-log analytics.** Zeek writes
  conn.log entries only when a connection terminates or times out
  ([Zeek docs](https://docs.zeek.org/en/v6.0.9/_sources/customizations.rst.txt)).
  Any SOC running beacon analytics on conn logs has the blind spot found here.

## Conventions

Attacker indicators are defanged (`[.]`, `hxxp`) everywhere except inside
detection rules, where exact values are required. Every fact comes from the
packet analysis or the exercise's published answers. Inferences, attributed
findings and proposed (not executed) actions are labelled where they appear.

## License

[MIT](LICENSE). Author: Rangaraju Sai Vivek.
