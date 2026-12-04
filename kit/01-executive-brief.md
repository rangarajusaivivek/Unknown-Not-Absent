# Executive brief: INC-2026-1110-001

**Training reconstruction.** This brief is written as it would go to the CISO for a real incident. The case is the public Malware-Traffic-Analysis.net exercise of 10 November 2026; no real organisation or employee was affected.

**Bottom line.** One employee workstation was taken over by a remote-access trojan (NetSupport RAT). The attacker could see and control the screen for at least 2 hours 2 minutes. Severity is **HIGH**. We saw no large data transfer, but network evidence cannot show what the attacker looked at during that time.

## What happened (10 Nov 2026, UTC)

| Time | Event |
| --- | --- |
| 18:20:43 | Browser contacts four advertising domains: the likely lure (inferred, not proven) |
| 18:21:49 | A PowerShell command downloads the attacker's loader: the first certain malicious step |
| 18:22:07 | The trojan connects to the attacker's server, 18 seconds later |
| 18:22 – 20:24 | 125 check-ins, one a minute. The user keeps working and notices nothing |
| 20:24:53 | Observation ends with the connection still open. When access actually ended is unknown |

![Incident timeline: the first two minutes, then two hours of check-ins still running when observation ends](../exhibits/Exhibit_A.png)

*Exhibit A from the incident report. Red is malicious and directly observed; amber is inferred.*

## Why HIGH, and not higher or lower

- **Not Medium:** the attacker had working, interactive access to a computer inside the network for two hours.
- **Not Critical:** one machine, no sign of spreading to other machines, no large data transfer, no privileged account involved.
- **What decides it:** what the attacker *could* do, plus what we *cannot yet see*. If forensics finds nothing beyond check-ins, the rating comes down. If it finds files or passwords accessed, it goes to Critical.

## What we know and what we don't

| Known | Not yet known |
| --- | --- |
| One workstation, one user account | What the attacker viewed or did on screen |
| Attacker server and download site identified and blockable | Whether passwords were taken |
| No large outbound transfer to attacker systems | Whether any other machine is infected (hunt pending) |
| The machine's update and antivirus traffic kept working | The account's full access rights |

## Decisions needed today

1. **Approve isolation and re-imaging** of the workstation. The user loses that machine until it is rebuilt from a clean image, within a week.
2. **Approve a same-day search of all systems** for the same indicators. Zero hits is also a result, because it bounds the incident.
3. **Approve the user's password reset** and the ending of all their sessions, after isolation.
4. **Put legal and compliance on standby, not in motion.** There is no evidence of a data breach today, so no notification trigger. If forensics shows data was accessed, that question reopens with them.
5. **Resource host forensics** on the preserved disk and memory image, within two weeks.

**Next update:** SOC lead, same business day, with the search result.

The employee is not named outside the response team. Full detail is in the incident report, Sections 3–6.

---

*Template — training reconstruction, not a real incident. This brief describes INC-2026-1110-001, a reconstruction of the public Malware-Traffic-Analysis.net exercise of 10 November 2026. No real organisation, employee or system was affected, and none of the decisions above were taken. Adapt every fact before using this as a real brief.*
