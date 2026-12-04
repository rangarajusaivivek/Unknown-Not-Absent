# Tabletop exercise: The Lucky Turkey

A 60–90 minute discussion exercise for a SOC, IT operations and one manager. It is built from the real timeline of the NetSupport RAT case. Each inject is released at its real time; the facilitator answers come from Section 6 of the incident report.

**Players:** SOC analyst (on-call), SOC lead, IT operations, identity/AD admin, one manager. **Facilitator:** holds this file; players see only the "What players see" column.

**Objectives:** (1) reach the escalation decision on two signals without waiting for a third; (2) contain in a defensible order; (3) state impact without overclaiming; (4) decide who is told what, and when.

| # | Time (UTC) | What players see | Decision asked | Facilitator answer |
| --- | --- | --- | --- | --- |
| 1 | 18:22:05 | DNS alert: one internal host resolved a domain on a NetSupport RAT feed | Incident, or a lookup to note and move on? | Not yet an incident. Check: which host, is the domain known-bad, did a connection follow? A DNS-only hit with no connection is a lower-priority hunt. |
| 2 | 18:22:07 | HTTP alert: the same host POSTs to `/fakeurl.htm` on port 443 in plain text, User-Agent "NetSupport Manager/1.3". It repeats every 60 s | Escalate now, or wait for more? | Escalate now. Two independent signals, same host, same IP, two seconds apart. A self-identifying RAT beacon is confirmation. Don't wait for evidence of theft: the capability is already established. |
| 3 | 18:30 | DHCP and Kerberos show the host and the logged-on user. IT asks to shut the machine down "to be safe" | Shut down, isolate, or leave it? | Block IOCs at the edge first, then isolate at the switch or NAC with the machine **powered on**. Shutting down destroys memory evidence, and persistence is still unknown. |
| 4 | 18:45 | The identity admin wants to reset the user's password immediately | Now, or later? | After isolation. A reset while the RAT is live lets the attacker watch it happen. Then revoke sessions and Kerberos tickets, and review recent logons. |
| 5 | 19:30 | A manager asks: "Did we lose data?" | What do you say? | "No large transfer was seen. 36 KB went up in two hours, which is check-in size. But the attacker had a live screen, and the network can't show what they looked at. Forensics answers that." Never just "no". |
| 6 | 20:24 | The capture ends with the C2 still open | What does the report say about when the incident ended? | That it is unknown. State when the evidence ends, and assume activity continued until containment proves otherwise. |
| 7 | Day 1, PM | **Variant A:** the estate hunt finds a second host that resolved the C2 domain | Does severity change? | Stays HIGH and becomes multi-host: coordinated containment for every match. (The report's own text conflicts here; see the debrief.) |
| 8 | Day 1, PM | **Variant B:** AD logs show the account authenticating to a file server it never uses, from the infected host | Does severity change? | Yes, to Critical: possible lateral movement. Run an enterprise-wide hunt. If sensitive data was reachable, start the data-breach process with legal and compliance. |
| 9 | Day 2 | Legal asks whether this is a notifiable breach | Who decides, on what evidence? | Not the SOC alone. Today there is no observed breach and no trigger. Reopen with legal and compliance if forensics shows access to data. |
| 10 | Day 3 | IT proposes killing the RAT process and deleting its folder instead of re-imaging | Accept? | No. Two hours of interactive access and unknown persistence (task, service, run key, WMI) mean only a re-image from a clean build is defensible. Forensics on the image runs in parallel. |

## Debrief questions

1. How long from inject 2 to the escalation call? Was anyone waiting for a third signal?
2. Did anyone propose shutting down (inject 3) or resetting first (inject 4)? Why?
3. In inject 5, did the answer say both what was observed and what can't be known?
4. The report says a second host keeps the incident at HIGH but also lists "multiple hosts" as a Critical trigger. Which rule should the team adopt? Write it down.
5. Which detection would have caught this if the domain and User-Agent were new? (Answer: the IOC-free beaconing hunt, which itself had a blind spot found in Appendix 2.)

**Variants for a second run:** the RAT uses a changed User-Agent on port 8080; the user is a domain admin; the alert fires at 22:00 on a Friday with one analyst on shift.
