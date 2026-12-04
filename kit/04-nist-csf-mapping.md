# Mapping to NIST SP 800-61r3 and CSF 2.0

The report follows current NIST guidance: every section maps to a CSF 2.0 Function and Category, the structure [NIST SP 800-61r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) uses for incident response. Rev. 3 was finalized in April 2025 and superseded the 2012 Rev. 2 lifecycle. Mapping is at Category level; Category names are from NIST's [CSF 2.0 Core](https://www.nist.gov/document/nist-csf-20-core-withdrawn-csf-11-elements).

| Report section | What it does | CSF 2.0 Function | Category |
| --- | --- | --- | --- |
| 3, Step 1: the trigger | Two alerts on one host; validated, then escalated | Detect | DE.CM Continuous Monitoring; DE.AE Adverse Event Analysis |
| 3, Steps 2–5: host, timeline, C2, distractors | Identify host and user, reconstruct the timeline, rule out noise | Respond | RS.AN Incident Analysis |
| 3, Step 6, and 6: verdict, severity matrix | Declare the incident, assign HIGH with reasons, escalation criteria | Detect / Respond | DE.AE (categorize and escalate); RS.MA Incident Management |
| 4: evidence and chain of custody | Hashes on receipt, work from copies, exhibits | Respond | RS.AN Incident Analysis |
| 5: detection rules and hunts | Suricata, Splunk and Sigma content | Detect | DE.CM Continuous Monitoring; DE.AE Adverse Event Analysis |
| 6: scope, blast radius, impact | Confirmed vs potential reach; "can say / cannot say" | Respond | RS.AN Incident Analysis |
| 6: containment and eradication | Block, isolate, hunt, reset, preserve; re-image | Respond | RS.MI Incident Mitigation |
| 6: recovery | Clean image, restore from clean backup, 30-day monitoring, closure criteria | Recover | RC.RP Incident Recovery Plan Execution |
| 6: communication plan | Who is told what and when, by role; what is not shared | Respond / Recover | RS.CO Incident Response Reporting and Communication; RC.CO Incident Recovery Communication |
| 6: lessons learned and follow-ups | Rule standards, new hunts, final-report commitment | Identify | ID.IM Improvement |
| Appendix 2: detection self-review | Tested the rules, found and fixed three faults | Identify | ID.IM Improvement |
| Kit: tabletop, awareness note | Exercise the plan; train staff on the lure | Identify / Protect | ID.IM Improvement; PR.AT Awareness and Training |
| Kit: RMM playbook prerequisites | Inventory of sanctioned remote-access tools | Identify | ID.AM Asset Management |

**Gaps this shows.** Nothing in the report maps to **Govern** (GV): no policy defines severity levels or who may declare an incident. The report doesn't define Low, and its multi-host rule conflicts with itself, both of which a Govern-level severity policy would settle. A real SOC would cite that policy instead of reasoning severity from scratch each time.
