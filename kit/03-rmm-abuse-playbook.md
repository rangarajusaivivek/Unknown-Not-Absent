# Playbook: remote-access tool abuse

This generalizes the NetSupport case to any remote-access tool an attacker installs or hijacks: NetSupport Manager, ScreenConnect, AnyDesk, TeamViewer, Atera and similar. The one step the NetSupport report skipped comes first: **is this tool supposed to be here?**

Why it matters now: Huntress reports RMM abuse up 277% year on year in 2025, present in about a quarter of the incidents it investigated ([Huntress 2026 Cyber Threat Report](https://www.huntress.com/threat-report)). These tools are signed and legitimate, so signature-based tools often stay quiet. The behaviour is the signal.

```mermaid
flowchart LR
    A[Remote-access tool on a host] --> B{Sanctioned?<br/>inventory match}
    B -- yes --> C{Authorized<br/>session?}
    C -- yes --> D[Benign<br/>close with a note]
    B -- no --> E[Rogue tool: treat as a RAT<br/>block, isolate, hunt, reset, then re-image]
    C -- no --> F[Hijacked sanctioned tool<br/>console account compromised;<br/>blast radius = console scope]
```

A sanctioned product running from an unexpected path fails the first check. A sanctioned tool used without a matching ticket is a hijack, and its whole console is in scope.

## Prerequisites (do these before you need them)

- **An inventory of sanctioned remote-access tools:** product, version, install path, the vendor relay or gateway domains, and who may use them. Without it, every alert starts with proving that legitimate software is doing legitimate work.
- **Session logs from each sanctioned tool's console**, retained for at least 30 days, so a session can be matched to a ticket.
- **Application control** that blocks execution of remote-access binaries from user-writable folders (AppData, ProgramData, Temp, Public).
- **Detections:** the NetSupport rules in [detection-as-code](https://github.com/rangarajusaivivek/detection-as-code), a process rule for each sanctioned tool running from an unexpected path, and the IOC-free beaconing hunt on per-request logs.

## Triage

1. **Identify the tool and the host.** Process name and path, signer, parent process, first-seen time; DHCP and Kerberos give host and user.
2. **Sanctioned?** Check the inventory: product, install path and relay domain must all match. A sanctioned product running from AppData is **not** sanctioned.
3. **If sanctioned: was the session authorized?** Match the session to a ticket and a named technician in the console's session log. No match means a hijacked legitimate tool. Treat the RMM console account as compromised too.
4. **If not sanctioned:** treat it as a RAT. The NetSupport report is the worked example.

## Severity

Use the matrix from the NetSupport report; the [severity calculator](../calculator/index.html) encodes it. Two additions for RMM:

- **A hijacked RMM console is at least HIGH from the start.** The console can reach every managed endpoint, so blast radius is the console's scope, not one host.
- **Interactive capability counts even when no damage is seen.** "No exfiltration observed" is not "nothing accessed".

## Containment, in this order

1. **Cut the channel:** block the rogue tool's relay domains and IPs at proxy and DNS. For a hijacked sanctioned tool, disable the compromised console account and revoke its API tokens. Don't block the vendor relay everyone uses.
2. **Isolate affected hosts, powered on,** to keep memory evidence.
3. **Scope:** hunt every host for the same binary hash, install path, relay domain and service name. For a hijacked console, export the console's own session history for the window.
4. **Reset credentials after isolation:** the user's, and for a hijacked console the console's and every technician account on it.
5. **Preserve evidence:** disk and memory images, console logs.

## Eradication and recovery

- Re-image hosts with a rogue tool installed. Uninstalling a rogue RMM agent does not remove the attacker's other footholds.
- For a hijacked sanctioned tool: rotate console credentials, enforce MFA on the console, restrict it by source IP, and review every endpoint session in the window.
- Monitor rebuilt hosts and the account for 30 days with the beaconing hunt and IOC alerts.

## Communication

As in the NetSupport report's plan, owners named by role. Add one row: **if a sanctioned tool's console was hijacked, the vendor and any managed customers (for an MSP) are told,** through legal, because their endpoints were reachable.
