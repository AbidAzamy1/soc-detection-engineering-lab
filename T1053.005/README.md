# T1053.005 — Scheduled Task Persistence: Detection Gap and Fix

**A SOC investigation documenting a detection gap found while testing MITRE ATT&CK T1053.005, the custom rule written to close it, and the investigation that followed.**

> **Status:** Detection gap identified, custom Wazuh rule (100101) written, deployed, and verified against a live re-run. Scope: detection engineering only — no incident response actions beyond test cleanup were required, since this was a controlled simulation.

---

## Overview

This is a single, self-contained Atomic Red Team exercise against MITRE ATT&CK technique **T1053.005 (Scheduled Task/Job: Scheduled Task)**, run in a home-lab SOC environment. The goal wasn't just to trigger the technique — it was to find out whether the SIEM could actually *tell an analyst what happened* when it did.

It couldn't, at first. Two generic, misleadingly-named rules fired instead of a technique-specific one. This repo documents the gap, the custom detection rule written to fix it, and the investigation workflow used to verify and interpret the result.

## MITRE ATT&CK Technique & Test Details

| Field | Value |
|---|---|
| Technique | [T1053.005 — Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) |
| Tactic(s) | Execution, Persistence, Privilege Escalation |
| Atomic Red Team Test | Test #1 — "Scheduled Task Startup Script" |
| Test GUID | `fec27f65-db86-4c2d-b66c-61945aee87c2` |
| Elevation Required | Yes |

## Objective

Simulate scheduled-task-based persistence, confirm whether existing detection coverage identifies it correctly, and — if it doesn't — build and verify a rule that does.

## Lab Environment & Tools Used

Only the components actually involved in this test are shown. Other hosts in the broader lab (domain controller, pfSense, Kali) were not part of this exercise and are intentionally excluded.

```mermaid
flowchart LR
    subgraph WIN11-1["WIN11-1 (Windows 11)"]
        AT["Atomic Red Team<br/>(Invoke-AtomicTest)"]
        SYS["Sysmon"]
        WA["Wazuh Agent"]
    end
    subgraph WM["Wazuh Manager (Ubuntu Server)"]
        WMN["Wazuh Manager<br/>+ Custom Rule 100101"]
        DASH["Wazuh Dashboard /<br/>Threat Hunting"]
    end

    AT -->|"schtasks /create"| SYS
    SYS -->|"Event ID 1 / Event ID 7"| WA
    WA -->|"forwards logs"| WMN
    WMN --> DASH
```

| Component | Role |
|---|---|
| WIN11-1 | Target endpoint; ran the Atomic Red Team test |
| Sysmon | Endpoint telemetry source (process creation, image load events) |
| Wazuh Agent | Forwards Sysmon logs from WIN11-1 to the manager |
| Wazuh Manager / Dashboard | Correlates logs against rules, surfaces alerts, hosts the custom rule |
| Atomic Red Team (`invoke-atomicredteam`) | Executes the MITRE ATT&CK technique test in a repeatable, documented way |

## Prerequisites

- Sysmon installed and logging to `Microsoft-Windows-Sysmon/Operational`
- Wazuh agent on WIN11-1 configured to forward that Sysmon channel (`<localfile>` block in `ossec.conf`)
- `invoke-atomicredteam` PowerShell module and the Atomic Red Team test library installed on WIN11-1
- Administrator PowerShell session (this test requires elevation)

## Test Execution Methodology

1. Confirmed available tests for the technique before running anything blind:
   ```powershell
   Invoke-AtomicTest T1053.005 -ShowDetailsBrief
   ```
2. Reviewed the specific attack commands for Test #1 before executing:
   ```powershell
   Invoke-AtomicTest T1053.005 -TestNumbers 1 -ShowDetails
   ```
3. Executed the test:
   ```powershell
   Invoke-AtomicTest T1053.005 -TestNumbers 1
   ```
4. Checked Wazuh for the resulting alert(s), investigated what actually fired, identified the detection gap, wrote and deployed a custom rule, then re-ran the test to verify the fix.
5. Cleaned up the created scheduled tasks via Atomic Red Team's built-in cleanup.

![Atomic Red Team test details before execution](images/atomic-test-showdetails.png)

## Attack Execution Flow

Test #1 creates two scheduled tasks via `schtasks.exe`, chained from a single elevated `cmd.exe` invocation:

```mermaid
sequenceDiagram
    participant P as powershell.exe (elevated)
    participant C as cmd.exe
    participant S as schtasks.exe
    participant TS as Task Scheduler

    P->>C: Invoke-AtomicTest T1053.005 -TestNumbers 1
    C->>S: schtasks /create /tn "T1053_005_OnLogon"<br/>/sc onlogon /tr "cmd.exe /c calc.exe"
    S->>TS: Register task (trigger: on logon)
    C->>S: schtasks /create /tn "T1053_005_OnStartup"<br/>/sc onstart /ru system /tr "cmd.exe /c calc.exe"
    S->>TS: Register task (trigger: on startup, runs as SYSTEM)
```

| Task | Trigger | Runs As | Target Command |
|---|---|---|---|
| `T1053_005_OnLogon` | On any user logon | Creating user | `cmd.exe /c calc.exe` |
| `T1053_005_OnStartup` | On system startup | `SYSTEM` | `cmd.exe /c calc.exe` |

`calc.exe` is Atomic Red Team's standard harmless stand-in payload — in a real attack, the `/tr` target is where the actual malicious command would sit.

## Detection & Telemetry Sources

Telemetry originates from Sysmon on WIN11-1, forwarded through the Wazuh agent to the Wazuh manager, where rules evaluate it and surface matches in the dashboard.

### Relevant Windows Event IDs

| Event ID | Source | What it shows | Role in this investigation |
|---|---|---|---|
| Sysmon Event ID 1 | Process Creation | The process, its full command line, and parent process | **The event our custom rule (100101) matches on** — shows `schtasks.exe` with the `/create` command line |
| Sysmon Event ID 7 | Image/DLL Load | A process loading a DLL (here, `taskschd.dll`) | Source of the original, generic, misleading alert (rule 92154) — fires on *any* Task Scheduler API usage, not specifically task creation |
| Windows Security Event ID 4698 | Native Windows auditing | "A scheduled task was created" | **Not verified in this lab** — general background knowledge only; we did not confirm whether Wazuh ingests this log or whether it's enabled on WIN11-1 |

## Observed Evidence

### Before: generic, misleading alerts

The first run produced alerts, but none identified the actual technique. This one (rule 92154) fires on any process loading the Task Scheduler COM API — a generic signal, not evidence of task *creation* specifically:

![Generic taskschd.dll alert, rule 92154 — does not identify scheduled task creation](images/detection-before-misleading-alert.png)

A second generic rule, "Suspicious Windows cmd shell execution," also fired — equally unhelpful, since its name gives no indication a scheduled task was involved.

### After: the custom rule firing correctly

Once rule 100101 was deployed and the test re-run, the alert clearly identifies what happened:

![Custom rule 100101 firing correctly on re-test](images/detection-after-rule100101.png)

### Supporting context: legitimate scheduled tasks on the same host

While investigating noise sources, we catalogued the pre-existing legitimate scheduled tasks on WIN11-1 (OneDrive, Microsoft Edge Update) alongside our two test tasks, to understand what "normal" looks like on this host:

![Task Scheduler showing legitimate OneDrive/Edge tasks next to the test tasks](images/task-scheduler-tasks.png)

### The deployed rule file

```xml
<group name="local,">
  <rule id="100101" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\schtasks\.exe</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)/create</field>
    <description>Scheduled task created via schtasks.exe - T1053.005</description>
    <mitre>
      <id>T1053.005</id>
    </mitre>
  </rule>
</group>
```

![local_rules.xml showing the rule as deployed, correctly closed as its own top-level group](images/local-rules-deployed.png)

Full file with context and history: [`rule.xml`](rule.xml).

## Investigation Methodology

```mermaid
flowchart TD
    A[Alert fires: rule 100101] --> B{Who is the user<br/>and integrity level?}
    B --> C{What is the<br/>parent process?}
    C --> D{What does the<br/>/tr target actually run?}
    D --> E{Does the trigger type<br/>need no user interaction?<br/>e.g. onlogon/onstart}
    E --> F{Does this correlate<br/>with other suspicious<br/>activity nearby in time?}
    F --> G[Conclusion: confirmed<br/>technique, benign test<br/>vs. real threat]
```

Applied to this alert:

| Question | What we found |
|---|---|
| User / integrity level | `SOC\Joseph.Az`, High integrity (elevated session) |
| Parent process | `cmd.exe`, launched from an elevated PowerShell session — a human-driven admin action |
| `/tr` target | `cmd.exe /c calc.exe` — benign in this test; in a real attack this is exactly where a malicious payload path would appear |
| Trigger type | `onlogon` and `onstart` — both fire without user interaction, and the startup task runs as `SYSTEM` |
| Correlated activity | None found — isolated, authorized test |

**What we can conclude from telemetry alone:** a scheduled task was created, by whom, with what trigger, running what command.

**What we cannot conclude from telemetry alone:** real-world malicious intent. In a live incident, legitimacy requires corroborating context (user interview, change records, correlated activity) — not the task-creation event by itself.

## Detection Findings

- **Initial state:** No rule in this Wazuh deployment specifically identified scheduled task *creation*. Two generic rules fired incidentally (92154, DLL-load; and a generic cmd-shell-execution rule), neither of which named the actual technique.
- **Root cause:** This is a visibility-without-detection gap, similar in category to a prior finding in this lab's T1202 exercise, but more subtle — here, *something* fired, but its description was actively misleading rather than simply absent.
- **Fix:** Custom rule 100101, matching Sysmon Event ID 1 where the process is `schtasks.exe` and the command line contains `/create`, tagged to MITRE T1053.005.
- **Verification:** Re-ran the test after deployment; the new rule fired correctly with a clear, technique-specific description, confirmed directly in the Wazuh dashboard.

## Incident Response & Remediation

Since this was a controlled, authorized test, remediation was limited to cleanup rather than a real incident response:

```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
```

This removes both scheduled tasks via `schtasks /delete /tn "<name>" /f`. Removal was confirmed by re-checking Task Scheduler.

For a real-world equivalent of this alert, remediation would scale with context: deleting the task is the minimum action; process termination would apply if the task had already triggered and the resulting process was actively harmful; endpoint isolation would apply only if correlated evidence suggested broader compromise beyond an isolated persistence mechanism — none of which applied here.

## Lessons Learned

- **Visibility is not detection.** An event existing in the logs doesn't help an analyst if the alert that fires doesn't describe what actually happened. This was the second time this lab surfaced this exact category of problem, in a slightly different form each time.
- **Don't suppress or categorize alerts using attacker-controlled fields.** A scheduled task's `Author` and `Name` fields are self-reported at creation time and trivially spoofable — they were deliberately *not* used as the basis for any exception in this rule.
- **A more durable exception anchors on hard-to-fake properties**, like an exact binary path combined with a valid code signature, ideally paired with independent integrity monitoring on that path.
- **XML structure discipline has operational consequences.** A `<group>` tag nested inside another previously crashed the Wazuh manager in this lab. Every custom rule here is deliberately kept in its own top-level group.

## Limitations & Potential Improvements

Documented honestly, distinguishing what was validated from what was only discussed:

| Idea | Status |
|---|---|
| Exception for legitimate OneDrive/Edge Update scheduled tasks | **Discussed, not implemented.** Confirmed `OneDriveStandaloneUpdater.exe` is signed by Microsoft Corporation (SHA-256), but no exception was deployed in `rule.xml`. |
| Pairing that exception with File Integrity Monitoring on the exact binary path | **Discussed, not implemented.** |
| Windows Security Event ID 4698 as an additional/independent detection source | **Not evaluated.** Unknown whether it's enabled or ingested in this lab. |
| Detecting specifically on suspicious `/tr` targets (LOLBins like `powershell.exe`, `rundll32.exe`, `mshta.exe`) rather than any `/create` | **Not implemented.** Current rule is technique-presence detection, not a behavioral-risk-scored rule. |
| Coverage for `Register-ScheduledTask` (PowerShell cmdlet) as an alternate task-creation path | **Not tested.** This exercise only covered the `schtasks.exe` CLI path. |

## References & Resources

- [MITRE ATT&CK — T1053.005: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [Atomic Red Team — T1053.005 atomics](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1053.005/T1053.005.md)
- [Wazuh — Custom Rules Documentation](https://documentation.wazuh.com/current/user-manual/ruleset/custom.html)
- [Sysmon Event ID reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
