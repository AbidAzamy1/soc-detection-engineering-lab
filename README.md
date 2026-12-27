# SOC Detection Engineering Lab

A hands-on detection engineering portfolio: simulating real MITRE ATT&CK techniques in a home-lab SOC, finding where detection actually falls short, and fixing it with custom rules — not just confirming that an attack "worked."

Each technique gets its own folder with a full write-up: attack execution, what the SIEM actually caught (or missed), the custom rule written to close the gap, how it was investigated, and what was learned. Screenshots and evidence are real, from an actual lab run — nothing here is simulated or invented after the fact.

## Lab Environment

Built in VirtualBox: a Windows 11 endpoint (Sysmon + Wazuh Agent) forwarding telemetry to a Wazuh Manager/Dashboard on Ubuntu Server. Each test folder's README scopes its own diagram to only the components actually used for that test.

## Tests

| # | Technique | Name | Status | Link |
|---|---|---|---|---|
| 1 | [T1202](https://attack.mitre.org/techniques/T1202/) | Indirect Command Execution (pcalua.exe) | Detection gap found and fixed | [`T1202/`](T1202/) |
| 2 | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Scheduled Task/Job: Scheduled Task | Detection gap found and fixed | [`T1053.005/`](T1053.005/) |
| 3 | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Command and Scripting Interpreter: PowerShell (Encoded Command Switch Abbreviation) | Detection gap found and fixed | [`T1059.001/`](T1059.001/) |
| 4 | [T1059.003](https://attack.mitre.org/techniques/T1059/003/) | Command and Scripting Interpreter: Windows Command Shell (Batch Script Create & Execute) | Detection gap found and fixed | [`T1059.003/`](T1059.003/) |

More tests will be added here as they're completed, each in its own dated entry so the progression over time stays visible.

## Conventions Used Across This Repo

- **One folder per test**, each self-contained: `README.md`, `rule.xml`, and an `images/` folder of real screenshots from that specific run.
- **Custom Wazuh rules** live in the reserved local ID range (100000+), each as its own top-level `<group name="local,">` block — never nested inside another group (a past mistake that crashed `wazuh-analysisd`, documented where it happened).
- **Honesty over polish.** Every README distinguishes what was actually observed in the lab from general background knowledge, and explicitly separates detection improvements that were *deployed and verified* from ones that were only *discussed as a recommendation*.
- **CI validation.** A single GitHub Action (below) runs `xmllint --noout` against every `rule.xml` in the repo on every push, so a malformed rule is caught before it's ever pasted into a live Wazuh manager.

## Status Key

| Status | Meaning |
|---|---|
| Detected cleanly | Existing detection coverage identified the technique correctly, no changes needed |
| Detection gap found and fixed | Initial detection was missing or misleading; a custom rule was written and verified |
| In progress | Test underway, write-up not yet finalized |
