# pcalua.exe → calc.exe: Closing a Detection Gap

**Atomic Red Team test of MITRE ATT&CK T1202 (Indirect Command Execution), and the Wazuh rule it exposed as missing.**

A single Atomic Red Team test against a home-lab SOC: `pcalua.exe` is used to indirectly launch `calc.exe`, a known defense-evasion pattern that abuses a legitimate, Microsoft-signed binary to break naive parent/child detection logic. Sysmon captured the activity perfectly. Wazuh never alerted on it. This repo documents why, the custom detection rule written to fix it, a deployment mistake made along the way, and the investigation that followed.

> **Status:** test complete. Detection gap identified and closed with a custom Wazuh rule ([`rule.xml`](rule.xml) in this repo). Full narrative below.

## Lab footprint for this test

Only the hosts actually involved are shown. The full home-lab SOC also includes a domain controller, pfSense, and Velociraptor — none of which played a role here. A Kali attack machine wasn't needed either, since the technique was run directly from a logged-in session on the target itself, not launched remotely by an attacker.

```mermaid
graph LR
    WIN1["WIN11-1 — 10.0.0.14<br/>Sysmon + Wazuh Agent<br/>technique executed here"]
    WAZUH["Wazuh Manager — 10.0.0.16<br/>Ubuntu Server<br/>detection rule lives here"]
    WIN1 -- "Sysmon EventID 1<br/>forwarded by agent" --> WAZUH
```

## What happened

1. **Execution** — ran `pcalua.exe -a calc.exe` on WIN11-1. `calc.exe` launched as a child of `pcalua.exe` instead of a shell or Explorer — the known T1202 abuse pattern.
2. **Problem found** — Sysmon logged the event perfectly at the source (confirmed directly in Windows Event Viewer), but it never showed up in Wazuh, even though Wazuh was clearly ingesting other Sysmon events normally at the same time. Checking Wazuh's ruleset directly (`Server management → Rules`, searched `pcalua`) returned **zero results**. The event was arriving at the manager and being evaluated — it just matched no existing rule, so it was silently dropped. Visibility existed; detection didn't.
3. **Fix** — wrote a custom Wazuh rule matching on `win.eventdata.parentImage` for `pcalua.exe`, inheriting from the existing `sysmon_event1` rule group so it reuses Wazuh's own Sysmon field parsing instead of re-parsing raw log data.
4. **Deployment hiccup** — the new rule's `<group>` block ended up nested inside the file's existing `<group>` instead of placed after it. That's invalid XML, and it crashed `wazuh-analysisd` entirely: `ERROR: Invalid configuration. 'group' is not a valid element.` Diagnosed via `ossec.log`, fixed the nesting, redeployed cleanly.
5. **Verified** — re-ran the test. Wazuh now alerts correctly: level 10, tagged with MITRE `T1202` / Defense Evasion.

## The rule

```xml
<group name="local,">
  <rule id="100100" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.parentImage" type="pcre2">(?i)\\pcalua\.exe</field>
    <description>Indirect Command Execution via pcalua.exe (Program Compatibility Assistant) - T1202</description>
    <mitre>
      <id>T1202</id>
    </mitre>
  </rule>
</group>
```

Kept on its own in [`rule.xml`](rule.xml), which is automatically checked for well-formed XML by [a GitHub Action](.github/workflows/validate-rule.yml) on every push — a small guardrail built directly from the mistake made while deploying it the first time.

## Investigation

Reviewed the resulting alert as a first-touch analyst, independent of already knowing it was a test:

- **User:** `SOC\Joseph.Az` — a standard domain account, not a service or admin account.
- **Integrity level:** Medium — a normal, non-elevated session. Notably, that's *why* this technique is attractive to an attacker: it needs no elevation.
- **Parent/child relationship:** `pcalua.exe` → `calc.exe`, via `pcalua.exe -a calc.exe` — the exact abuse pattern, where `calc.exe` stands in for whatever payload a real attacker would launch.
- **MITRE cross-reference:** checked T1202's ATT&CK page for techniques that commonly follow indirect execution (persistence, credential access) to know what else to look for.
- **Scope check:** searched Wazuh for all activity by `SOC\Joseph.Az` on WIN11-1 in the ten minutes before and after the alert. Found two unrelated events — a Splunk-internal `cmd.exe /c "ver"` call and a scheduled Microsoft Edge update task — both traced to benign sources with no connection to the test.

**Verdict:** true positive for the technique (`pcalua.exe` genuinely executed `calc.exe` indirectly, matching T1202 exactly) but benign in context — an authorized atomic test with no follow-on activity, privilege escalation, or lateral movement.

## Lessons learned

- **Visibility and detection are two different layers.** Sysmon logging an event locally guarantees nothing about whether a SIEM will alert on it — that depends entirely on whether a rule exists for that specific pattern. A silent pipeline and a missing rule produce the exact same symptom (no alert), so isolating which one failed required checking the source (Event Viewer) before assuming the pipeline was broken.
- Writing custom detection content — modeled on an existing rule family, matching the right field, correctly scoped to a MITRE technique — is routine detection-engineering work, not an edge case.
- Deploying rule changes carries real risk of breaking the SIEM itself. The nested `<group>` error here took down `wazuh-analysisd` completely, which is why `rule.xml` now has its own XML validation check.

## Incident report

| Field | Detail |
|---|---|
| **Title** | Indirect Command Execution via pcalua.exe on WIN11-1 |
| **Date/Time** | 2026-12-06 01:18:14 UTC |
| **Detection Source** | Wazuh custom rule 100100 (Sysmon EventID 1) |
| **Affected Host** | WIN11-1 (10.0.0.14) |
| **Affected User** | SOC\Joseph.Az |
| **MITRE Technique** | T1202 — Indirect Command Execution (Defense Evasion) |
| **Severity** | Medium (rule level 10) |
| **Disposition** | True positive (technique confirmed) / Benign (authorized atomic test, no follow-on activity) |
| **Summary** | `pcalua.exe` indirectly launched `calc.exe`, matching the known T1202 abuse pattern. No evidence of further malicious activity found on the host. Closed as an authorized detection-engineering exercise; resulted in a new custom Wazuh rule for this technique going forward. |
| **Status** | Closed |
