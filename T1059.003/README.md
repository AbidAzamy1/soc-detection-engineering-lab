# T1059.003 — Windows Command Shell: Batch Script Create & Execute

**Tactic:** Execution
**Technique:** [T1059.003 — Command and Scripting Interpreter: Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/)
**Atomic Test:** [Atomic Test #1 — Create and Execute Batch Script](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1059.003/T1059.003.md)

## What this test simulates

PowerShell writes a `.bat` file to disk, then launches it with `Start-Process`, which hands it off to `cmd.exe` to actually interpret and run. This is a two-stage telemetry pattern: a file-creation event when the script is written, followed by a separate process-creation event when it's executed — and it's a pattern used by both completely ordinary IT automation and real attacker tooling alike.

## What the stock rules actually do

Two existing Wazuh rules matched this activity:

| Field | Value |
|---|---|
| `rule.id` | 92004 |
| `rule.level` | 4 |
| `rule.description` | PowerShell process spawned Windows command shell instance |
| Matches on | `parentImage = powershell.exe`, `image = cmd.exe` — nothing else |

| Field | Value |
|---|---|
| `rule.id` | 92203 |
| `rule.level` | 6 |
| `rule.description` | Executable file created by powershell: `<path>` |
| `rule.mitre.id` | T1105 (Ingress Tool Transfer / Command and Control) |

Both fired correctly as telemetry, but both have real weaknesses:

1. **92004 is path- and content-blind.** It fires identically whether the batch file runs `dir` from a testing framework's own folder, or drops and runs a real malicious payload from `%TEMP%`. Severity never changes based on context.
2. **92203's MITRE mapping is wrong for what actually happened.** T1105 (Ingress Tool Transfer) describes pulling a tool in from an *external* source — a download, a network transfer. This file was created entirely locally by PowerShell, with no network activity anywhere in the event. The rule appears to tag any script/executable written by a scripting engine as T1105 without verifying anything was actually transferred in.

## Design reasoning: the precision/recall tradeoff

The core question this test raised: should detection key on *behavior* (PowerShell spawning cmd.exe — common, happens constantly for legitimate reasons) or on *content/location* (what's actually being run, and from where)?

Neither alone works well:
- Behavior-only detection (92004's approach) catches everything but can't separate benign automation from a real threat — too noisy to act on, and severity can't reasonably be set high across the board.
- Content-only detection (e.g., flagging by file extension) is just as weak, since `.bat`/`.ps1` files are routinely created and run by legitimate software.

The fix combines both into a single, narrower condition: a known process chain (PowerShell → cmd.exe) **and** the script's location being one of a small set of real-world commonly-abused, user-writable folders (`Temp`, `AppData\Local\Temp`, `AppData\Roaming`, `Downloads`, `Desktop`, `Public`, `ProgramData`), **and** the file extension matching a script/executable type. Each condition alone is too common to be meaningful; together, they narrow to something genuinely worth an analyst's attention.

One deliberate design choice: this uses a **denylist of known-abused paths**, not an allowlist of "legitimate" paths. An allowlist of every legitimate software install location is unmaintainable and full of blind spots (new software, custom install paths). A short denylist of folders malware actually favors — because they don't require admin rights to write to — is the practical, standard approach.

A harder alternative was considered and deliberately deferred: a true two-stage correlation rule that tracks a file from its creation event through to its execution event (using Wazuh's `if_matched_sid` + `same_field` + `timeframe`), rather than matching everything in one rule at execution time. This would require writing a custom decoder to extract a directly-comparable path field out of `commandLine` (which embeds the path inside extra text, unlike the file-creation event's clean `targetFilename`), and is a meaningfully bigger task — a new skill (decoder authoring) and a harder debugging loop. It's logged as a stretch goal in the project roadmap rather than attempted here, so this exercise's scope stayed focused and didn't stall.

## The fix: custom rule 100103

```xml
<rule id="100103" level="12">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.parentImage" type="pcre2">(?i)\\powershell\.exe$</field>
  <field name="win.eventdata.image" type="pcre2">(?i)\\cmd\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)\\(Temp|AppData\\Local\\Temp|AppData\\Roaming|Downloads|Desktop|Public|ProgramData)\\.*\.(bat|cmd|ps1|vbs|js|wsf|exe|dll)\b</field>
  <options>no_full_log</options>
  <description>PowerShell spawned cmd.exe to execute a script/executable located in a commonly-abused user-writable folder (Temp, AppData, Downloads, Desktop, Public, or ProgramData) - T1059.003</description>
  <mitre>
    <id>T1059.003</id>
  </mitre>
</rule>
```

This rule deliberately does **not** match the Atomic Test's own default file path (`C:\AtomicRedTeam\ExternalPayloads\...`) — that's legitimate testing infrastructure, not a real-world attack-staging location, and it correctly stays out of the denylist.

## Verification

**Negative test (confirms the rule doesn't over-fire):** Ran the Atomic Test as designed, from its default path. Rules 92004 and 92203 fired as expected; rule 100103 did not fire — correct, since the path isn't one of the denylisted folders.

**Positive test (confirms the rule catches the real-world pattern):** Manually created and ran a batch file from a genuinely suspicious location:
```powershell
Set-Content -Path "$env:TEMP\test_from_temp.bat" -Value "dir"
Start-Process "$env:TEMP\test_from_temp.bat"
```
Result: rule **100103 fired at level 12**, with the correct MITRE tag (**T1059.003**, not the mislabeled T1105 from 92203), and a description naming the actual condition that matched — PowerShell spawning cmd.exe to run a script from `AppData\Local\Temp`.

## Bonus finding (logged, not fixed in this exercise)

While investigating, a separate issue turned up: stock rule **92052** ("Windows command prompt started by an abnormal process," level 4, tagged T1059.003) fired repeatedly and turned out to be a false positive — Splunk's own internal `postgres.exe` process spawning `cmd.exe` to run `splunk.exe show-decrypted`, a routine internal Splunk operation (`parentUser`/`user` = `NT SERVICE\Splunkd`). This is a tuning problem, not an attack, and is logged as a follow-up task in the project roadmap rather than addressed here, since it's unrelated to the T1059.003 technique itself.

## What this distinguishes

- **Expected telemetry:** Sysmon Event ID 11 (file create) and Event ID 1 (process create) for any PowerShell → cmd.exe → batch-file chain, regardless of location.
- **Confirmed detection (stock rules):** Generic, low/moderate-severity visibility (92004, 92203) with no path/content awareness and one mislabeled MITRE tag.
- **Confirmed detection (after the fix):** High-severity, correctly-labeled detection specifically when the same process chain touches a real-world commonly-abused location — verified both negatively (lab path, no fire) and positively (Temp path, fired correctly).

## Lessons learned

- A rule's severity level is a human decision baked into its XML, not something derived from the underlying telemetry — a "level 6" alert isn't inherently more or less dangerous than a "level 4" one unless the rule author's logic actually reflects real risk.
- MITRE technique tags on stock rules can be wrong or imprecise — a rule author's assumption about *why* a pattern usually occurs can get baked into a tag that doesn't hold for every case that matches.
- Behavioral detection and content/location-based detection solve different problems; combining weak individual signals into a narrower composite condition is a practical way to get useful severity grading without an unmaintainable allowlist.
- Not every good idea is worth building immediately — the full correlation-rule design was sound, but recognizing it as a larger, separate task (and logging it rather than letting it stall this exercise) is itself a useful engineering judgment call.
- False positives found along the way (the Splunk/92052 finding) are worth logging and deferring rather than either ignoring or scope-creeping into the current exercise.

## Files in this folder

- `rule.xml` — the deployed custom rule (100103)
- `images/` — screenshots covering the stock-rule investigation, the deployment, and both verification runs
