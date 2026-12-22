# T1059.001 — PowerShell: Encoded Command Switch Abbreviation

**Tactic:** Execution
**Technique:** [T1059.001 — Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
**Atomic Test:** [Atomic Test #15 — ATHPowerShellCommandLineParameter -EncodedCommand parameter variations](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1059.001/T1059.001.md)
**Tool used:** `AtomicTestHarnesses` module (`Out-ATHPowerShellCommandLineParameter`)

## What this test simulates

PowerShell resolves any unambiguous prefix of a parameter name to the full parameter, so `-e`, `-en`, `-enc`, `-encode`, etc. all resolve to `-EncodedCommand`. Atomic Test #15 uses the `AtomicTestHarnesses` module to run a base64-encoded command through a deliberately abbreviated form of this switch, to test whether detection logic that only matches the fully-spelled-out switch misses the abbreviated forms attackers commonly use.

## What I expected vs. what actually happened

I initially assumed the test would simply "run PowerShell with base64, and the base64 content would trigger an alert." That assumption turned out to be wrong twice over, which is the real finding of this exercise.

### First run (via Invoke-AtomicTest, `-E` abbreviation)

Running the test as-is fired an existing stock Wazuh rule:

| Field | Value |
|---|---|
| `rule.id` | 92071 |
| `rule.level` | 12 |
| `rule.description` | A powershell process created by WMI executed a base64 encoded command |
| `parentImage` | `C:\Windows\System32\wbem\WmiPrvSE.exe` |
| `commandLine` | `powershell.exe -E <base64>` |

The alert fired — but not for the reason either of us expected. It wasn't a generic "base64 was detected" rule. It's a narrow, two-rule chain:

- **Rule 92069** (level 0): matches `parentImage` = `WmiPrvSE.exe` — i.e., "a process was started by WMI."
- **Rule 92070** (level 6, `if_sid: 92069`): matches `originalFileName` = `PowerShell.EXE` on top of that — i.e., "WMI started a PowerShell process."
- **Rule 92071** (level 12, `if_sid: 92070`): matches `commandLine` against `(?i)powershell\.exe.+\-(encodedcommand|e|ea|ec|encodeda|encode|en|enco)` — i.e., "...and that PowerShell process used one of these specific switch spellings."

See `images/03-rule-92071-definition.png` and `images/04-rule-92070-92071-chain.png`.

### The gap

Two real problems came out of reading that chain closely:

1. **Incomplete abbreviation coverage.** The regex in 92071 lists `e`, `ea`, `ec`, `en`, `enco`, `encode`, `encodeda`, `encodedcommand` — but is missing `enc`, `encod`, `encoded`, `encodedc`, `encodedco`, `encodedcom`, `encodedcomm`, `encodedcomma`, `encodedcomman`. Most notably, it's missing **`-enc`**, the single most common real-world abbreviation.
2. **Parent-process over-scoping.** The entire chain depends on rule 92069, which requires PowerShell's parent process to be `WmiPrvSE.exe`. The same encoded command launched any other way — from `cmd.exe`, a scheduled task, a document macro, double-clicked directly — never reaches 92070 or 92071 at all, regardless of how it's spelled.

This means the stock detection only covers one narrow launch path (WMI) and only some switch spellings within that path. See `images/02-locate-rule-file.png` for how the rule chain was located on the Wazuh manager (`/var/ossec/ruleset/rules/0800-sysmon_id_1.xml`).

## The fix: custom rule 100102

Rather than edit the stock ruleset (which gets overwritten on Wazuh updates), I wrote a new rule in `/var/ossec/etc/rules/local_rules.xml`:

```xml
<rule id="100102" level="12">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.originalFileName" type="pcre2">(?i)^PowerShell\.EXE$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s</field>
  <options>no_full_log</options>
  <description>PowerShell executed with an encoded command switch, any abbreviation (T1059.001) - independent of parent process</description>
  <mitre>
    <id>T1059.001</id>
  </mitre>
</rule>
```

Design decisions:
- **No parent-process dependency.** The rule matches on `originalFileName` + `commandLine` alone, so it fires no matter what spawned PowerShell.
- **Full abbreviation coverage.** The alternation list now covers every prefix from `e` through `encodedcommand`.
- **Trailing `\s` boundary.** The original rule's bare `e` alternative had no boundary after it, meaning it could in principle match as a loose substring (e.g. partway into `-ExecutionPolicy`). Requiring a space immediately after the matched switch means it only matches when the abbreviation is actually used as a standalone switch, not as a substring of an unrelated parameter name.

Deployment note: the first attempt failed to load (`systemctl restart wazuh-manager` errored out) because the new rule was added as a bare `<rule>` element, not wrapped in a `<group>` block — Wazuh requires every rule to live inside a `<group>`. See `images/05-restart-failure.png` and `images/06-fixed-local-rules-xml.png`.

## Verification

Two separate tests were run to confirm the fix addresses both problems independently:

**Test 1 — proving the gap (confirms 92071 misses `-enc` specifically):** Manually launched PowerShell from `cmd.exe` (not through WMI) using the `-enc` abbreviation:

```powershell
$command = 'Write-Host "manual encoded test"'
$bytes = [System.Text.Encoding]::Unicode.GetBytes($command)
$encoded = [Convert]::ToBase64String($bytes)
```
```
powershell.exe -enc <base64>
```

Result: rule **92071 did not fire** (wrong parent, and `-enc` isn't in its list). Rule **100102 fired** at level 12, confirmed by the alert event (`originalFileName: PowerShell.EXE`, `commandLine` containing `-enc`, `parentImage` = a normal `powershell.exe` parent, not WMI). See `images/07-wazuh-events-table.png` and `images/08-wazuh-dashboard.png`.

**Test 2 — original Atomic Test (confirms both rules coexist correctly):** Re-ran Atomic Test #15 as originally designed (via WMI, `-E` abbreviation). Both 92071 and 100102 fired on the same event, which is expected and correct — 100102 is meant to complement the stock rule, not replace it.

## What this distinguishes

Per the project's working rule, expected telemetry and confirmed detection are not the same thing:

- **Expected telemetry:** Sysmon Event ID 1 (process creation) for `powershell.exe`, regardless of parent or switch spelling.
- **Confirmed detection (before the fix):** Only encoded commands launched via WMI, using one of eight specific switch spellings (rule 92071).
- **Confirmed detection (after the fix):** Any encoded command on `powershell.exe`, any parent process, any of the fourteen switch spellings practically in use (rule 100102), in addition to the original WMI-specific rule still running alongside it.

## Lessons learned

- A fired alert does not mean the alert fired for the reason you expected. Always read the actual rule definition rather than assuming the description describes the complete logic.
- Rule chains (`if_sid`) can quietly scope a detection far narrower than its description implies — reading only the top rule in a chain gives an incomplete picture of what is and isn't covered.
- A regex alternation list is a liability if treated as exhaustive. Missing `-enc` from a list of "detects encoded PowerShell commands" is exactly the kind of gap that looks complete at a glance but fails in practice.
- Fixes belong in `local_rules.xml`, never in the stock ruleset, so they survive Wazuh updates.

## Files in this folder

- `rule.xml` — the deployed custom rule (100102)
- `images/` — screenshots covering the investigation, the chain discovery, the deployment error and fix, and the verification alerts
