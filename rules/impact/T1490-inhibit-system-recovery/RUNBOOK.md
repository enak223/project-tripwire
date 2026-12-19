# RUNBOOK: T1490 — Inhibit System Recovery

**Rule IDs:** 101044 (shadow/backup deletion) / 101045 (recovery disable + WMI shadow removal)
**Level:** 13 (High) | **Tactic:** Impact
**Platform:** Windows | **Log Source:** Sysmon event 1 (process creation) -> Wazuh

**Confidence:** 🟢 High. Deleting Volume Shadow Copies, wiping backups, and disabling Windows recovery are
near-universal ransomware pre-encryption steps with almost no legitimate interactive use. A hit is a
strong, high-severity signal that encryption/destruction may be imminent — act fast. **Validated live
2026-12-18** on win11-workstation: 101044 fired on `vssadmin delete shadows` via Sysmon event 1 (captured
alert in `validation/alert_sample.json`).

---

## Alert Summary
A process on the host tried to destroy the system's recovery options — deleting Volume Shadow Copies,
deleting backups, or turning off Windows Recovery/boot failure recovery. Ransomware does this immediately
before (or alongside) encryption so victims cannot restore from local copies. Treat as an active
destructive incident until proven otherwise.

## What Triggered It
Sysmon logged a process creation (event 1) whose command line matched a recovery-inhibition pattern:
- **101044** — `vssadmin delete shadows` / `vssadmin resize shadowstorage`, `wmic shadowcopy delete`, or
  `wbadmin delete catalog|systemstatebackup|backup`.
- **101045** — `bcdedit … recoveryenabled no` / `bootstatuspolicy ignoreallfailures`, or shadow copies
  removed via WMI/PowerShell (`Remove-CimInstance`/`Remove-WmiObject … Win32_Shadowcopy`).

Tripwire rules chain from stock 61603 (Sysmon process creation) and add T1490 tagging at level 13.

## Detection Architecture Notes
- Matching the **command line** means the rule fires whether or not the deletion succeeds (the process is
  logged at creation), which is what you want for a destructive action.
- These LOLBins (`vssadmin`, `wbadmin`, `bcdedit`, `wmic`) are signed Windows tools, so detection relies on
  the arguments, not the binary. A renamed copy would evade the `vssadmin`/etc. literal; pair with the
  generic process-creation baseline to catch that (roadmap).
- No Sysmon event 10/PowerShell dependency — this uses event 1 only, so it is unaffected by the
  PowerShell-channel forwarding issue noted elsewhere in this homelab.

## False Positive Scenarios
- A backup admin intentionally pruning shadow storage (`vssadmin resize shadowstorage`) or clearing an old
  backup catalog — rare, and verifiable with the operator.
- A disk-imaging or recovery-media tool that adjusts `bcdedit`. Confirm the parent process and the user.
- Legitimate use is uncommon and deliberate; treat an unexpected hit as malicious until confirmed.

## Triage Steps
1. Read `win.eventdata.commandLine`, `image`, `parentImage`, and `user` from the alert: which tool, what
   exact arguments, launched by what, as whom?
2. Is the parent a shell, a script, Office, or an unexpected process? A scripted/chained invocation is a
   strong malicious signal.
3. Check the host for encryption activity right now: mass file renames/modifications, ransom notes, new
   high-CPU processes. This alert often precedes encryption by seconds to minutes.
4. Correlate with recent alerts on the host: initial access, execution, defense evasion (Defender disabled),
   or credential access — build the kill chain.
5. **Contain immediately** if encryption signs are present: isolate the host from the network, preserve
   volatile evidence, and begin IR. Do not shut down (loses memory evidence) unless encryption is active
   and spreading.
6. Scope backups: confirm whether off-host/immutable backups are intact — those are the recovery path once
   local shadows are gone.

## Malicious Example
Typical ransomware recovery-inhibition burst before encryption:

    vssadmin delete shadows /all /quiet            (101044)
    wmic shadowcopy delete                         (101044)
    wbadmin delete catalog -quiet                  (101044)
    bcdedit /set {default} recoveryenabled no      (101045)
    bcdedit /set {default} bootstatuspolicy ignoreallfailures   (101045)

## Escalation Criteria
Escalate immediately (this is a high-severity, time-critical alert):
- Any hit not tied to a known, authorized maintenance action.
- The command was launched by a script, a shell chain, or an unusual parent.
- Concurrent signs of encryption, Defender tampering, or other kill-chain alerts on the host.
