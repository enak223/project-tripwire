# RUNBOOK: T1003.007 — OS Credential Dumping via /proc Filesystem
**Rule ID:** 101001 | **Level:** 12 (Critical) | **Tactic:** Credential Access
**Platform:** Linux | **Log Source:** Auditd → Wazuh

**Confidence:** 🟡 Medium. Detects reliably (captured alert, ~0.4–1.5 s) and the 2026-12-04 false-positive tuning was logtest-verified. Scope is narrow by design: only `/proc/1/environ`, and only from login sessions (auditd `auid>=1000`), so a compromised service with no login session, or a read of another process's `environ`, is not covered. The auditd rule was also missing after a reboot until 2026-12-02.

---

## Alert Summary
A process read a file under `/proc/` that is monitored for credential harvesting activity.
The `/proc/<pid>/environ` file exposes the complete environment of a running process,
which frequently contains passwords, API keys, database credentials, and session tokens
passed via environment variables.

## What Triggered It
Auditd caught a syscall (openat/readlink) against a monitored `/proc` path,
tagged with audit key `tripwire_proc_cred`. The rule fires when the key matches
in the Wazuh auditd event stream.

## Known Limitations (Homelab Context)
- Wazuh 4.12 has a confirmed bug where `audit.exe` is truncated at hyphen characters
  (e.g. `/usr/libexec/ptyxis-agent` decodes as `/usr/libexec/ptyxis`). Fixed in 4.14.
- ubuntu-webserver runs a GNOME desktop which generates background `/proc` reads
  from processes like `ptyxis-agent` and `gsd-housekeeping`. The auditd rule is
  scoped to `/proc/1/environ` specifically to minimize noise.
- Rule is logtest-confirmed working. Tuned 2026-12-04 with three level-3 child rules
  (below CASEFILE's level-9 forwarding threshold), each confirmed with `wazuh-logtest`
  against real captured events:
  - **101020**: denied reads (`audit.success: no`, EACCES). systemctl and systemd user
    sessions try to open `/proc/1/environ` and get nothing; 20 such alerts on Dec 2-4.
  - **101018** / **101019**: reads with no login session (`auid` unset) by `ps` running
    from `/var/ossec`, or by Wazuh's own binaries. The agent's `wazuh-control` calls
    `ps -p` (checkpid/pstatus), and `ps` opens `/proc/1/environ` at startup; this caused
    750 alerts in one burst on Dec 2 before the auditd `auid>=1000` filter existed. The
    filter now drops these at the source; the rules are a backstop if it is loosened.
  - `ps` is deliberately **not** excluded by name: `ps eww -p 1` as root prints PID 1's
    environment, which is this technique. A successful read from a login session
    (e.g. `sudo cat /proc/1/environ`, auid 1000) still fires 101001 at level 12.

## False Positive Scenarios
- `sudo` reading `/proc/self/loginuid` or `/proc/self/fd/*` during privilege escalation
- `auditctl` reading `/proc/<pid>/status` during rule reload
- Security monitoring agents inspecting process state
- Any process reading `/proc/self/*` (its own process info)
- Desktop session processes (systemctl, systemd --user) attempting `/proc/1/environ`
  and being denied (EACCES) → handled by child rule 101020 (level 3)
- Wazuh agent start/stop/status (`wazuh-control` → `ps -p`) → handled at the auditd
  level by the `auid>=1000` filter, with child rules 101018/101019 as a backstop

## Triage Steps
1. Check `audit.command` field — is the process name expected/known?
2. Check `audit.auid` — which user initiated this?
3. Check the exact path in the alert — `/proc/1/environ` is highest severity;
   `/proc/self/status` is likely benign
4. Check for preceding suspicious activity from the same user/session
5. Cross-reference with T1136.001 or T1053.003 alerts in the same timeframe

## Escalation Criteria
Escalate immediately if:
- The reading process is not a known system or monitoring tool
- The target path is `/proc/1/environ` or another high-value process
- Alert follows recent account creation, privilege escalation, or lateral movement
- Multiple credential access alerts in a short window

## References
- https://attack.mitre.org/techniques/T1003/007/
- https://github.com/enak223/project-ghostnet (GhostNet ART validation)
- Wazuh bug: https://github.com/wazuh/wazuh/issues/18477
