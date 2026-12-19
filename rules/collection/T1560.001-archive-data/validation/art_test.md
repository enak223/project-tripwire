# ART Validation: T1560.001 — Archive via Utility

## Test Details
- **ART Technique:** T1560.001
- **Test ID:** Manual (tar archive of a sensitive directory)
- **Target / Actor:** ubuntu-webserver — archive run by a logged-in user (auid >= 1000)
- **Date Validated:** 2026-12-18

## Prerequisite
Deploy the audit watch and reload rules on ubuntu-webserver:

    # /etc/audit/rules.d/tripwire.rules now includes the tripwire_archive watches
    sudo augenrules --load
    sudo auditctl -l | grep tripwire_archive

## Command Executed
Run as a normal logged-in user (not via sudo to root, so auid is a real user):

    tar czf /tmp/loot.tgz /etc/passwd /etc/hosts

## Result
- **auditd:** execve of /usr/bin/tar logged with key=tripwire_archive — YES
- **Stock rule 80700:** decodes the auditd event (parent/name `auditd`) — YES
- **Tripwire 101038 (base, level 0):** key match — YES
- **Tripwire 101039 (alert, level 6):** fires — **YES (validated live)**
- **execve args decoded:** `a0=tar a1=czf a2=/tmp/loot.tgz a3=/etc/passwd a4=/etc/hosts` — YES
- **MITRE mapping:** T1560.001 (Collection) correctly tagged — YES
- **Note:** `tar czf` also spawned `gzip`, producing a second 101039 — expected (tar invokes gzip).

## Alert Sample
See `alert_sample.json` (101039 `tar`, captured live 2026-12-18).
