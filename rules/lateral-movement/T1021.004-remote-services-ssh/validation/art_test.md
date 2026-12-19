# ART Validation: T1021.004 — Remote Services: SSH

## Test Details
- **ART Technique:** T1021.004
- **Test ID:** Manual (brute force -> successful login)
- **Target:** ubuntu-webserver (Wazuh agent 003; auth.log via `/var/log/auth.log` + journald)
- **Attacker:** Kali Linux (192.168.248.130) — internal source
- **Date Validated:** 2026-12-18

## Command Sequence
Run from Kali. The first command reuses the validated T1110.001 brute-force test; the second uses the
credential to log in, which is what 101037/101036 detect.

    # 1. Valid-user brute force (trips stock 5763 -> Tripwire 101007)
    printf 'w1\nw2\nw3\nw4\nw5\nw6\nw7\nw8\nw9\nw10\n' > /tmp/wl.txt
    hydra -l lmtest -P /tmp/wl.txt 192.168.248.139 ssh -t 4 -f

    # 2. Within 10 minutes, log in with the valid credential (trips 5715 -> 101037 -> 101036)
    ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no lmtest@192.168.248.139 'exit'

## Result
- **Stock rule 5715 (sshd authentication success):** fires on the login — YES
- **Tripwire 101037 (internal SSH success, level 7):** fires live — **YES (validated)**
- **Decoder:** `sshd-session` correctly mapped to the `sshd` decoder chain; `srcip`, `srcport`, `dstuser`
  extracted — YES
- **MITRE mapping:** T1021.004 correctly tagged — YES
- **Tripwire 101036 (success after brute force, level 14):** **logic-verified** — confirmed via
  `wazuh-logtest` (the decoded `Accepted password` event carries the exact fields the rule keys on, and the
  correlation with 101007 + `same_srcip` is valid Wazuh syntax that loads clean). A clean live correlation
  fire is pending a reliable SSH-event forwarding window (see below).

## Validation Status
- **101037: Validated live** (🟡 Medium — visibility rule). Captured alert in `alert_sample.json`.
- **101036: Logic-verified** (🟢 High by design) — rule loads clean (`wazuh-analysisd -t`), fields and
  correlation confirmed with `wazuh-logtest`; live end-to-end correlation capture is pending because this
  host's SSH-event forwarding is intermittent (see Prerequisites / Environmental Notes).

## Prerequisites & Environmental Notes (discovered during testing on Ubuntu 26.04)
This technique needs SSH authentication events to reach the manager. On the Ubuntu 26.04 target several
things had to be true — all are real-world detection-engineering gotchas worth documenting:

1. **Agent must read the SSH log.** `/var/log/auth.log` is `640 syslog:adm`; the Wazuh agent runs as the
   non-root `wazuh` user, so it must be in the `adm` (text logs) and `systemd-journal` (journal) groups:

        sudo usermod -aG adm,systemd-journal wazuh && sudo systemctl restart wazuh-agent

   Group membership only applies to newly-spawned processes, so the agent must be fully restarted.

2. **Source of SSH events.** `/var/log/auth.log` is collected with `<log_format>syslog</log_format>`; it is
   reliable and matches the validated decoder. The host also collects `journald`, which carries the same
   SSH lines but is subject to a rotation bug (the collector refreshes its cursor on journal rotation and
   skips events). Prefer auth.log for SSH; if both are collected, SSH events are deduplicated by filtering
   `SYSLOG_IDENTIFIER=sshd-session` out of the journald input.

3. **Decoder mapping.** Ubuntu 26.04 OpenSSH logs under program name `sshd-session`; the custom decoder in
   `wazuh/decoders/tripwire_decoders.xml` maps it to the stock `sshd` chain. The manager must be restarted
   after the decoder is in place so the running `analysisd` loads it (`wazuh-logtest` reads decoders fresh
   from disk and can pass while the running engine has not yet reloaded them).

4. **OpenSSH brute-force defense.** OpenSSH 9.8+ `PerSourcePenalties` (on by default) throttles a source
   after repeated failures — which is exactly the brute-then-login sequence 101036 detects. For a clean
   lab test, temporarily set `PerSourcePenalties no`, then revert.

5. **Forwarding is intermittent on this host.** Even with the above fixed, SSH events reached the manager
   reliably only right after an agent/manager restart, then went quiet — a known Wazuh forwarding
   flakiness compounded by the OS upgrade and NAT between the `.31` and `.248` networks. 101037 was
   captured live in a post-restart window; a clean 101036 correlation capture is deferred to a future
   stable window.

## Alert Sample
See `alert_sample.json` (101037, captured live 2026-12-18).
