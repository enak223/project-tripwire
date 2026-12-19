# RUNBOOK: T1021.004 — Remote Services: SSH

**Rule IDs:** 101037 (internal SSH success, visibility) / 101036 (success after brute force)
**Level:** 7 (101037) / 14 (101036) | **Tactic:** Lateral Movement
**Platform:** Linux | **Log Source:** Syslog/Journald -> Wazuh

**Confidence:** 🟡 Medium (101037) / 🟢 High (101036). 101037 is a visibility rule — it fires on
every successful interactive SSH from an internal (RFC1918) source, so it has expected false
positives from normal admin activity and is kept low (level 7). 101036 is the high-signal escalation:
it only fires when a successful login lands within 10 minutes of a valid-user brute-force burst
(101007) from the *same* source IP — guessed-then-used credentials, which is lateral movement, not an
admin typo. **Validation:** 101037 validated live 2026-12-18 (captured alert in `validation/alert_sample.json`); 101036 logic-verified via `wazuh-logtest` (clean live correlation pending a stable SSH-forwarding window on the 26.04 host — see `validation/art_test.md`). The brute-force chain 101007 is validated live.

---

## Alert Summary
An attacker moved laterally over SSH. In the high-confidence case (101036), a source IP that was just
guessing passwords against a valid account succeeded in logging in — the credential was brute-forced
and then used for access. The visibility case (101037) is any successful SSH from inside the network,
surfaced for review.

## What Triggered It
- **101037** — stock rule 5715 (sshd authentication success) fired and the source IP is in the defended
  internal range (`192.168.248.0/24`, the homelab subnet). Tripwire adds T1021.004 tagging at level 7.
  On another network, set `<srcip>` to your own internal CIDR (one CIDR per tag; this Wazuh build
  rejects a comma-separated list in a single `<srcip>`).
- **101036** — a 101037 event occurred and the same source IP had already triggered 101007 (valid-user
  brute force) within the preceding 600 s. Escalated to level 14.

## Detection Architecture Notes
- 101036 chains from 101037 (not from 5715 directly) so the two rules never shadow each other:
  101037 fires first and 101036 escalates the same event when the correlation holds.
- `<same_srcip />` ties the success to the attacking IP, not to any other recent login.
- The 600 s window assumes the attacker uses the guessed credential promptly; a slow attacker who waits
  longer still trips 101037 for review but not the escalation. Widen `timeframe` if your environment
  needs a longer correlation horizon.
- Depends on the same sshd-session decoder fix documented in the T1110.001 runbook — without it stock
  SSH rules (5715/5760/5763) do not fire on Ubuntu 22.04 OpenSSH 9.x.

## False Positive Scenarios
- **101037:** routine admin SSH between internal hosts, jump-box usage, Ansible/CI over SSH. Expected —
  this rule is for visibility and hunting, not alerting. Build an allowlist of known admin source IPs
  if the volume is noisy.
- **101036:** a legitimate user who fat-fingered a password 8+ times (tripping 101007) and then logged
  in correctly. Rare, but review the source IP and account before escalating.

## Triage Steps
1. Read the source IP (`srcip`) and destination user (`dstuser`) from the alert.
2. Is the source IP a known admin/jump host? If not, treat as suspicious.
3. For 101036, pull the preceding brute-force alert (101007) for the same IP — how many attempts, which
   account, over what span?
4. Confirm the successful login on the target:

        grep "Accepted" /var/log/auth.log | grep <src_ip>

5. Check what the session did: new processes, sudo use, files written, outbound connections.
6. If lateral movement is confirmed, isolate the source host, rotate the compromised credential, and
   block the source IP:

        sudo ufw deny from <src_ip> to any port 22

7. Check whether the source host itself was the entry point (correlate alerts on that agent).

## Malicious Example
An attacker on an already-compromised internal host brute-forces SSH against a second internal server,
guesses a valid user's password, and logs in to pivot deeper:

    hydra -l deploy -P wordlist.txt ssh://192.168.248.139   (brute force — 101007)
    ssh deploy@192.168.248.139                              (success — 101037, then 101036)

## Escalation Criteria
Escalate immediately if:
- 101036 fires (brute force followed by success) — treat the account as compromised.
- 101037 fires from a source IP with no business reason to SSH to the target.
- The session is followed by privilege escalation, persistence, or further lateral alerts.
