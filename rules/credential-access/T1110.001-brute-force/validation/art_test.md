# ART Validation: T1110.001 — SSH Brute Force Password Guessing

## Test Details
- **ART Technique:** T1110.001
- **Test ID:** Manual (Hydra SSH brute force)
- **Executed On:** ubuntu-webserver (192.168.248.139) — target
- **Executed From:** Kali Linux (192.168.248.130) — attacker
- **Date Validated:** 2026-06-20

## Command Executed

    hydra -l fakeuser -P /usr/share/wordlists/rockyou.txt ssh://192.168.248.139 -t 4 -f

## Pre-requisites Discovered During Testing
- UFW on ubuntu-webserver was blocking port 22/tcp from IPv4 (only IPv6 rule existed)
- Fix: sudo ufw allow 22/tcp on ubuntu-webserver
- OpenSSH 9.x penalty system blocked Kali IP after repeated failures — fix: sudo systemctl restart ssh
- rockyou.txt was compressed on Kali — fix: sudo gunzip /usr/share/wordlists/rockyou.txt.gz
- Ubuntu 22.04 splits SSH into sshd and sshd-session processes
- Custom decoder required to map sshd-session to Wazuh sshd decoder chain

## Result
- **Journald:** Failed auth events captured YES
- **Wazuh rule 5710:** Fired for each individual failed attempt YES
- **Wazuh rule 5712:** Fired at brute force threshold (8 attempts/120s) YES
- **Wazuh Tripwire rule 101006:** Fired at level 14 YES
- **MITRE mapping:** T1110.001 correctly tagged YES

## Alert Sample

    Rule: 5710 (level 5) -> sshd: Attempt to login using a non-existent user
    Src IP: 192.168.248.130

    Rule: 5712 (level 10) -> sshd: brute force trying to get access to the system. Non existent user.
    Src IP: 192.168.248.130

    Rule: 101006 (level 14) -> Tripwire [T1110.001]: SSH brute force — non-existent user from 192.168.248.130
    Src IP: 192.168.248.130

## Engineering Notes
- sshd-session program_name matches ^sshd pattern in Wazuh decoder (confirmed via logtest)
- Custom tripwire_decoders.xml not strictly required but documents the Ubuntu 22.04 SSH split
- Detection is fully functional end-to-end without any decoder modification

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 101006 (level 14)

**Result:** ✅ Detected after repair. Time-to-detect **~1 s**.

**What was broken:** 101006 and 101007 used `<if_matched_sid>` with `<same_source_ip />` but no
`frequency` or `timeframe`, so they never fired. Stock rule 5712 still detected the attack (pre-fix run:
5712 at 2026-12-02 03:37:47.107 UTC, about 1 s after the 8th attempt), but no Tripwire alert appeared.
The June alert sample in this record has no timestamp, full log or agent ID, so it was not a captured alert.

**Fix:** both rules are now plain children of the stock frequency rules (`<if_sid>5712</if_sid>` and
`<if_sid>5720</if_sid>`). `same_source_ip` was removed because Wazuh rejects context options without
`if_matched`, and 5712 already enforces the same source.

**Method for this run:** 12 SSH attempts as non-existent user `fakeuser` from ubuntuai
(`ssh -o BatchMode=yes ...`) instead of Hydra from Kali, so every timestamp comes from one clock.

| Run (UTC) | Attempts | Last attempt | Alert | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 (post-fix) | 12 | 14:22:02.357 | 14:22:03.203 (101006) | ~1 s (0.85 s after the last attempt) |

### How it was measured
Single clock: the attack was launched from ubuntuai (192.168.248.20) over SSH, the finish time was
taken on ubuntuai with `date -u` right after the SSH session closed, and the alert time was read from
`alerts.json` in the Wazuh manager container, which also runs on ubuntuai. Both timestamps therefore
come from the same clock. Caveats: ubuntuai's clock was drifting (chrony reported 67,736 ppm and a
0.56 s backward step was observed), so sub-second figures carry about ±0.6 s of noise, and the finish
time is recorded slightly after the command really finished, which biases the figure slightly downward
(the true time-to-detect is a little longer than the figure shown).

---

## Re-validation 2026-12-04 — 101007 (valid user)

**Rule:** 101007 (level 14)

**Result:** ✅ Detected after repair. Fired on the 8th failed password, about **1 s** after it was logged.

**What was broken:** 101007 was a child of stock rule **5720**, which never fired. A current OpenSSH
`Failed password` line first matches 5716 and then its more specific child **5760**, so the alert is
recorded as 5760. 5720 counts only events that end as 5716, so it never reaches its 8 failures. The stock
brute-force rule that does fire is **5763** (8 × 5760 from the same source in 120 s).

**Pre-fix run (02:29 UTC, 2026-12-05):** 10 wrong passwords for `u-webserver` with Hydra from Kali produced
9 × 5760 and **5763** (level 10), but no 101007.

**Fix:** `<if_sid>5720,5763</if_sid>`. 5720 is kept in case an older log format ever produces it.
`wazuh-analysisd -t` passed before the manager restart.

**Post-fix run:**

    hydra -l u-webserver -P /tmp/wrong.txt ssh://192.168.248.139 -t 4    # 10 wrong passwords, from Kali

| Run (UTC) | Attack (Kali clock) | Triggering attempt (webserver journal) | Alert (manager) | Time-to-detect |
|---|---|---|---|---|
| 2026-12-05 | 02:32:28.358 → 02:32:37.405 | 02:32:34 (8th failure) | 02:32:35.086 (101007) | ~1 s |

The alert fired while Hydra was still running. This run used three clocks (Kali, ubuntu-webserver, ubuntuai)
and the journal time has one-second precision, so the figure is approximate; the 101006 run above is the
single-clock measurement.

**Captured alert:**

```json
{
  "timestamp": "2026-12-05T02:32:35.086+0000",
  "agent": {
    "id": "003",
    "name": "ubuntu-webserver",
    "ip": "192.168.31.133"
  },
  "data": {
    "srcip": "192.168.248.130",
    "srcport": "51326",
    "dstuser": "u-webserver"
  },
  "location": "journald",
  "rule": {
    "id": "101007",
    "level": 14,
    "description": "Tripwire [T1110.001]: SSH brute force — valid user from 192.168.248.130",
    "mitre": {
      "id": [
        "T1110.001"
      ],
      "tactic": [
        "Credential Access"
      ],
      "technique": [
        "Password Guessing"
      ]
    },
    "groups": [
      "tripwiretripwire",
      "credential_access",
      "brute_force"
    ]
  },
  "full_log": "Dec 05 02:32:34 u-webserver sshd-session[23160]: Failed password for u-webserver from 192.168.248.130 port 51326 ssh2"
}
```

The `groups` value `tripwiretripwire` is a separate finding: the outer `<group name="tripwire">` lacks the
trailing comma Wazuh expects, so it is joined to the inner `tripwire,…` list.

---

## Captured alert (real)

Extracted on 2026-12-04 from the Wazuh manager's alert log (`/var/ossec/logs/alerts/`), trimmed to the
fields a reviewer needs; `full_log` is cut at 240 characters. Earlier "Alert Sample" sections in this record
are hand-written summaries, not captured output.

**Rule 101006**

```json
{
  "timestamp": "2026-12-02T14:22:03.203+0000",
  "rule": {
    "id": "101006",
    "level": 14,
    "description": "Tripwire [T1110.001]: SSH brute force — non-existent user from 192.168.248.20",
    "mitre": [
      "T1110.001"
    ]
  },
  "agent": {
    "id": "003",
    "name": "ubuntu-webserver"
  },
  "location": "journald",
  "srcip": "192.168.248.20",
  "full_log": "Dec 02 14:22:01 u-webserver sshd-session[14937]: Invalid user fakeuser from 192.168.248.20 port 44696"
}
```

This capture is from the 2026-12-02 re-validation, run from ubuntuai (192.168.248.20) rather than Kali.

---

## Cleanup

**Left behind by the test:** nothing on the target from Hydra itself (failed logins only). Setup added a UFW rule
`allow 22/tcp`, which is kept on purpose because SSH is used for lab access. If CASEFILE's approved block-IP
response ran, Kali (192.168.248.130) could remain blocked.

**Cleanup command:** only if Kali is blocked: remove the matching `iptables` rule.

**Checked on ubuntu-webserver, 2026-12-04:** `sudo iptables -S | grep -c 192.168.248.130` → `0`, and the same for `nft list ruleset` → `0` (Kali is not
blocked). `ufw status` shows `22/tcp ALLOW` (intended).
