# ART Validation: T1046 — Network Service Discovery

## Test Details
- **ART Technique:** T1046
- **Test ID:** Manual (Nmap port scan)
- **Executed From:** Kali Linux (192.168.248.130) — attacker
- **Target:** ubuntu-webserver (192.168.248.139)
- **Detected By:** Suricata on ubuntuai (192.168.248.20) monitoring ens37
- **Date Validated:** 2026-06-20

## Commands Executed

    nmap -sS -p 1-1000 192.168.248.139
    nmap -sS -sV --open -T4 -p- 192.168.248.139

## Result
- **Suricata ET SCAN signature fired:** YES — 21 alerts
- **Signature:** ET SCAN Possible Nmap User-Agent Observed (SID 2024364)
- **Wazuh rule 86601 overwrite:** Fired at level 10 YES
- **MITRE mapping:** T1046 correctly tagged YES
- **Source IP captured:** 192.168.248.130 YES

## Logtest Confirmation

    Phase 3:
    id: 86601
    level: 10
    description: Tripwire [T1046]: Network scan detected — ET SCAN Possible Nmap User-Agent Observed from 192.168.248.130
    mitre.id: T1046
    mitre.tactic: Discovery
    mitre.technique: Network Service Discovery

## Engineering Notes
- Basic SYN scan (-sS -p 1-1000) did NOT trigger ET SCAN signatures
- Service version scan (-sV) triggers Nmap HTTP user-agent signature via NSE
- Suricata must be monitoring the correct interface (ens37 = 192.168.248.0/24)
- UFW on ubuntu-webserver must allow port 22/tcp from Kali for SSH scan detection
- Wazuh 4.12 file load order constraint: overwrite="yes" required on built-in 86601

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 86601 (level 10)

**Result:** ✅ Detected after repair. Time-to-detect **~5.5 s** (Suricata detection to Wazuh alert).

**What was broken:**
1. Suricata on ubuntuai had been crash-looping since about 2026-07-12. Package upgrades reset the
   af-packet interface to `eth0`, which does not exist (restart counter reached 2,353). The October
   2026 config also dropped `ghostnet_otx.rules`. Fixed: `ens37` restored in 3 capture sections and
   the GhostNet rules re-added (backups `suricata.yaml.bak-2026-12-01` and `-b`).
2. With Suricata running, `nmap -sS -sV` still raised no alert. The June signature (ET 2024364, Nmap
   user-agent) needs an HTTP service, and ubuntu-webserver had only port 22 open. ET 2009582
   (`NMAP -sS window 1024`) is disabled by default and only matches `$EXTERNAL_NET` sources, so it can
   never fire for an attacker inside `HOME_NET`. Suricata saw the scan (6 flows, 1 ssh event) but no
   enabled signature matched it.

**Fix:** new local Suricata rule `suricata/tripwire_local.rules` (sid 1000101): any source sending
20+ bare SYNs to `$HOME_NET` within 10 s. Its message contains `portscan`, which 86601 already matches.

**Method for this run:** scan from Kali; Suricata's own detection timestamp (embedded in the alert)
and the Wazuh alert time both come from ubuntuai's clock.

| Run | Command (Kali) | Suricata detection (UTC) | Wazuh alert (UTC) | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 | `sudo nmap -n -sS -T4 192.168.248.139` | 04:01:32.433 | 04:01:37.941 | 5.5 s |
| 2026-12-04 | `sudo nmap -n -sS -p 1-200 -T4 192.168.248.139` | 14:40:03.938 | 14:40:04.742 | **0.8 s** |

Alert: signature_id 1000101, "TRIPWIRE portscan - TCP SYN burst from single source (T1046)",
src_ip 192.168.248.130. Slower than auditd rules, likely because eve.json (~970 MB) has never been rotated.

**Follow-up 2026-12-04:** the slowness had two causes, both fixed.
1. Suricata wrote its `stats` counters into eve.json every 8 s. Each record had 516 fields, over Wazuh's
   `analysisd.decoder_order_size` of 256, so every one raised "Too many fields for JSON decoder"
   (4,992 of the last 5,000 `ossec.log` lines). The eve-log `stats` type was commented out in
   `suricata.yaml`; the global stats section and `stats.log` still work.
2. eve.json (1.2 GB) and stats.log (549 MB) had never been rotated: Ubuntu's suricata 8.0.8 package ships
   no logrotate rule. Added `/etc/logrotate.d/suricata` (daily, keep 7, compress, `su suricata suricata`,
   `create 0664 suricata suricata`, SIGHUP via `/run/suricata.pid`). The Wazuh manager reads eve.json
   through a bind mount of the whole folder, so rename-and-create rotation is safe.

Re-measured after the first rotation: **0.8 s**, and the alert came from the newly created eve.json,
which also proves Wazuh follows the file across rotations.

---

## Captured alert (real)

Extracted on 2026-12-04 from the Wazuh manager's alert log (`/var/ossec/logs/alerts/`), trimmed to the
fields a reviewer needs; `full_log` is cut at 240 characters. Earlier "Alert Sample" sections in this record
are hand-written summaries, not captured output.

**Rule 86601**

```json
{
  "timestamp": "2026-12-04T15:28:31.980+0000",
  "rule": {
    "id": "86601",
    "level": 10,
    "description": "Tripwire [T1046]: Network scan detected — TRIPWIRE portscan - TCP SYN burst from single source (T1046) from 192.168.248.130",
    "mitre": [
      "T1046"
    ]
  },
  "agent": {
    "id": "000",
    "name": "wazuh.manager"
  },
  "location": "/var/log/suricata/eve.json",
  "srcip": "192.168.248.130",
  "full_log": "{\"timestamp\":\"2026-12-04T10:28:30.618030-0500\",\"flow_id\":1809997245972952,\"in_iface\":\"ens37\",\"event_type\":\"alert\",\"src_ip\":\"192.168.248.130\",\"src_port\":58469,\"dest_ip\":\"192.168.248.139\",\"dest_port\":111,\"proto\":\"TCP\",\"ip_v\":4,\"pkt_src\":\"wire"
}
```

---

## Cleanup

**Left behind by the test:** nothing on the target. An Nmap scan only sends packets.

**Cleanup command:** none needed.
