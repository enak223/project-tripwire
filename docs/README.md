# Tripwire Guides

How Tripwire rules are written, tested and shipped. Every guide is based on what actually happened while
building and re-validating the library, including the mistakes, so the same ones are not made twice.

| Guide | Read it when you are… |
|---|---|
| [Rule writing](RULE_WRITING.md) | adding a new detection: telemetry, auditd rule, Wazuh rule, tuning, repo layout |
| [Wazuh rule levels](WAZUH_RULE_LEVELS.md) | choosing a level, or wondering why a rule is 3, 9 or 14 |
| [ART testing](ART_TESTING.md) | proving a rule works: running the test, measuring time-to-detect, capturing the alert, cleaning up |
| [Sigma conversion](SIGMA_CONVERSION.md) | writing the Sigma companion rule and compiling it to Splunk / Elastic |

The short version of the workflow:

1. Pick the ATT&CK technique (v18.1) and the telemetry that sees it.
2. Write the auditd (or Suricata) rule and the Wazuh rule; test with `wazuh-analysisd -t` and `wazuh-logtest`.
3. Run the attack, measure time-to-detect, capture the real alert, run the cleanup and check it.
4. Write the Sigma rule, runbook and validation record; regenerate `coverage/` and `sigma/compiled/`.
5. Push. CI checks the XML, the ATT&CK mapping, the Sigma rules and the generated files, and loads the
   rules into a real Wazuh 4.12 manager.
