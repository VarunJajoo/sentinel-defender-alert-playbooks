# Sentinel and Defender alert playbooks

Study notes on how I would triage ten common alerts with Microsoft Sentinel and Defender XDR.

**Status:** draft study material. The queries have not been tested against live data, and nothing here comes from an employer or client.

| # | Alert | MITRE ATT&CK |
| --- | --- | --- |
| 1 | [Impossible travel](alerts/01-impossible-travel.md) | T1078.004 |
| 2 | [Password spray](alerts/02-password-spray.md) | T1110.003 |
| 3 | [Phishing email](alerts/03-phishing.md) | T1566.001, T1566.002 |
| 4 | [Malware or ransomware](alerts/04-malware-ransomware.md) | T1204.002, T1486 |
| 5 | [Suspicious PowerShell](alerts/05-powershell.md) | T1059.001, T1027 |
| 6 | [Credential dumping](alerts/06-credential-dumping.md) | T1003.001 |
| 7 | [Inbox rule or app consent](alerts/07-inbox-rule-oauth.md) | T1114.003, T1564.008, T1528 |
| 8 | [Unusual cloud download](alerts/08-data-exfiltration.md) | T1530, T1567 |
| 9 | [Lateral movement](alerts/09-lateral-movement.md) | T1021, T1047, T1569.002 |
| 10 | [Vulnerable device](alerts/10-vulnerable-device.md) | Exposure, not an attack technique |

## Triage flow
1. **Understand** the alert: who, what, when, which asset.
2. **Validate** against normal behaviour for that user or device.
3. **Scope** other users, hosts and indicators.
4. **Decide:** true positive, benign positive or false positive.
5. **Contain**, following approval rules for disruptive actions.
6. **Document** and close, or escalate.

An **alert** is one detection. An **incident** groups related alerts into one case.

## Notes on the queries
Queries use `TimeGenerated`, as in Sentinel. In Defender-only advanced hunting tables, use `Timestamp`. Tables appear only if the matching data connector is enabled. Replace example values before running.

[Incident report template](templates/incident-report.md)
