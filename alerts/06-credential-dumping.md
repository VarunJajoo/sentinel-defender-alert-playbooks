# Credential dumping

**Trigger:** Alert for access to LSASS memory or a known dumping tool.

## Ask first
- Which account ran it, and with what rights?
- Which accounts had signed in to that device?

## Investigate
```kusto
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName !~ "lsass.exe"
| where FileName in~ ("mimikatz.exe", "procdump.exe", "procdump64.exe")
    or ProcessCommandLine has_any ("sekurlsa", "lsass", "comsvcs.dll")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine
```

## Decide
- **Likely benign:** Approved security testing or vendor troubleshooting, confirmed by ticket.
- **Likely malicious:** Unexpected user, temp folder, renamed tool, or logons to other hosts soon after.

## Contain
Isolate the device and reset exposed credentials.

## Escalate if
Always escalate unapproved dumping, urgently if domain admins were exposed.

## Close with
Verdict and reason, affected users and devices, IOCs, actions taken and any tuning needed.
