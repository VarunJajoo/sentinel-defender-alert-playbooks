# Suspicious PowerShell

**Trigger:** Encoded or download-and-run command lines.

## Ask first
- Which user and parent process started it?
- What does the decoded command do?

## Investigate
```kusto
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine matches regex @"(?i)\s[-/]e(c|n|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}"
    or ProcessCommandLine has_any ("DownloadString", "Invoke-WebRequest", "IEX", "FromBase64String")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```

## Decide
- **Likely benign:** Known management tool or admin script from the expected account.
- **Likely malicious:** Started by Office, mshta or a browser, or fetches code from an unknown domain.

## Contain
Isolate the device, remove persistence and block indicators.

## Escalate if
Run as SYSTEM or admin, or seen on several devices.

## Close with
Verdict and reason, affected users and devices, IOCs, actions taken and any tuning needed.
