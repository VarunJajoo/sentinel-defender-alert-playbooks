# Lateral movement

**Trigger:** Remote execution or one host connecting to many others.

## Ask first
- Which source host and account?
- Is this expected admin activity?

## Investigate
```kusto
DeviceNetworkEvents
| where TimeGenerated > ago(1h)
| where RemotePort in (445, 3389, 5985, 5986) and ActionType == "ConnectionSuccess"
| summarize Targets = dcount(RemoteIP), IPs = make_set(RemoteIP, 20) by DeviceName, InitiatingProcessAccountName, RemotePort
| where Targets >= 10

// Run separately: shells started by remote execution services
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where InitiatingProcessFileName in~ ("psexesvc.exe", "wmiprvse.exe", "wsmprovhost.exe")
| where FileName in~ ("cmd.exe", "powershell.exe")
| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine
```

## Decide
- **Likely benign:** Scanner, patching or management server matching its schedule.
- **Likely malicious:** Workstation reaching many hosts, or an account used where it never signs in.

## Contain
Isolate the source device and disable or reset the account.

## Escalate if
A domain controller or privileged account is involved.

## Close with
Verdict and reason, affected users and devices, IOCs, actions taken and any tuning needed.
