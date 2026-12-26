# Unusual cloud download

**Trigger:** Bulk download or data loss prevention alert.

## Ask first
- What data, how much and from where?
- Is there a business reason? Is the user leaving?

## Investigate
```kusto
CloudAppEvents
| where TimeGenerated > ago(24h)
| where ActionType == "FileDownloaded"
| summarize Files = count(), Sample = make_set(ObjectName, 10) by AccountDisplayName, IPAddress, bin(TimeGenerated, 10m)
| where Files > 100
```

## Decide
- **Likely benign:** Sync client, migration or approved backup on a managed device.
- **Likely malicious:** Sensitive files, unmanaged device or unfamiliar IP, followed by external sharing.

## Contain
Revoke sessions and sharing links; restrict the account with approval.

## Escalate if
Personal or regulated data is involved. Bring in legal and privacy teams.

## Close with
Verdict and reason, affected users and devices, IOCs, actions taken and any tuning needed.
