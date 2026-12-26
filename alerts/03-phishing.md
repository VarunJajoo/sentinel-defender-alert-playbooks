# Phishing email

**Trigger:** Defender for Office 365 detection or a user report.

## Ask first
- Who received it?
- Did anyone click, reply, open the file or enter credentials?

## Investigate
```kusto
EmailEvents
| where TimeGenerated > ago(7d)
| where SenderFromAddress =~ "sender@example.com"
| project TimeGenerated, NetworkMessageId, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes

// Run separately: who clicked?
UrlClickEvents
| where TimeGenerated > ago(7d)
| where Url has "bad-domain.example"
| project TimeGenerated, AccountUpn, Url, ActionType, IsClickedThrough
```

## Decide
- **Likely benign:** Known sender, authentication passes, links and files are clean.
- **Likely malicious:** Spoofed or lookalike sender, credential page or malicious attachment.

## Contain
Purge the message with Threat Explorer, block sender, URL and file hash, and reset anyone who entered credentials.

## Escalate if
Users interacted, or it targets finance or executives.

## Close with
Verdict and reason, affected users and devices, IOCs, actions taken and any tuning needed.
