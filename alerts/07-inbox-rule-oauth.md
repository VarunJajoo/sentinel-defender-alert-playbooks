# Inbox rule or app consent

**Trigger:** New forwarding or deleting mail rule, or a suspicious app consent.

## Ask first
- Did the user create it?
- Was there a risky sign-in just before?

## Investigate
```kusto
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "UpdateInboxRules")
| where Operation =~ "UpdateInboxRules" or Parameters has_any ("ForwardTo", "RedirectTo", "ForwardingSmtpAddress", "DeleteMessage", "MoveToFolder")

// Run separately: app consent
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName == "Consent to application"
| project TimeGenerated, InitiatedBy, TargetResources, Result
```

## Decide
- **Likely benign:** Rule or app the user can explain and policy allows.
- **Likely malicious:** External forwarding, hiding security or finance mail, unknown app with mail access.

## Contain
Remove the rule or app grant, revoke sessions and reset the password.

## Escalate if
Finance or executive mailbox, or mail already left the organisation.

## Close with
Verdict and reason, affected users and devices, IOCs, actions taken and any tuning needed.
