# Impossible travel

**Trigger:** Sign-ins from places too far apart for the time between them.

## Ask first
- Is the user travelling or on a VPN or proxy?
- Same device and browser? Did MFA succeed?

## Investigate
```kusto
SigninLogs
| where TimeGenerated > ago(24h)
| where UserPrincipalName =~ "user@contoso.com"
| project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType, DeviceDetail, UserAgent
| order by TimeGenerated asc
```

## Decide
- **Likely benign:** Known VPN exit, same managed device, user confirms.
- **Likely malicious:** Unknown device or IP, unexpected MFA prompts, new inbox rules or MFA methods afterwards.

## Contain
Revoke sessions, reset the password and review MFA methods.

## Escalate if
The account is privileged or other accounts share the source IP.

## Close with
Verdict and reason, affected users and devices, IOCs, actions taken and any tuning needed.
