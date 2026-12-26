# Password spray

**Trigger:** One source tries a few passwords against many accounts.

## Ask first
- How many accounts were targeted?
- Did any sign-in from that source succeed?

## Investigate
```kusto
// Interactive sign-ins only. Also check AADNonInteractiveUserSignInLogs.
SigninLogs
| where TimeGenerated > ago(1h)
| summarize Failed = countif(ResultType == "50126"),
            Targeted = dcountif(UserPrincipalName, ResultType == "50126"),
            SucceededUsers = make_set_if(UserPrincipalName, ResultType == "0", 20)
    by IPAddress
| where Targeted >= 5
```

## Decide
- **Likely benign:** Office NAT or a misconfigured application with a stale password.
- **Likely malicious:** Many accounts fail from one unfamiliar IP, especially with a success.

## Contain
Block the source, and reset and revoke sessions for any account with a success.

## Escalate if
Any sign-in succeeded or privileged accounts were targeted.

## Close with
Verdict and reason, affected users and devices, IOCs, actions taken and any tuning needed.
