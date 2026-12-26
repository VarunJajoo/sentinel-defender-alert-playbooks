# Vulnerable device

**Trigger:** Critical vulnerability or high exposure on a device. This is risk, not proof of attack.

## Ask first
- Is it internet facing or business critical?
- Is it being exploited? Check the CISA KEV catalogue.

## Investigate
```kusto
// Run in Defender advanced hunting
DeviceTvmSoftwareVulnerabilities
| where CveId == "CVE-YYYY-NNNNN"
| project DeviceName, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel, RecommendedSecurityUpdate
```

## Decide
- **Likely benign:** Already patched, or the affected component is not present.
- **Likely malicious:** Exploited CVE on an exposed device with related alerts.

## Contain
Patch, or restrict access until patched.

## Escalate if
Actively exploited, or signs of compromise.

## Close with
Verdict and reason, affected users and devices, IOCs, actions taken and any tuning needed.
