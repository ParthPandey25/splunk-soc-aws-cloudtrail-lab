# Incident Response Report: IR-001
**Incident Title:** Unauthorized AWS Root Account Console Login Without MFA  
**Severity:** CRITICAL (P1)  
**Framework:** NIST SP 800-61 Rev. 2 / NIST CSF  
**Lead Analyst:** Parth Pandey (`@ParthPandey25`)  
**Date Logged:** 2026-09-02 | **Status:** Closed (Resolved, Verified & Tuned)

---

## 1. Executive Summary
On `2026-09-02 04:12:01 UTC`, Splunk detection rule `CR-02` (`MITRE T1078 — Valid Accounts`) triggered on a successful AWS Root console login without Multi-Factor Authentication (`MFAUsed="No"`) from an unrecognized external IP (`203.0.113.88`). Within 5 minutes of the initial browser login, the actor pivoted to `aws-cli` to enumerate IAM (`GetAccountSummary`), create a persistence user (`svc_backup_agent`), and generate programmatic access keys (`CreateAccessKey`).

The incident was contained by revoking active Root privileges, deleting the rogue IAM identity and access key, rotating Root credentials with hardware FIDO2 MFA, and deploying an AWS Organizations Service Control Policy (SCP) to block future interactive Root logins.

---

## 2. Phase 1: Detection & Raw Telemetry

### Triggering SPL Rule (`CR-02`)
```spl
index=aws_cloudtrail eventName=ConsoleLogin "responseElements.ConsoleLogin"=Success
| where 'additionalEventData.MFAUsed'="No" AND 'userIdentity.type'="Root"
| table _time, sourceIPAddress, userAgent, userIdentity.arn, additionalEventData.MFAUsed
```

### Raw CloudTrail Event Excerpt (Sanitized)
```json
{
  "eventTime": "2026-09-02T04:12:01Z",
  "eventSource": "signin.amazonaws.com",
  "eventName": "ConsoleLogin",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.88",
  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
  "userIdentity": {
    "type": "Root",
    "principalId": "123456789012",
    "arn": "arn:aws:iam::123456789012:root"
  },
  "additionalEventData": {
    "MFAUsed": "No",
    "LoginTo": "https://console.aws.amazon.com/console/home"
  },
  "responseElements": {
    "ConsoleLogin": "Success"
  }
}
```

---

## 3. Phase 2: Triage, Scoping & Timeline Reconstruction

### Initial Triage Checks
1. **IP Reputation & Allow-List Check:** `203.0.113.88` is not part of our corporate VPN or lab NAT gateway range.
2. **User-Agent Anomaly:** The session began with a Windows browser (`Mozilla/5.0`) and switched to `aws-cli/2.15.0 Python/3.11` two minutes later—a strong indicator of scripted post-exploitation.
3. **Verdict:** **True Positive (P1)** — escalated immediately.

### Full Attack Timeline (Pivoting on `sourceIPAddress="203.0.113.88"`)
```spl
index=aws_cloudtrail sourceIPAddress="203.0.113.88"
| sort _time
| table _time, eventName, userIdentity.type, userAgent, requestParameters.userName, errorCode
```

| Timestamp (UTC) | Event Name | Identity | User-Agent | Target / Outcome | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `04:12:01` | `ConsoleLogin` | `Root` | `Mozilla/5.0` | Console login succeeded (`MFAUsed="No"`) | `T1078` |
| `04:14:15` | `GetAccountSummary` | `Root` | `aws-cli/2.15.0` | Enumerated IAM limits, roles, and MFA status | `T1087.004` |
| `04:16:30` | `CreateUser` | `Root` | `aws-cli/2.15.0` | Created backdoor IAM user `svc_backup_agent` | `T1136.003` |
| `04:17:02` | `CreateAccessKey` | `Root` | `aws-cli/2.15.0` | Generated key `AKIAIOSFODNN7EXAMPLE` for persistence | `T1098.001` |

### Indicators of Compromise (IoCs)
- **Source IP:** `203.0.113.88`
- **Created Rogue IAM User:** `arn:aws:iam::123456789012:user/svc_backup_agent`
- **Compromised Access Key ID:** `AKIAIOSFODNN7EXAMPLE`

---

## 4. What Went Wrong & Analyst Mistakes Caught During Triage

Documenting honest gaps found while running and reviewing this investigation:

1. **Why the Compromise Happened (Root Cause):**
   - Root MFA had been temporarily disabled during early lab setup and never re-enabled, and legacy Root credentials were left in an unencrypted `.env` backup file.
2. **Mistake 1 — Initial Rule Used `OR` Instead of `AND`:**
   - My first draft of `CR-02` used `MFAUsed="No" OR userIdentity.type="Root"`, which caused noisy alerts whenever a legitimate IAM user logged in without MFA or a Root API check ran.
   - **Correction:** Changed the logic to `MFAUsed="No" AND userIdentity.type="Root"`, and added a companion rule to correlate any `ConsoleLogin` followed by `CreateUser` or `CreateAccessKey` within 10 minutes.
3. **Mistake 2 — Narrow Initial Scoping (`ConsoleLogin` Only):**
   - Initially I only inspected `ConsoleLogin` events and almost missed the `aws-cli` persistence actions (`CreateUser`, `CreateAccessKey`) because they came from a different `userAgent`.
   - **Correction:** Pivoted on `sourceIPAddress` and `userIdentity.principalId` across *all* CloudTrail events, not just `signin.amazonaws.com`, and checked `StopLogging` / `DeleteTrail` to confirm CloudTrail had not been tampered with.

---

## 5. Phase 3: Containment, Eradication & Recovery

1. **Containment (Immediate):**
   - Revoked active console sessions and enforced a strict password policy:
     ```bash
     aws iam put-account-password-policy \
       --minimum-password-length 14 \
       --require-symbols --require-numbers --require-uppercase --require-lowercase
     ```
2. **Eradication (Remove Persistence):**
   - Deleted the rogue access key and backdoor IAM user, then verified zero remaining keys or inline policies:
     ```bash
     aws iam delete-access-key --user-name svc_backup_agent --access-key-id AKIAIOSFODNN7EXAMPLE
     aws iam delete-user --user-name svc_backup_agent
     aws iam list-users --query "Users[?UserName=='svc_backup_agent']"
     ```
   - Audited `us-east-1` and secondary regions for unauthorized `RunInstances`, `CreateFunction` (Lambda), or `UpdateAssumeRolePolicy` events—none found.
3. **Recovery:**
   - Rotated the Root account password (32-character random passphrase) and bound a hardware FIDO2/YubiKey MFA device.

---

## 6. Phase 4: Post-Incident Tuning & Preventive Controls

- **Tuned Splunk Rule (`CR-02 v2`):** Added `AND` logic + ASN/geo-location check so logins from unexpected countries/ASNs raise severity to `CRITICAL` automatically.
- **Preventive Control:** Attached an AWS Organizations Service Control Policy (SCP) denying all interactive Root actions outside break-glass recovery.
- **Verification:** Re-ran the simulated Root-without-MFA test case; `CR-02 v2` triggered within 45 seconds with zero false positives from normal IAM logins.
