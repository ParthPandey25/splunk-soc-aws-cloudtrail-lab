# SOC Incident Triage Study Guide (IR-001: Alert → Triage → Report)

> **Purpose:** Use this guide to explain [`IR-001_Root_Login_No_MFA.md`](incident_reports/IR-001_Root_Login_No_MFA.md) step-by-step in SOC Analyst interviews when asked: *"Walk me through an alert from trigger to closure."*

---

## 1. The 60-Second Interview Summary
> *"In my Splunk Cloud SOC lab, rule `CR-02` (mapped to MITRE `T1078`) fired on a successful AWS Root console login without MFA from an unrecognized external IP (`203.0.113.88`). During triage, I pivoted on the source IP in CloudTrail and found the attacker ran `GetAccountSummary`, created a backdoor IAM user (`svc_backup_agent`), and generated an access key within 5 minutes. Following NIST SP 800-61, I contained the session, deleted the rogue user and key, rotated the Root password with hardware MFA, and added geo-fencing + an AWS Organizations SCP to block interactive Root logins."*

---

## 2. Step-by-Step Breakdown (Every Detail Explained)

### Step 1: Alert Trigger (Detection)
* **Rule:** `CR-02` (`T1078 - Valid Accounts`)
* **SPL Query:**
  ```spl
  index=aws_cloudtrail eventName=ConsoleLogin "responseElements.ConsoleLogin=Success"
  | where 'additionalEventData.MFAUsed'="No" OR 'userIdentity.type'="Root"
  ```
* **Why it matters:** AWS Root accounts have unrestricted permissions across the entire account. A Root login *without* MFA is a Critical (P1) alert even if it's an admin, because interactive Root logins should never happen in normal operations.

### Step 2: Alert Triage (True Positive vs. False Positive)
1. **Check `sourceIPAddress` (`203.0.113.88`):** Not in corporate VPN/office IP allow-list.
2. **Check `userAgent`:** First `Mozilla/5.0` (browser console login), then `aws-cli/2.15.0 Python/3.11` 2 minutes later — classic sign of an attacker switching from browser to CLI for speed/automation.
3. **Verdict:** **True Positive** — escalate immediately to Incident Response.

### Step 3: Scoping & Timeline Reconstruction
Pivot on `sourceIPAddress="203.0.113.88"` in Splunk to see everything the attacker did after logging in:
* `04:12:01` — `ConsoleLogin` (Root, no MFA)
* `04:14:15` — `GetAccountSummary` (`T1087` Account Discovery)
* `04:16:30` — `CreateUser` (`svc_backup_agent` — `T1136.003` Persistence)
* `04:17:02` — `CreateAccessKey` (`AKIAIOSFODNN7EXAMPLE` — programmatic backdoor)

### Step 4: Containment, Eradication & Recovery (NIST SP 800-61)
* **Containment:** Block/deny active Root session permissions.
* **Eradication:** Delete the backdoor IAM user `svc_backup_agent` and its access key `AKIAIOSFODNN7EXAMPLE`; check CloudTrail for any other persistence (new Lambda functions, EC2 instances, or STS trust policies).
* **Recovery:** Rotate the Root password (32-char passphrase) and enforce hardware FIDO2/YubiKey MFA.

### Step 5: Post-Incident Tuning & Prevention
* **Detection Tuning:** Add geo-fencing to flag logins from unexpected countries/ASNs and route `CR-02` to high-priority alerting.
* **Preventive Control:** Attach an AWS Organizations Service Control Policy (SCP) denying interactive Root logins altogether.
