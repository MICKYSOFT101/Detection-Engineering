# Detection Engineering: Detecting Credential Attacks in Microsoft Sentinel

**Scope:** Custom detection rules, attack simulation, alert triage, incident investigation, reporting
**Tools:** Microsoft Sentinel, KQL, Windows Security logs, MITRE ATT&CK

## Overview

This project covers detection and response: writing detection rules in Sentinel, simulating the attacks they target, and investigating the resulting alerts the way a SOC analyst would.

### Lab Diagram

<img width="2720" height="2560" alt="Lab diagram" src="https://github.com/user-attachments/assets/8b31b6f6-be04-48d7-a68d-e61edc4ad942" />

Log collection is covered separately in my [Azure Arc onboarding project](https://github.com/Tigerlove101/Onboarding-On-Prem-Windows-Servers-to-Azure-Arc-at-Scale-Using-Group-Policy). This project assumes Windows Security events from the lab machines are already available in the `SecurityEvent` table.

## Threat Model

| Attack | Why it matters | ATT&CK |
|---|---|---|
| Password guessing followed by a successful logon | Repeated wrong passwords against an Active Directory account, then a correct one, means the attacker may now have valid credentials | T1110.001 Password Guessing |
| Brute force against a single account | Repeated failed logons against one account from one source | T1110.001 Password Guessing |

**Design decision.** The lab's AD account lockout threshold is set to 3, which already limits brute force against normal user accounts. During testing I found that the lockout policy does not apply to the built-in domain Administrator account, so an attacker could keep guessing that account's password without being locked out. Detection 1 covers that gap by alerting when failures are followed by a successful logon. Detection 2 is a complementary rule for repeated failures against any single account.

## Detection Workflow

```mermaid
flowchart LR
    A[Windows Security events<br/>4624 / 4625] --> B[SecurityEvent table]
    B --> C[Sentinel analytics rule]
    C --> D[Alert]
    D --> E[Incident]
    E --> F[Triage and investigation]
    F --> G{Verdict}
    G -->|True positive| H[Respond / escalate]
    G -->|False positive| I[Tune rule]
```

## Detection Rules

| # | Detection | Severity | ATT&CK | Events |
|---|---|---|---|---|
| 1 | Password guessing: multiple failed logons followed by a successful logon | High | T1110.001 | 4625, 4624 |
| 2 | Brute force: repeated failed logons against one account | Medium | T1110.001 | 4625 |

Rules are created in Sentinel (Microsoft Defender portal) under **Microsoft Sentinel > Configuration > Analytics > Scheduled query rule**.

### Detection 1: Password guessing followed by success

**Logic.** Repeated failed logons against an Active Directory account followed by a successful logon to the same account.

Sentinel rule name: **failed logon followed by success**

```kql
SecurityEvent
| where EventID in (4624, 4625)
| summarize
    FailureCount = countif(EventID == 4625),
    SuccessCount = countif(EventID == 4624)
    by TargetAccount
| where FailureCount >= 2 and SuccessCount > 0
```

<img width="619" height="431" alt="Detection 1 analytics rule" src="https://github.com/user-attachments/assets/045bf732-30e6-4940-9e5e-3f37b8194530" />

### Detection 2: Brute force against one account

**Logic.** Repeated failures against one account from one source. The rule fires at 5 or more failures.

Sentinel rule name: **Bruteforce password guessing**

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedCount = count(), Hosts = make_set(Computer) by TargetAccount, IpAddress
| where FailedCount >= 5
```

<img width="656" height="460" alt="Detection 2 analytics rule" src="https://github.com/user-attachments/assets/ad6f22a8-4d05-4511-805e-b718405b187b" />

## Attack Simulations

All tests were run in an isolated lab against dedicated test accounts.

| Test | Simulated behavior | Expected rule | Result |
|---|---|---|---|
| 1 | Several failed logons followed by a successful logon | Detection 1 | Fired |
| 2 | Repeated bad passwords against one account | Detection 2 | Fired |

**Simulation method.** I intentionally typed wrong passwords several times at the console of the lab machines, followed by the correct password, to trigger the alerts. Because the logons were made at the keyboard, Windows recorded them as interactive logons (logon type 2) with a source IP of `127.0.0.1`.

## Incident Report

<img width="951" height="326" alt="Sentinel incidents list" src="https://github.com/user-attachments/assets/77c93f9f-d5a4-43c4-babf-2a2d86537f3b" />

### Incident 1

| Field | Value |
|---|---|
| Detected | 2026-10-02 15:04:48 UTC |
| Severity | Medium |
| Triggering rule | Detection 2: Brute force |
| Source IP | 127.0.0.1 (local console logon, logon type 2) |
| Failed attempts | 7 |
| Target accounts | moni, betty |
| Target host | MO1 |
| ATT&CK | T1110.001 |
| Verdict | Benign positive (authorized test) |

<img width="672" height="470" alt="Incident 1 details" src="https://github.com/user-attachments/assets/954e6e24-c13f-4265-85bb-c6ae62cff911" />

### Incident 2

| Field | Value |
|---|---|
| Detected | 2026-10-02 15:49:06 UTC |
| Severity | High |
| Triggering rule | Detection 1: Password guessing followed by success |
| Source IP | 127.0.0.1 (local console logon, logon type 2) |
| Failed attempts | 9, followed by a successful logon |
| Target account | moadmin |
| Target host | Mo-svr (domain controller) |
| ATT&CK | T1110.001 |
| Verdict | Benign positive (authorized test) |

<img width="665" height="472" alt="Incident 2 details" src="https://github.com/user-attachments/assets/33e29f83-e505-43d2-848a-e2114f762bc5" />

**Triage.** Both alerts reported failed logons against lab accounts. The timing, accounts, and hosts matched my planned test, so the activity was expected.

**Investigation.** I pivoted on the source IP to see every account and host involved, and checked whether any attempt succeeded. The queries showed 7 failed logons against `moni` and `betty` on MO1, and 9 failed logons against `moadmin` on Mo-svr followed by a successful logon:

<img width="785" height="494" alt="Pivot on source IP" src="https://github.com/user-attachments/assets/c52e3769-687d-4fb2-ac2f-68c452424c8a" />

<img width="937" height="454" alt="Investigation query results" src="https://github.com/user-attachments/assets/12d090c9-273a-48ad-854e-6edb428ef8f7" />

<img width="949" height="471" alt="Failed and successful logons" src="https://github.com/user-attachments/assets/32f9dce1-d96c-4d2f-af77-813df139923d" />

<img width="926" height="459" alt="Investigation results" src="https://github.com/user-attachments/assets/ce29fba7-3be7-4c38-8984-d7eb63126da5" />

**Closure notes.** The simulations and the alerts they generated were all expected. Both incidents were closed as benign positives.

## Triage and Escalation

For each alert:

1. Is the source internal or external, and is it normal for that host?
2. How many accounts are affected, and are any privileged?
3. Did any attempt succeed after the failures?
4. What happened after a successful logon?
5. Is this expected activity (admin task, service account, authorized test)?

**Escalation decision.** These incidents did not need escalation because they were authorized tests. In a production environment I would escalate if a privileged account is targeted, a successful logon follows the failures, multiple hosts are involved, or later activity suggests persistence or lateral movement. Incident 2 meets two of those conditions (privileged account and a successful logon), so outside of a test it would be escalated immediately.

## Improvements Identified

Reviewing the incidents showed a few ways to make these rules stronger:

- **Entity mapping:** The incidents showed 0 entities, so the account, host, and IP were not mapped. Mapping them would let Sentinel link related incidents and support entity pages.
- **Event order in Detection 1:** The rule counts failures and successes per account but does not check that the success came *after* the failures. Comparing timestamps would reduce false positives.
- **Local logons:** Console logons are recorded with a source IP of `127.0.0.1`. Grouping by `Computer` as well as `IpAddress` keeps local activity on different machines from being combined.

## Skills Demonstrated

Detection engineering | KQL | Microsoft Sentinel | MITRE ATT&CK | Alert triage | Incident investigation | Windows Security event analysis | Incident documentation
