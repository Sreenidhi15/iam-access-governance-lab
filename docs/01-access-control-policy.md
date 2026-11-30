# Access Control Policy

| | |
|---|---|
| **Document ID** | POL-AC-001 |
| **Version** | 1.3 |
| **Owner** | Head of Information Security (`it.security`) |
| **Approved by** | Risk & Compliance Committee |
| **Approval date** | 2026-01-15 |
| **Next review** | 2027-01-15 |
| **Classification** | Internal |

> **Scope note.** This is a simulation. `cyberlab.local` is a fictional
> organisation and every individual named in this repository is invented. The
> policy is written as a real one would be, because the purpose of the lab is to
> practise the artefact, not to describe the lab.

---

## 1. Purpose

This policy establishes how access to information systems at cyberlab.local is
granted, modified, reviewed and removed. It exists to ensure that at any point
in time the organisation can answer three questions with evidence rather than
assertion:

1. Who has access to what?
2. Why do they have it?
3. Who decided that, and when did somebody last confirm it is still correct?

## 2. Scope

Applies to all identities in the hybrid directory — on-premises Active
Directory (`cyberlab.local`) and Microsoft Entra ID — covering:

- Employee accounts
- Contractor and other non-employee accounts
- Administrative accounts
- Service and non-human accounts
- External B2B guest accounts

Out of scope: endpoint device management, network segmentation, and physical
access. These are governed separately and are recorded as exclusions in the
Statement of Applicability with justifications.

## 3. Policy statements

### 3.1 Least privilege

Access is granted at the minimum level required to perform the role. Where a
broader entitlement would be more convenient to administer, the narrower one is
granted regardless.

### 3.2 Role-based access control

Access derives from a defined role in the role catalog
(`data/organization/roles.json`), not from copying another user's access.
Each role defines three sets:

| Set | Meaning |
|---|---|
| **Birthright** | Granted automatically on joining the role. No approval needed. |
| **Requestable** | May be granted on request with a recorded approval. |
| **Prohibited** | Must never be held by anyone in this role, under any circumstances. |

Cloning an existing user's access when provisioning is forbidden. It is the
single most effective mechanism for propagating privilege creep through an
organisation, because it copies accumulated error along with legitimate access.

### 3.3 Authoritative source

The HR feed (`data/organization/hr-authoritative-feed.csv`) is the authoritative
record of who works here and in what capacity. An account that does not
reconcile to it is an exception requiring a named owner or removal.

### 3.4 Segregation of duties

No individual shall hold a combination of entitlements that would allow them to
both execute and conceal a transaction. Conflicts are defined in
`data/organization/sod-matrix.json` and tested on every control run.

Where a conflict cannot be removed without preventing the role from functioning,
it may be accepted — but only under section 3.8.

### 3.5 Privileged access

Privileged entitlements:

- Must be held on a **dedicated administrative account**, separate from the
  holder's day-to-day account. The day-to-day account is used for mail and web
  browsing; a privileged account used the same way makes every phishing email a
  potential domain compromise.
- Are subject to **monthly** recertification, not quarterly.
- Are capped at a defined maximum number of holders per entitlement.
- Where marked PIM-eligible-only, must be activated just in time with
  justification and approval, not permanently assigned.

### 3.6 Non-employee access

Contractor accounts must carry an expiry date not exceeding the contract end
date, with a maximum initial duration defined per role. Provisioning is refused
without one.

External guest accounts require a named internal sponsor and a sponsorship end
date. Where a sponsor leaves, their sponsored guests must be reassigned or
revoked.

### 3.7 Periodic review

| Scope | Frequency |
|---|---|
| All user access | Quarterly |
| Privileged access | Monthly |
| Service and non-human accounts | Quarterly |
| External guest access | Quarterly |

**Non-response is treated as revoke, not approve.** A reviewer who does not
respond has not certified anything, and treating silence as approval converts
inaction into a grant. This is the most frequently challenged clause in this
policy and it is deliberate.

### 3.8 Risk acceptance

A control exception may be accepted only where all of the following hold:

- A named risk owner at an appropriate level accepts it in writing
- A specific compensating control is identified, documented and **tested**
- The acceptance carries an **expiry date**
- It is recorded in `data/organization/sod-exceptions.json`

An acceptance past its expiry is not an acceptance. The access reverts to its
original severity and a separate governance finding is raised. Acceptances are
not renewed administratively; renewal requires re-testing the compensating
control.

Self-approval is not permitted: a manager may not accept the risk of their own
team's privileged access.

### 3.9 Logging and evidence

Every access change writes an audit record. Records are append-only and
hash-chained so that alteration or deletion is detectable. Audit records are
retained for seven years.

### 3.10 Entitlement catalog

Every grantable access right must be registered in the entitlement catalog with
an owner, a risk rating and its segregation of duties functions. Automation will
not grant an entitlement that is not in the catalog.

An entitlement nobody has defined is an entitlement nobody can review.

## 4. Roles and responsibilities

| Role | Responsibility |
|---|---|
| Head of Information Security | Owns this policy; owns privileged access and SoD conflict rules |
| Entitlement owners | Define what an entitlement confers; certify it during reviews |
| Line managers | Certify that their reports' access matches their duties |
| IT Operations | Execute provisioning, modification and deprovisioning |
| HR | Maintain the authoritative worker record, including accurate termination dates |
| Risk & Compliance Committee | Approve risk acceptances; review the exception register quarterly |

## 5. Compliance and exceptions

Compliance is measured by the automated control tests in
`compliance/control-matrix.md`. Results are published each campaign.

Any exception to this policy follows section 3.8.

## 6. Framework mapping

| Requirement | Section |
|---|---|
| ISO/IEC 27001:2022 A.5.15 Access control | 3.1, 3.2 |
| ISO/IEC 27001:2022 A.5.16 Identity management | 3.3, 3.6 |
| ISO/IEC 27001:2022 A.5.18 Access rights | 3.2, 3.7 |
| ISO/IEC 27001:2022 A.5.3 Segregation of duties | 3.4 |
| ISO/IEC 27001:2022 A.8.2 Privileged access rights | 3.5 |
| ISO/IEC 27001:2022 A.8.15 Logging | 3.9 |
| NIST SP 800-53 r5 AC-2 Account management | 3.3, 3.7 |
| NIST SP 800-53 r5 AC-5 Separation of duties | 3.4 |
| NIST SP 800-53 r5 AC-6 Least privilege | 3.1, 3.5 |
| NIST SP 800-53 r5 AU-9 Protection of audit information | 3.9 |
| SOC 2 CC6.1 Logical access security | 3.1, 3.5 |
| SOC 2 CC6.2 Registration and authorisation | 3.3, 3.7 |
| SOC 2 CC6.3 Access modification and removal | 3.4, 3.7 |

## 7. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2025-09-02 | Initial issue |
| 1.1 | 2025-11-10 | Added non-human account scope |
| 1.2 | 2025-12-18 | Added PIM-eligible requirement for Global Administrator |
| 1.3 | 2026-01-15 | Added expiry requirement and self-approval prohibition to risk acceptance |
