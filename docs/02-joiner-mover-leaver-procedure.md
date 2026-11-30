# Joiner, Mover and Leaver Procedure

| | |
|---|---|
| **Document ID** | PRO-JML-001 |
| **Version** | 1.2 |
| **Owner** | IT Operations Manager (`it.operations`) |
| **Implements** | POL-AC-001 sections 3.2, 3.3, 3.6 |
| **Next review** | 2026-07-15 |

---

## 1. Joiner

### 1.1 Trigger

A record appears in the HR authoritative feed with status `Active` and a hire
date on or before today.

Future-dated hires are **not** provisioned early. An account that exists before
the person is entitled to it is standing access with nobody accountable for it.

### 1.2 Steps

| # | Step | Control |
|---|---|---|
| 1 | Read the HR record | Provisioning from any other source is refused |
| 2 | Resolve the role from the role catalog | An undefined role is refused, not guessed |
| 3 | Validate contractor constraints | Expiry mandatory; duration ceiling enforced |
| 4 | Create the account with a random initial credential | Credential never returned, never logged, must change at first logon |
| 5 | Grant **birthright entitlements only** | Requestable entitlements need a separate approved request |
| 6 | Write one audit record per entitlement granted | Not one record for the whole operation |

### 1.3 Execution

```powershell
Import-Module ./src/powershell/IAMLab/IAMLab.psd1
Invoke-IamJoiner -EmployeeId E1083 -PerformedBy <operator> -WhatIf   # preview
Invoke-IamJoiner -EmployeeId E1083 -PerformedBy <operator>           # execute
```

### 1.4 Refusals

The workflow refuses, rather than warns, in these cases:

- No HR record for the employee ID
- HR status is not `Active`
- The role is not in the role catalog
- A contractor role with no contract end date
- A contractor engagement longer than the role's maximum duration

A refusal is a control operating. Each one corresponds to a real failure mode:
accounts created from a help desk ticket with no HR backing, roles invented at
provisioning time, and contractor accounts with no end date are three of the
most common sources of orphaned access.

### 1.5 Credential handoff

Automation generates a random credential and never discloses it. The service
desk performs an identity-verified reset to hand over access. The provisioning
system never transmits a working credential.

---

## 2. Mover

### 2.1 Trigger

The HR feed records a role change, or a manager raises a transfer request.

### 2.2 The core principle

> Granting the new role's access is the easy half, and the half that gets done.
> Removing the old role's access is the half that silently does not happen.

That omission is the root cause of most segregation of duties conflicts found in
access reviews. Each individual move is reasonable; the cumulative result is a
finance clerk who can create a vendor, pay it and post the journal entry.

### 2.3 Steps

| # | Step | Control |
|---|---|---|
| 1 | Resolve previous and new role definitions | |
| 2 | Compute the difference | Entitlements birthright in **both** roles are left alone, not churned |
| 3 | Revoke previous-role entitlements not in the new role | This is the control |
| 4 | Revoke anything the new role **prohibits**, regardless of origin | |
| 5 | Grant new-role birthright entitlements | |
| 6 | Update role, prior role, title and department on the account | Prior role is retained so later reviews can attribute residual access |

### 2.4 Deliberate retention

Where access must be carried across for a documented handover:

```powershell
Invoke-IamMover -SamAccountName jbloggs -NewRoleId ROLE-FIN-ACCOUNTANT `
    -RetainEntitlement AD-GRP-FIN-AP `
    -RetentionJustification 'Covering month-end close during handover' `
    -RetentionExpiry (Get-Date '2026-05-31') `
    -PerformedBy <operator>
```

A justification is **mandatory**. Access carried across a role change without a
recorded reason is indistinguishable from access that was simply never removed,
and the distinction matters six months later when someone asks what happened.

Retention without an expiry date is recorded as an open-ended retention, which
is itself reported as an exception finding.

---

## 3. Leaver

### 3.1 Trigger

HR records a termination date, or the organisation decides on an involuntary
termination.

### 3.2 Service level

Access is removed within **one business day** of the effective termination date.

For involuntary terminations, access is removed **at or before the point of
notification**, not after. The workflow warns if a dismissal is processed
without `-Immediate`.

### 3.3 Order of operations

The sequence is deliberate and not interchangeable:

| # | Step | Why this order |
|---|---|---|
| 1 | **Revoke entitlements** | While the account exists and memberships are still enumerable |
| 2 | **Disable the account** | |
| 3 | **Revoke active sessions and refresh tokens** | Disabling does not invalidate tokens already issued; without this a leaver keeps working Microsoft 365 access for hours |
| 4 | **Set expiry and record deletion due date** | |

Disabling first and revoking afterwards is the common mistake. Once the object
is disabled or moved, memberships become harder to enumerate, and the
entitlements are then left attached to a dormant object indefinitely.

### 3.4 Retention, not deletion

The account is disabled and retained for 90 days before deletion. Immediate
deletion destroys the audit trail and orphans file ownership and mailbox data.

### 3.5 Hybrid consideration

In a hybrid identity model, disabling on-premises will propagate to Entra ID on
the next sync cycle — which can be up to 30 minutes. The workflow disables in
both directories explicitly rather than waiting, and revokes cloud sessions
immediately.

This is tracked as `RISK-013` in the risk register.

### 3.6 Execution

```powershell
Invoke-IamLeaver -SamAccountName ghale `
    -TerminationDate (Get-Date '2025-11-14') `
    -Reason Resignation `
    -PerformedBy <operator>
```

---

## 4. Verification

These workflows are not assumed to work. They are tested:

| Check | Control test |
|---|---|
| No terminated worker retains an enabled account | `CT-02` |
| Deprovisioning met the one-day SLA | `CT-02` |
| No account holds previous-role access | `CT-03` |
| Contractor accounts have bounded lifetimes | `CT-07` |

```powershell
Invoke-IamLeaverReconciliation   # daily
Invoke-IamMoverReconciliation    # monthly
Invoke-IamContractorExpiryReview # weekly
```

A finding here is not only an access problem. If the HR feed carried a
termination correctly and no deprovisioning occurred, the automation or the
handoff to it has failed, and **every other leaver since is suspect**. Treat a
single leaver finding as a trigger to re-check the whole population, not as one
account to fix.
