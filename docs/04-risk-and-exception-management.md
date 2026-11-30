# Risk and Exception Management

| | |
|---|---|
| **Document ID** | PRO-RSK-001 |
| **Version** | 1.1 |
| **Owner** | Head of Information Security (`it.security`) |
| **Implements** | POL-AC-001 section 3.8 |
| **Next review** | 2026-07-15 |

---

## 1. Risk register

`compliance/risk-register.csv` records fifteen identity-related risks. Each
carries:

- An inherent rating, before controls
- The existing controls, with the control test that evidences them
- A residual rating, after controls
- A treatment decision and a named owner

### 1.1 Rating scale

**Likelihood:** Rare, Unlikely, Possible, Likely, Almost certain
**Impact:** Minor, Moderate, Major, Severe

|              | Minor | Moderate | Major | Severe |
|--------------|-------|----------|-------|--------|
| Almost certain | Medium | High | High | Critical |
| Likely         | Medium | Medium | High | Critical |
| Possible       | Low | Medium | High | Critical |
| Unlikely       | Low | Low | Medium | High |
| Rare           | Low | Low | Medium | Medium |

### 1.2 The coverage rule

> Every risk rated **High or Critical inherent** must map to at least one
> automated control test.

A high inherent risk with no test behind it is an assertion, not a control.
This is enforced, not aspirational: `New-ComplianceMatrix.ps1` reports gaps and
the Pester suite fails the build if one exists.

### 1.3 Residual risk is not zero

Several risks remain Medium after treatment. This is correct and should be
stated plainly rather than engineered away on paper:

- `RISK-005` (privileged account compromise) stays High residual because the
  impact is severe regardless of how well the likelihood is controlled.
- `RISK-006` (unowned service accounts) stays High because service accounts are
  structurally hard to certify — they have no manager, and the review process
  is built around managers.

An organisation claiming all risks reduced to Low has usually adjusted the
ratings rather than the controls.

---

## 2. Exception register

`data/organization/sod-exceptions.json` holds formal risk acceptances for
segregation of duties conflicts that cannot be remediated.

### 2.1 When an acceptance is valid

All four, with no exceptions:

| Requirement | Why |
|---|---|
| Named risk owner at an appropriate level | Somebody must be accountable |
| Specific compensating control, documented **and tested** | An untested compensating control is a hope |
| Expiry date | See 2.3 |
| Recorded in the register | An undocumented acceptance is indistinguishable from an oversight |

### 2.2 Scope

| Scope | Applies to | Use for |
|---|---|---|
| `Role` | Everyone holding the role | Conflicts intrinsic to a job function |
| `Account` | One named account | Individual circumstances; administrative accounts, which carry no role |

### 2.3 Expiry is the whole point

An acceptance past its expiry date **is not an acceptance**. The engine:

1. Reverts the finding to the conflict's original severity
2. Raises a separate `RiskAcceptanceExpired` governance finding

Renewal requires re-testing whether the compensating control is still
operating. It is not an administrative extension.

> An exception register that silently renews itself is how organisations end up
> with permanent exceptions nobody has examined in four years. It is the first
> thing an experienced auditor samples.

`SODEX-003` in this lab is deliberately left expired — seventeen days past
renewal as at the reference date — so the detection can be demonstrated.

### 2.4 Self-approval

`SODEX-003` also illustrates a second, subtler weakness: it was approved by the
IT Operations Manager, accepting the risk of his own team's privileged access.
That is self-approval, and it is a governance defect **independent of whether
the acceptance is current**.

This is worth noticing because the automated test catches the expiry but not the
self-approval. Not every control failure is machine-detectable, and a reviewer
who only reads the tool output will miss this one.

### 2.5 When the compensating control is not real

`SODEX-005` claims that Global Administrator is assigned PIM-eligible rather
than permanently. The privileged access review (`CT-06`) tests whether that is
actually true, and currently reports the assignment as permanent.

**An acceptance whose compensating control is not operating is not a valid
acceptance.** This is exactly the kind of gap a control test catches and a
document review does not — which is the argument for automating control testing
rather than relying on periodic attestation.

---

## 3. Current exception position

| ID | Scope | Applies to | Conflict | Expires | Status |
|---|---|---|---|---|---|
| SODEX-001 | Role | `ROLE-SEC-ENGINEER` | SOD-006 | 2027-01-20 | Current |
| SODEX-002 | Account | `adm-rmenon` | SOD-005 | 2026-07-20 | Current |
| SODEX-003 | Account | `adm-kjensen` | SOD-005 | 2026-03-14 | **Expired** |
| SODEX-004 | Account | `joconnor` | SOD-007 | 2026-05-19 | Current |
| SODEX-005 | Account | `adm-mbrown` | SOD-005 | 2027-01-20 | Current, **control not verified** |
| SODEX-006 | Role | `ROLE-SEC-ENGINEER` | SOD-005 | 2027-01-20 | Current |
| SODEX-007 | Account | `adm-mbrown` | SOD-006 | 2027-01-20 | Current |

Review quarterly. For each, ask:

1. Is the conflict still present?
2. Is the compensating control still operating, and what evidences that?
3. Has anything changed that would allow remediation instead?
4. Is the risk owner still in post and still the right level?

## 4. Reviewing the register

```powershell
Invoke-IamSodAnalysis | Where-Object {
    $_.Evidence['disposition'] -in @('RiskAccepted', 'RiskAcceptanceExpired')
} | Select-Object SamAccountName,
    @{n='Conflict';   e={$_.Evidence['conflictId']}},
    @{n='Acceptance'; e={$_.Evidence['acceptanceId']}},
    @{n='Expires';    e={$_.Evidence['acceptanceExpiresOn']}},
    @{n='Disposition';e={$_.Evidence['disposition']}}
```
