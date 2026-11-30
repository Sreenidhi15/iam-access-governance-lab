# Identity Lifecycle Management & Access Governance Lab

[![CI](https://github.com/Sreenidhi15/iam-access-governance-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Sreenidhi15/iam-access-governance-lab/actions/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/Pester-60%20passing-2f7a4d)](tests/IAMLab.Tests.ps1)
[![Controls](https://img.shields.io/badge/control%20tests-10-1f4f73)](compliance/control-matrix.md)
[![ISO/IEC 27001:2022](https://img.shields.io/badge/ISO%2FIEC%2027001%3A2022-Annex%20A-1f4f73)](compliance/iso27001-statement-of-applicability.csv)
[![NIST SP 800-53 r5](https://img.shields.io/badge/NIST%20SP%20800--53-r5-1f4f73)](compliance/control-matrix.md)
[![SOC 2](https://img.shields.io/badge/SOC%202-CC6%20%7C%20CC7-1f4f73)](compliance/control-matrix.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-6b7280)](LICENSE)

An identity governance programme for a simulated enterprise: joiner/mover/leaver
automation across Active Directory and Microsoft Entra ID, ten automated control
tests mapped to **ISO/IEC 27001:2022**, **NIST SP 800-53 r5** and **SOC 2**, and
periodic access review campaigns that execute their revocations rather than
merely recording them.

Everything writes to a hash-chained audit trail and produces an audit evidence
pack with an integrity manifest.

> **This is a lab simulation, not production work.** `cyberlab.local` is a
> fictional organisation and every individual in this repository is invented.
> What is real is the code, the control logic, the framework mapping and the
> evidence it produces.

---

## Run it in thirty seconds

No domain controller, no tenant, no credentials. The simulated provider runs the
entire pipeline on any machine with PowerShell 5.1 or later.

```powershell
git clone https://github.com/<your-username>/identity-governance-lab.git
cd identity-governance-lab
./src/powershell/scripts/Invoke-LabDemo.ps1 -Reset
```

That builds the directory, runs the control tests, exercises the lifecycle
workflows, opens and closes an access review campaign, re-runs the tests to show
the delta, and exports a verifiable evidence pack.

Then render the dashboard:

```powershell
python src/python/generate_dashboard.py
```

---

## What it found in the committed sample run

| | Before review | After review |
|---|---|---|
| Total findings | 41 | 22 |
| Critical | 13 | 1 |
| Controls passing | 1 of 10 | 3 of 10 |

184 entitlement assignments reviewed across 53 accounts. 33 lines carried risk
flags. 23 revocations decided and **23 executed**. Audit trail: 151 records,
hash chain intact.

---

## Proof it runs

Unedited output from the scripts in this repository. Every figure below is
reproducible with `Invoke-LabDemo.ps1 -Reset`.

### The end-to-end pipeline

Builds the directory, runs the control tests, exercises joiner/mover/leaver,
opens and closes a review campaign, then re-tests to show the delta.

![End-to-end governance pipeline](docs/screenshots/01-demo-run.png)

### A control test finding, in full

One critical segregation of duties conflict with the specific entitlements on
each side, the risk it creates, the compensating control, the remediation and
the framework references — followed by leaver reconciliation and audit chain
verification.

![Control detail](docs/screenshots/04-control-detail.png)

### Access control posture dashboard

Generated from the evidence pack by `src/python/generate_dashboard.py`
(standard library only — no `pip install`).

![Access control posture dashboard](docs/screenshots/02-dashboard.png)

### Evidence integrity and framework coverage

Campaign results including the revoked-versus-executed comparison, the audit
chain verification, and every ISO 27001, NIST and SOC 2 requirement traced to
the control test that evidences it.

![Evidence integrity and framework coverage](docs/screenshots/05-evidence-and-coverage.png)

### Test suite

![60 Pester tests passing](docs/screenshots/03-tests-passing.png)

---

## How it works

### The organisation

| File | What it holds |
|---|---|
| `data/organization/hr-authoritative-feed.csv` | 45 workers — the authoritative source of who works here |
| `data/organization/roles.json` | 16 roles, each with birthright, requestable and **prohibited** entitlement sets |
| `data/organization/entitlements.json` | 26 entitlements across AD and Entra ID, each with an owner, risk rating and SoD functions |
| `data/organization/sod-matrix.json` | 10 toxic-combination rules with risk statements and compensating controls |
| `data/organization/sod-exceptions.json` | Risk acceptance register — time-bounded, with named approvers |

### The deliberate failures

`data/seed/drift-overlay.json` injects **15 documented control deviations** into
the clean baseline — a leaver still enabled 137 days after termination, a
payments clerk who can also create vendors, an HR specialist who kept payroll
rights after a move, Domain Admins on a day-to-day account, a test account
nobody removed, service accounts with no owner, a guest whose sponsor has left.

This is what makes the lab a **regression harness** rather than a fixture. Each
deviation names the control that should catch it, and the Pester suite asserts
that it does. Weaken a control and the build fails.

### The control tests

| ID | Control test | Cadence | ISO/IEC 27001:2022 |
|---|---|---|---|
| CT-01 | Segregation of duties conflict detection | Quarterly | A.5.3, A.5.15, A.8.2 |
| CT-02 | Leaver deprovisioning reconciliation | Daily | A.5.18 |
| CT-03 | Mover residual access detection | Monthly | A.5.15, A.5.18 |
| CT-04 | Orphan and unowned account detection | Monthly | A.5.16, A.8.2 |
| CT-05 | Dormant account detection | Monthly | A.5.16 |
| CT-06 | Privileged access review | Monthly | A.8.2 |
| CT-07 | Contractor account expiry | Weekly | A.5.18, A.5.19 |
| CT-08 | External guest access review | Quarterly | A.5.16, A.5.19 |
| CT-09 | Licence entitlement reconciliation | Monthly | A.5.15 |
| CT-10 | Audit trail integrity verification | Monthly | A.8.15, A.8.16 |

Full mappings including NIST and SOC 2: [`compliance/control-matrix.md`](compliance/control-matrix.md)
— **generated from the code**, so the matrix cannot drift away from what the
controls actually do. CI fails if it is out of date.

### The provider abstraction

The governance logic never knows what it is talking to:

```
Governance / lifecycle code
          |
   Provider dispatch
          |
   +------+------+--------------+
   |             |              |
Simulated   ActiveDirectory   EntraID        (and Hybrid, which merges both)
(JSON)      (RSAT cmdlets)    (MS Graph)
```

This is why the test suite is meaningful: the logic under test is the logic that
runs against a real domain. Switch provider in `config/iamlab.config.json`.

---

## Repository layout

```
compliance/     Statement of Applicability, risk register, generated control matrix
config/         Lab configuration: provider, thresholds, review policy
data/           HR feed, role catalog, entitlement catalog, SoD matrix, exceptions
                seed/ holds the documented drift overlay
docs/           Policy, procedures, evidence guide, hybrid build guide
                screenshots/ holds the proof images above
evidence/       Hash-chained audit trail and a committed sample evidence pack
src/powershell/ IAMLab module (providers, lifecycle, governance, campaigns, reporting)
src/python/     Dashboard generator and terminal renderer (standard library only)
state/          Directory state and campaign records
tests/          60 Pester tests
```

---

## Documentation

| Document | Covers |
|---|---|
| [Access Control Policy](docs/01-access-control-policy.md) | RBAC, least privilege, SoD, privileged access, review cadence |
| [Joiner / Mover / Leaver Procedure](docs/02-joiner-mover-leaver-procedure.md) | The three workflows, their refusals, order of operations |
| [Access Review Procedure](docs/03-access-review-procedure.md) | Reviewer assignment, auto-certification, non-response policy |
| [Risk and Exception Management](docs/04-risk-and-exception-management.md) | Rating scale, coverage rule, acceptance expiry |
| [Audit Evidence Guide](docs/05-audit-evidence-guide.md) | What counts as evidence, the manifest, the hash chain |
| [Hybrid Lab Build Guide](docs/06-hybrid-lab-build-guide.md) | Building the real AD + Entra ID environment |
| [Interview Preparation](docs/07-interview-preparation.md) | Design decisions and how to defend them |

---

## Three decisions worth reading the code for

**Non-response defaults to revoke.** A reviewer who does not respond has not
certified anything. Treating silence as approval converts inaction into a grant.
([`Campaign.ps1`](src/powershell/IAMLab/Public/Campaign.ps1))

**Revocations are executed, not just recorded.** Campaign close applies every
revoke decision to the directory and records per-item status. A revoke decision
that never reaches the directory is the most common finding in a first-year
audit, and it looks complete on paper.

**Risk acceptances expire.** An acceptance past its expiry reverts the finding
to its original severity and raises a separate governance finding. An exception
register that silently renews itself is how organisations end up with permanent
exceptions nobody has examined in years.

---

## Testing

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser
Invoke-Pester -Path ./tests -Output Detailed
```

60 tests across catalog integrity (a role that grants a non-existent entitlement
is a governance defect even though no code is wrong), workflow behaviour
including the refusals, detection coverage for every injected deviation, audit
trail tamper detection, and evidence manifest verification.

CI runs PSScriptAnalyzer, the full suite, a clean-runner pipeline execution, the
dashboard build, and the compliance matrix drift check.

---

## Known limitations

Stated here rather than left to be discovered:

- Reviewer decisions in the sample run are **simulated**. The mechanism,
  enforcement and evidence trail are real; the human judgement is not.
- The simulated provider is a JSON file. Replication latency, token lifetimes
  and nested group resolution are not reproduced.
- `A.8.5` and `A.8.16` are **partially implemented** and the Statement of
  Applicability says so.
- Scale is 45 identities. The per-account Graph enumeration would need rework at
  ten thousand.
- Self-approval in the exception register is not automatically detected —
  `SODEX-003` was approved by the manager of the team whose access it covers.
  Not every control failure is machine-detectable.

---

## Related

[**SOC Home Lab**](https://github.com/Sreenidhi15/SOC-Home-Lab) — the same
`cyberlab.local` environment approached from the detection side: Splunk, Sysmon,
brute-force detection mapped to MITRE ATT&CK.

That lab tells you an account did something anomalous. This one governs whether
it should have had the rights to do it at all.

---

## Licence

MIT — see [LICENSE](LICENSE).
