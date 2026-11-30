# Interview Preparation

Notes for discussing this project in a GRC, IAM or information security audit
interview. Not part of the control documentation.

---

## 1. The honest framing

Say this early, unprompted:

> "This is a lab simulation, not production work. The organisation is fictional.
> What is real is the code, the control logic, the framework mapping and the
> evidence it produces — all of which run and are tested."

Volunteering the limitation buys credibility for everything else you say. An
interviewer who discovers it themselves will discount the whole project.

Never claim you ran an access review programme at a company. You built a
simulation of one, deliberately, to learn the mechanics.

---

## 2. The thirty-second version

> "I built an identity governance programme for a simulated organisation of 45
> people. It does joiner-mover-leaver automation across Active Directory and
> Entra ID, runs ten automated control tests mapped to ISO 27001 Annex A, NIST
> 800-53 and SOC 2, and runs quarterly access review campaigns that actually
> execute the revocations. Everything writes to a hash-chained audit trail, and
> it produces an evidence pack with an integrity manifest. The lab deliberately
> injects fifteen documented control failures so the detection logic can be
> regression-tested — if someone weakens a control, the corresponding failure
> stops being detected and the build fails."

---

## 3. Design decisions to be ready to defend

These are the questions a competent interviewer asks. Each has a real answer.

### "Why does non-response default to revoke?"

Reviewer inaction is not certification. If silence means approve, the control
produces evidence of a review that did not happen. The cost of getting it wrong
is asymmetric: wrongly revoking causes a help desk ticket; wrongly approving
leaves standing access nobody has looked at.

The counter-argument — business disruption — is real, which is why the policy
also sets an escalation at 14 days so non-response is visible before close.

### "Isn't auto-certifying 79 of 184 lines just hiding work?"

It would be if it were hidden. Each auto-certified line records the basis in its
justification field, so an auditor can see exactly what no human looked at. The
criteria are narrow: birthright source, low risk, non-privileged, standard user
account, and **zero risk flags**.

The alternative is worse. Reviewers faced with 184 undifferentiated lines
approve all of them, which produces false assurance rather than less assurance.

### "Why route privileged lines to the entitlement owner rather than the manager?"

A line manager can certify whether their report still needs the finance share.
They cannot meaningfully certify whether someone needs Domain Admin — they lack
the context to judge it, and they will approve it. Privileged access goes to the
person who owns the entitlement and understands what it confers.

### "Your hash chain doesn't make the log immutable."

Correct, and the documentation says so. Anyone with filesystem write access can
replace the file wholesale. What the chain provides is detection of **selective**
alteration: you cannot remove one privilege grant or backdate one approval
without invalidating every subsequent hash. In production you would also forward
a copy to append-only storage the operators cannot modify.

### "Why is the Security Engineer role in permanent SoD conflict?"

Because SIEM administration inherently confers both security administration and
audit log access. The conflict is intrinsic to the function and cannot be
removed by reassigning entitlements without stopping the role from working.

It is handled under a role-scoped risk acceptance with a specific compensating
control — an immutable retention index that SIEM administrators cannot modify —
and an expiry date.

### "What's the hardest problem in this domain?"

Service accounts. They are frequently the most privileged identities in the
estate and the least reviewed, because the whole review process is built around
asking a line manager, and a service account has no manager. This lab reports
them rather than suppressing them, but the honest answer is that a named owner
has to be assigned manually, and nothing automates that.

---

## 4. What to demonstrate live

Screen-share and run it. Five minutes:

```powershell
Import-Module ./src/powershell/IAMLab/IAMLab.psd1

# 1. The conflict, with the specific entitlements on each side
Invoke-IamSodAnalysis | Where-Object Severity -eq 'Critical' | Format-List

# 2. The leaver who was never deprovisioned
Invoke-IamLeaverReconciliation

# 3. Fix it, and show the audit trail
$r = Invoke-IamLeaver -SamAccountName ghale -TerminationDate '2025-11-14' -PerformedBy me
Get-IamAuditTrail -CorrelationId $r.CorrelationId |
    Select-Object sequence, eventType, @{n='Ent';e={$_.details.entitlementId}}

# 4. Prove the trail hasn't been tampered with
Test-IamAuditTrailIntegrity
```

The full narrative run is `./src/powershell/scripts/Invoke-LabDemo.ps1 -Reset`
(about thirty seconds).

---

## 5. Mapping to job descriptions

| They ask for | Point at |
|---|---|
| ISO 27001 implementation experience | Statement of Applicability with justified exclusions; Annex A mapping; risk register |
| Access reviews / user access recertification | `docs/03`, the campaign engine, the committed campaign record |
| Segregation of duties | Ten-conflict matrix, effective-function analysis, exception register with expiry |
| IAM lifecycle / JML | `docs/02`, the three workflows and their refusals |
| Risk assessment | Risk register with inherent/residual ratings and the coverage rule |
| Audit support / evidence | `docs/05`, the evidence pack, integrity manifest, hash chain |
| Control testing | Ten automated tests with pass/fail and framework mappings |
| PowerShell automation | ~3,000 lines, provider abstraction, 60 Pester tests, CI |
| Active Directory / Entra ID | Both providers, hybrid merge, the build guide |
| Stakeholder reporting | The HTML dashboard |

---

## 6. Relationship to the SOC lab

If asked about the other project, the line is:

> "They're two halves of the same environment. The SOC lab is detection — Splunk,
> Sysmon, brute force detection mapped to MITRE ATT&CK. This one is prevention
> and assurance — who should have access, and can we prove it. The SOC lab tells
> me an account did something anomalous; this one governs whether it should have
> had the rights to do it at all."

Do not let them merge in the listener's mind. The SOC lab is a documented
environment build; this is an engineered control system. Different artifacts,
different skills.

---

## 7. Weaknesses to name before they find them

Naming these makes you look like someone who assesses their own work:

- **Reviewer decisions in the sample run are simulated.** The mechanism and
  evidence trail are real; the human judgement is not.
- **The simulated provider is a JSON file.** Replication latency, token
  lifetimes and nested group resolution are not reproduced.
- **Two Annex A controls are partially implemented** (`A.8.5`, `A.8.16`) and the
  SoA says so rather than overstating.
- **Scale is small.** Forty-five identities. Nothing here is proven at ten
  thousand, and some of it — the per-account Graph enumeration — would need
  rework.
- **Self-approval is not automatically detected.** `SODEX-003` was approved by
  the manager of the team whose access it covers. The tooling catches the
  expiry, not the governance defect. Not every control failure is
  machine-detectable.

---

## 8. Questions worth asking them

- How are access reviews run today, and what is the response rate?
- Are revoke decisions tracked through to execution, or does the review end at
  the decision?
- How are service accounts certified, given they have no line manager?
- Is there an exception register, and do the acceptances carry expiry dates?
- Where did the last audit finding on access control come from?

The third and fourth signal that you have actually thought about this rather
than read a framework.
