# Periodic Access Review Procedure

| | |
|---|---|
| **Document ID** | PRO-AR-001 |
| **Version** | 1.4 |
| **Owner** | Head of Information Security (`it.security`) |
| **Implements** | POL-AC-001 section 3.7 |
| **Next review** | 2026-07-15 |

---

## 1. Why this procedure exists

An access review that produces decisions and changes nothing is worse than no
review at all. It manufactures documentary evidence of diligence that did not
occur, and it gives the organisation false assurance.

This procedure is written to avoid three specific failure modes, each of which
is a real finding pattern in first-year ISO 27001 and SOC 2 audits:

| Failure mode | Mitigation |
|---|---|
| Reviewers rubber-stamp hundreds of undifferentiated lines | Risk context attached; low-risk birthright auto-certified with the basis recorded |
| Non-response is treated as approval | Non-response defaults to **revoke** |
| Revoke decisions are recorded but never executed | Campaign close executes revocations and records per-item status |

## 2. Cadence and scope

| Campaign | Scope | Frequency |
|---|---|---|
| User access review | All enabled accounts and entitlements | Quarterly |
| Privileged access review | Privileged entitlements only | Monthly |
| Non-human account review | Service, admin and guest accounts | Quarterly |
| Targeted review | A single department, after a material finding | As required |

Completion target: **21 days** from open. Escalation to the reviewer's manager
at **14 days**.

## 3. Reviewer assignment

Reviewer selection is not uniform, because different access needs different
judgement:

| Access type | Reviewer | Reason |
|---|---|---|
| Ordinary business access | Line manager | Only they know what the person actually does |
| Privileged entitlements | Entitlement owner | A line manager cannot meaningfully certify whether someone needs Domain Admin |
| Service and admin accounts | Entitlement owner | No line manager exists |
| External guest access | Internal sponsor | They requested the access |
| No reviewer determinable | Escalated | An uncertifiable entitlement is itself a finding |

A reviewer may not certify their own access.

## 4. Auto-certification

Lines meeting **all** of these are auto-certified:

- Source is `Birthright`
- Entitlement risk level is `Low`
- Not privileged
- Account type is `User`
- **Zero risk flags**

Any risk flag overrides auto-certification.

This is a defensible design — it directs reviewer attention to the ~20% of lines
that carry actual risk — but it must be **explicit in the evidence**, not
hidden. Each auto-certified line records the basis in its justification field so
an auditor can see exactly what was and was not looked at by a human.

In the committed sample run, 79 of 184 lines were auto-certified and 33 carried
risk flags.

## 5. Risk flags

Flags attached to lines so reviewers see why a line matters:

| Flag | Meaning |
|---|---|
| `SOD:<id>:<disposition>` | Contributes to a segregation of duties conflict |
| `EXCESS:<category>` | Held outside the role definition, or retained from a previous role |
| `PRIVILEGED` | Privileged entitlement |
| `DORMANT` | Account has not been used within the threshold |
| `NO_HR_RECORD` | Account does not reconcile to the HR feed |
| `NO_REQUEST_RECORD` | Non-birthright access with no request or approval record |

## 6. Decision rules

| Decision | Requires |
|---|---|
| **Approve** (unflagged line) | Nothing further |
| **Approve** (flagged line) | A written justification — **enforced, not advisory** |
| **Revoke** | A written justification |
| **Modify** | A justification describing the target state; treated as revoke-then-request |

A bare approval on a flagged line is rejected by the tooling. It is precisely
what an auditor will sample and challenge, and "the reviewer clicked approve" is
not an answer.

## 7. Running a campaign

```powershell
Import-Module ./src/powershell/IAMLab/IAMLab.psd1

# Open
$campaign = New-IamReviewCampaign -Name 'Q2 2026 User Access Review' `
                                  -Scope All -OpenedBy <operator>

# Reviewers submit decisions
Submit-IamReviewDecision -CampaignId $campaign.CampaignId `
    -ItemId ITEM-XXXXXXXXXX -Decision Revoke -Reviewer mwhitfield `
    -Justification 'Not required for the current role.'

# Close: applies non-response policy, executes revocations
Complete-IamReviewCampaign -CampaignId $campaign.CampaignId -ClosedBy <operator>
```

## 8. Campaign close

Closing performs four steps, in order:

1. **Apply the non-response policy.** Undecided lines become `Revoke`, recorded
   as `NonResponse` with the policy cited.
2. **Execute revocations** against the directory, recording per-item status.
   Failures are reported, never silently dropped.
3. **Detect snapshot drift** — access approved during the campaign but removed
   outside it, so the decision and reality are reconciled.
4. **Write the closure record** with statistics.

## 9. Metrics

Reported per campaign:

| Metric | What it tells you |
|---|---|
| Response rate | Whether reviewers engaged. Sustained low rates are a management issue, not a tooling one |
| Revocation rate | A rate near zero suggests rubber-stamping, not a clean estate |
| Revocations executed vs decided | Any gap is a control failure |
| Flagged lines | Volume of genuinely risky access |
| Non-response count | Lines revoked by policy rather than judgement |

**On interpreting a low revocation rate:** if a quarterly review revokes almost
nothing, the likely explanation is not that access is perfect. Compare against
the control test findings; if the tests report conflicts that the review
approved, reviewers are approving what the automation flagged, and the review
process needs attention.

## 10. Evidence produced

| Artifact | Location |
|---|---|
| Campaign record with every line, decision, reviewer and timestamp | `state/campaigns/<id>.json` |
| Per-decision audit records | `evidence/audit-trail.jsonl` |
| Campaign statistics | `evidence/reports/<date>/campaign-summary.csv` |
| Entitlement inventory as reviewed | `evidence/reports/<date>/entitlement-inventory.csv` |

## 11. What an auditor will ask for

Prepare these before the walkthrough:

1. **The population.** How do you know the campaign covered every account?
   → `entitlement-inventory.csv` reconciled to the HR feed, plus `CT-04`.
2. **A sample of decisions.** Who reviewed line X, when, and on what basis?
   → Campaign record plus the audit trail entry.
3. **Evidence of revocation.** Show that a revoke decision reached the
   directory. → `revocationStatus` per item, plus the `EntitlementRevoked`
   audit record carrying the campaign and decision ID.
4. **Non-responses.** What happened to lines nobody reviewed?
   → Non-response policy and the resulting revocations.
5. **Exceptions.** Which conflicts were approved rather than removed, by whom,
   and when does that approval expire? → `data/organization/sod-exceptions.json`.
