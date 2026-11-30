# Audit Evidence Guide

| | |
|---|---|
| **Document ID** | GDE-EV-001 |
| **Version** | 1.1 |
| **Owner** | Head of Information Security (`it.security`) |
| **Next review** | 2026-07-15 |

---

## 1. What counts as evidence

A document asserting that a control operates is not evidence. Evidence is the
**output of the control operating**, captured at a known point in time,
attributable to a named operator, and tamper-evident.

| Not evidence | Evidence |
|---|---|
| "We review access quarterly" | A campaign record: 184 lines, who reviewed each, what they decided, which revocations executed |
| "Leavers are disabled promptly" | A reconciliation report measuring actual elapsed days against the one-day SLA |
| "Admins use separate accounts" | A control test enumerating every privileged holder and reporting the exceptions |
| A screenshot of a group membership | An inventory export with a hash, reconciled to the authoritative source |

Screenshots are the weakest common form of evidence: undated, unattributable,
trivially staged, and impossible to reconcile to a population. This programme
produces machine-generated artifacts with integrity hashes instead.

## 2. The evidence pack

```powershell
Export-IamEvidence -GeneratedBy <operator>
```

Writes to `evidence/reports/<date>/`:

| Artifact | Purpose |
|---|---|
| `control-test-results.csv` | Per-control pass/fail with framework mappings |
| `findings-register.csv` | Every finding, sorted by severity, with recommendation and owner |
| `findings-register.json` | Same, with full structured evidence per finding |
| `entitlement-inventory.csv` | Who holds what, as at the run date — the population an auditor samples |
| `audit-trail-integrity.txt` | Hash chain verification result |
| `campaign-summary.csv` | Campaign statistics including the revoked-vs-executed comparison |
| `access-control-dashboard.html` | Posture summary for non-technical stakeholders |
| `MANIFEST.json` | SHA-256 of every artifact above |

## 3. The manifest

The manifest is what makes the pack defensible. Hand an auditor the folder and
they can verify that nothing in it has changed since it was produced:

```powershell
$manifest = Get-Content evidence/reports/2026-03-31/MANIFEST.json | ConvertFrom-Json
foreach ($a in $manifest.artifacts) {
    $actual = (Get-FileHash "evidence/reports/2026-03-31/$($a.name)" -Algorithm SHA256).Hash
    '{0,-32} {1}' -f $a.name, $(if ($actual -eq $a.sha256) { 'VERIFIED' } else { 'ALTERED' })
}
```

The manifest also records the directory state hash, so the findings can be tied
to the exact directory snapshot they were derived from.

## 4. The audit trail

`evidence/audit-trail.jsonl` is append-only JSON Lines. Each record contains:

```json
{
  "sequence": 42,
  "timestampUtc": "2026-03-31T14:22:08.1234567Z",
  "correlationId": "…",
  "eventType": "EntitlementRevoked",
  "action": "Invoke-IamRevocation",
  "actor": "automation:…",
  "subject": "adesai",
  "outcome": "Success",
  "controlReferences": ["AC-2", "AC-6", "A.5.18", "CC6.3"],
  "details": { "entitlementId": "AD-GRP-FIN-VENDOR-MAINT", "basis": "AccessReviewDecision" },
  "previousHash": "…",
  "recordHash": "…"
}
```

### 4.1 What the hash chain does and does not do

**It does not make the file immutable.** Anyone with write access to the
filesystem can replace it wholesale.

**It does make selective alteration detectable.** You cannot quietly remove the
record of a privilege grant, or backdate an approval, without invalidating every
hash that follows it. That is the property an auditor actually tests for, and it
is the difference between a log and evidence.

```powershell
Test-IamAuditTrailIntegrity -Detailed
```

Reports the first sequence number at which verification fails. Everything from
that point forward is untrustworthy.

In production this would be complemented by forwarding a copy to append-only
storage that the operators of this system cannot modify — in this lab, the
separate SIEM retention index described in `SODEX-001`.

### 4.2 Why `Simulated` is a distinct outcome

`-WhatIf` runs record `Outcome: Simulated`. A preview must never be mistakable
for a real change in the evidence.

## 5. Correlation

Every workflow writes a `correlationId` shared by all records of one operation.
To reconstruct exactly what a leaver workflow did:

```powershell
Get-IamAuditTrail -CorrelationId <id> |
    Select-Object sequence, eventType, subject, @{n='Entitlement';e={$_.details.entitlementId}}
```

For a review decision, the chain runs: campaign record → `ReviewDecisionRecorded`
→ `EntitlementRevoked` carrying the same campaign and decision ID. That chain is
the answer to "prove this revocation actually happened".

## 6. Retention

Seven years, per `config/iamlab.config.json`. Evidence packs are retained for
the full period; superseding a pack does not remove the earlier one.

## 7. Walkthrough preparation

For a control walkthrough, be ready to:

1. **Run the control live.** `Invoke-IamSodAnalysis` in front of the auditor.
   A control you can execute on demand is far stronger than a report from
   three months ago.
2. **Show the population and its completeness.** The inventory reconciled to the
   HR feed, plus `CT-04` for accounts that do not reconcile.
3. **Trace one finding end to end.** Detection → review decision → revocation →
   audit record → re-test showing it closed.
4. **Verify the chain.** `Test-IamAuditTrailIntegrity`.
5. **Explain a deliberate design decision.** Non-response defaults to revoke;
   auto-certification criteria; why privileged lines route to the entitlement
   owner. Auditors test understanding, not just artifacts.

## 8. Known limitations

State these before an auditor finds them. Claiming more than the evidence
supports is the fastest way to lose credibility in an assessment.

- **Reviewer decisions in the sample run are simulated**, not made by real
  people. The mechanism, enforcement and evidence trail are real; the judgement
  is not.
- **The simulated provider is a JSON file**, not a directory service.
  Directory-specific behaviours — replication latency, token lifetime, group
  nesting depth — are not reproduced.
- **A.8.5 Secure authentication is partially implemented.** MFA and Conditional
  Access are enforced in the tenant and evidenced from there, not generated by
  this programme.
- **A.8.16 Monitoring is partially implemented.** Detection content lives in the
  separate SOC lab; this programme forwards events but does not analyse them.
