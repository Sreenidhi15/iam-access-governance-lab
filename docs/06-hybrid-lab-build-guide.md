# Hybrid Lab Build Guide

Building the real environment this programme runs against: on-premises Active
Directory on Windows Server 2022, a Microsoft Entra ID tenant, and directory
synchronisation between them.

**You do not need this to run the repository.** The simulated provider executes
the whole pipeline on any machine with PowerShell. This guide is for making the
hybrid claim real.

---

## 1. Target architecture

```
                    Microsoft Entra ID tenant
                    (<yourname>.onmicrosoft.com)
                              |
                              | Entra Connect sync (30 min cycle)
                              |
  +---------------------------+-------------------------+
  |                                                     |
  Windows Server 2022                          Windows 10/11 client
  AD DS - cyberlab.local                       domain-joined
  192.168.10.7                                 192.168.10.100
  Entra Connect installed here
```

If you already built the SOC lab in this series, you have the domain controller
and the client. This guide adds the cloud half to the same environment. Reusing
one environment for both projects is deliberate: detection engineering and
identity governance looking at the same estate from opposite directions is a
stronger story than two unrelated labs.

---

## 2. Prerequisites

| Requirement | Notes |
|---|---|
| Windows Server 2022 with AD DS | Domain `cyberlab.local` |
| A domain-joined Windows client | For testing sign-in |
| Internet access from the DC | Required for Entra Connect |
| Microsoft 365 Developer tenant | Free, 25 licences, renewable |
| A routable domain name | See section 4 — `.local` will not work |

### 2.1 Getting a tenant

Join the Microsoft 365 Developer Program and create an instant sandbox. You get
a `.onmicrosoft.com` tenant with 25 E5 licences. No credit card, and no Azure
subscription required.

> Developer tenants expire if unused. Sign in at least every 30 days, or the
> tenant and everything in it disappears — including the evidence you captured.
> Export your evidence packs to the repository as you go.

---

## 3. On-premises preparation

### 3.1 Organisational units

The config expects this structure. Create it before provisioning anything:

```powershell
$base = 'DC=cyberlab,DC=local'
New-ADOrganizationalUnit -Name 'CyberLab' -Path $base

$root = "OU=CyberLab,$base"
foreach ($ou in 'Users','Contractors','AdminAccounts','ServiceAccounts','DisabledUsers','Groups') {
    New-ADOrganizationalUnit -Name $ou -Path $root
}
```

### 3.2 Security groups

Create one group per Active Directory entitlement in the catalog:

```powershell
Import-Module ./src/powershell/IAMLab/IAMLab.psd1

$groupsOu = 'OU=Groups,OU=CyberLab,DC=cyberlab,DC=local'

Get-IamEntitlement |
    Where-Object { $_.system -eq 'ActiveDirectory' -and $_.type -eq 'SecurityGroup' } |
    ForEach-Object {
        $name = ($_.distinguishedName -split ',')[0] -replace '^CN='
        if (-not (Get-ADGroup -Filter "Name -eq '$name'" -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $name -GroupScope Global -GroupCategory Security `
                        -Path $groupsOu -Description $_.description
            Write-Host "Created $name"
        }
    }
```

Note `Domain Admins` already exists in `CN=Users` — the catalog points at the
built-in group rather than creating a duplicate.

### 3.3 A delegated automation account

Do **not** run the provisioning automation as Domain Admin. Least privilege
applies to the automation too, and an auditor will ask.

Create a dedicated account and delegate only user and group management over the
`CyberLab` OU:

```powershell
New-ADUser -Name 'svc-iamlab' -SamAccountName 'svc-iamlab' `
    -Path 'OU=ServiceAccounts,OU=CyberLab,DC=cyberlab,DC=local' `
    -AccountPassword (Read-Host -AsSecureString 'Password') -Enabled $true
```

Then delegate with `dsacls` or the Delegation of Control Wizard, scoped to that
OU only. **Screenshot the delegation** — it evidences `A.8.2` and
`AC-6`, and it is a question you will be asked.

---

## 4. The `.local` problem

`cyberlab.local` is not a routable domain and cannot be verified in Entra ID.
Synchronising it directly produces users with `@<tenant>.onmicrosoft.com` UPNs,
which works but is not how real hybrid deployments look.

The real-world fix is UPN suffix routing, and it is worth doing because hitting
this problem and solving it is a better interview story than a clean build:

### 4.1 Add a verified domain in Entra ID

In the Entra admin centre, add a domain you control (or use the free
`<tenant>.onmicrosoft.com`) and complete DNS verification.

### 4.2 Add it as an alternative UPN suffix on-premises

```powershell
Set-ADForest -Identity cyberlab.local `
    -UPNSuffixes @{ Add = '<yourtenant>.onmicrosoft.com' }
```

### 4.3 Re-stamp user UPNs

```powershell
Get-ADUser -Filter * -SearchBase 'OU=CyberLab,DC=cyberlab,DC=local' |
    ForEach-Object {
        $new = "$($_.SamAccountName)@<yourtenant>.onmicrosoft.com"
        Set-ADUser -Identity $_ -UserPrincipalName $new
    }
```

Then update `tenantDomain` in `config/iamlab.config.json` to match.

---

## 5. Entra Connect

### 5.1 Install

Download Microsoft Entra Connect and install on the domain controller (fine for
a lab; a dedicated server in production).

Choose **Express settings** unless you need filtering. During setup:

- Sign in with a Global Administrator of the tenant
- Sign in with an Enterprise Admin of the forest
- **Enable** password hash synchronisation
- Restrict sync scope to `OU=CyberLab,DC=cyberlab,DC=local`

### 5.2 Verify

```powershell
Import-Module ADSync
Start-ADSyncSyncCycle -PolicyType Delta
Get-ADSyncScheduler
```

In the Entra admin centre, synchronised users show "Directory synced: Yes".

### 5.3 What to record for evidence

- Sync scope configuration
- Sync cycle interval (default 30 minutes — this is `RISK-013`)
- Which attributes flow, and which direction

The 30-minute cycle is exactly why the leaver workflow disables in both
directories explicitly rather than waiting for sync.

---

## 6. Entra ID configuration

### 6.1 Licensing groups

Group-based licensing, never direct assignment, so removal reclaims the licence:

```powershell
Connect-MgGraph -Scopes 'Group.ReadWrite.All','Organization.Read.All'

New-MgGroup -DisplayName 'LIC-SPE_E3' -MailEnabled:$false `
    -SecurityEnabled:$true -MailNickname 'LIC-SPE-E3'
```

Assign the licence to the group in the Entra admin centre
(**Billing → Licenses → Assign**).

### 6.2 App registration for the automation

For read-only review runs:

1. **Entra admin centre → App registrations → New registration**
2. Name: `IAMLab-Governance`
3. API permissions (Microsoft Graph, Application):
   `User.Read.All`, `Group.Read.All`, `Directory.Read.All`,
   `RoleManagement.Read.Directory`, `AuditLog.Read.All`
4. Grant admin consent

Write scopes (`User.ReadWrite.All`, `GroupMember.ReadWrite.All`) are needed only
for provisioning. **Consent to the minimum set you need**, and prefer running
reviews with the read-only registration. Doing so is itself evidence of least
privilege applied to tooling.

Record the tenant and client IDs in `config/iamlab.config.json`:

```json
"entraId": {
  "useGraph": true,
  "tenantId": "<your tenant id>",
  "clientId": "<your app id>"
}
```

### 6.3 Conditional Access for administrative accounts

Require phishing-resistant MFA for directory role holders. This is the
compensating control claimed by `SODEX-002` and `SODEX-005` — if you do not
configure it, those acceptances are invalid, and the honest thing is to say so
rather than claim a control you have not built.

### 6.4 PIM

`ENT-ROLE-GLOBALADMIN` is marked `pimEligibleOnly`. Configure Global
Administrator as an eligible assignment with:

- Approval required to activate
- Justification required
- Maximum activation duration of 4 hours

`CT-06` tests this and will report a finding while the assignment is permanent —
which, until you configure PIM, it correctly should.

---

## 7. Switching the repository to live mode

```powershell
# config/iamlab.config.json
"provider": "Hybrid"      # or "ActiveDirectory" / "EntraID"
"asOfDate": null          # evaluate against today instead of the fixed date
```

Install prerequisites:

```powershell
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
Install-Module Microsoft.Graph -Scope CurrentUser
```

Then run read-only first:

```powershell
Import-Module ./src/powershell/IAMLab/IAMLab.psd1
Get-IamAccount | Measure-Object
Invoke-IamSodAnalysis
```

**Always `-WhatIf` a write operation before running it live:**

```powershell
Invoke-IamLeaver -SamAccountName testuser -WhatIf
```

---

## 8. Capturing evidence as you build

Capture these as you go. Reconstructing them afterwards is painful, and they are
what makes the project demonstrable:

| Evidence | Where it is used |
|---|---|
| OU structure and delegation | `A.8.2`, `AC-6` — automation least privilege |
| Group creation output | `A.5.9` — entitlement inventory |
| Entra Connect sync scope and interval | `RISK-013` |
| Conditional Access policy | `SODEX-002`, `SODEX-005` compensating control |
| PIM eligible assignment | `CT-06` |
| Evidence pack from a live run | Everything |

Commit live-run evidence packs alongside the simulated one. The contrast between
`provider: Simulated` and `provider: Hybrid` in two manifests is concrete proof
that the same code ran against both.

---

## 9. Order of work

A realistic sequence, roughly a weekend:

1. OUs, groups, delegated automation account — 1 hour
2. Run the repository in `ActiveDirectory` mode, read-only — 30 minutes
3. Provision the HR population into real AD — 30 minutes
4. Developer tenant, UPN suffix routing — 1 hour
5. Entra Connect install and first sync — 1 hour
6. Licensing groups, app registration — 1 hour
7. Conditional Access and PIM — 1 hour
8. Full run in `Hybrid` mode, capture evidence — 1 hour

Steps 1–3 alone make the Active Directory half real. Stop there if time runs
short, and describe the Entra ID half as designed-not-executed. That is an
honest and perfectly respectable position; claiming a hybrid build you did not
do is not.
