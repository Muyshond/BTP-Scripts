<#
.SYNOPSIS
  Gecombineerd overzicht per user: BTP subaccounts + role collections EN Cloud Foundry org/space-rollen.

.DESCRIPTION
  Roept de twee bestaande scripts aan (moeten in dezelfde map staan):
    - btp-user-access.ps1  -> subaccounts + role collections
    - cf-user-roles.ps1    -> CF org- en space-rollen (alle landscapes)
  en voegt hun resultaat samen per persoon (op e-mailadres).

  Resultaat:
    - overzicht in de terminal
    - btp-access-report.csv  (alles in één tabel, voor Excel)

.PARAMETER User
  Optioneel. E-mail en/of personeelsnummer. Leeg = alle users (BTP-deel duurt dan uren).
  Tip: geef e-mail + personeelsnummer mee, dat is veel sneller:
    -User gilles.muyshondt@belgiantrain.be, EXV173

.PARAMETER SkipBtp / SkipCf
  Een deel overslaan.

.PARAMETER UseExisting
  Niets opnieuw ophalen, enkel de CSV's van een vorige run samenvoegen.

.EXAMPLE
  btp login
  .\btp-access-report.ps1 -User gilles.muyshondt@belgiantrain.be, EXV173
  .\btp-access-report.ps1 -UseExisting
#>
param(
    [string[]]$User,
    [switch]$SkipBtp,
    [switch]$SkipCf,
    [switch]$UseExisting,
    [string]$Csv = ".\btp-access-report.csv"
)

$ErrorActionPreference = "Stop"
$here   = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$btpCsv = Join-Path $here "btp-user-access.csv"
$cfCsv  = Join-Path $here "cf-user-roles.csv"

foreach ($s in @("btp-user-access.ps1", "cf-user-roles.ps1")) {
    if (-not (Test-Path (Join-Path $here $s))) { Write-Error "$s niet gevonden in $here - zet alle scripts in dezelfde map." }
}

$userArgs = @{}
if ($User) { $userArgs["User"] = $User }

# ---------- 1. BTP ----------
if (-not $SkipBtp -and -not $UseExisting) {
    Write-Host "`n########## DEEL 1: BTP subaccounts ##########`n" -ForegroundColor Magenta
    if (Test-Path $btpCsv) { Remove-Item $btpCsv }
    & (Join-Path $here "btp-user-access.ps1") @userArgs -Csv $btpCsv
}

# ---------- 2. Cloud Foundry ----------
if (-not $SkipCf -and -not $UseExisting) {
    Write-Host "`n########## DEEL 2: Cloud Foundry ##########`n" -ForegroundColor Magenta
    if (Test-Path $cfCsv) { Remove-Item $cfCsv }
    $cfArgs = @{}
    # Personeelsnummers bestaan niet in CF, enkel e-mails meegeven
    if ($User) { $cfArgs["User"] = @($User | Where-Object { $_ -like "*@*" }) }
    if ($User -and $cfArgs["User"].Count -eq 0) {
        Write-Host "Geen e-mailadres meegegeven - CF-deel overgeslagen." -ForegroundColor Yellow
    } else {
        & (Join-Path $here "cf-user-roles.ps1") @cfArgs -AllLandscapes -Csv $cfCsv
    }
}

# ---------- 3. Samenvoegen ----------
$btpRows = if (Test-Path $btpCsv) { @(Import-Csv $btpCsv -Delimiter ";") } else { @() }
$cfRows  = if (Test-Path $cfCsv)  { @(Import-Csv $cfCsv  -Delimiter ";") } else { @() }

if ($btpRows.Count -eq 0 -and $cfRows.Count -eq 0) {
    Write-Host "`nGeen resultaten om samen te voegen." -ForegroundColor Yellow
    return
}

$combined = New-Object System.Collections.Generic.List[object]

foreach ($r in $btpRows) {
    $key = if ($r.Email) { $r.Email.ToLower() } else { $r.User.ToLower() }
    $combined.Add([pscustomobject]@{
        Persoon    = $key
        Bron       = "BTP"
        Landscape  = $r.Region
        Subaccount = $r.Subaccount
        Org        = ""
        Space      = ""
        Login      = "$($r.Origin) / $($r.User)"
        Rollen     = $r.RoleCollections
    })
}

# CF: rollen per org/space samennemen op één regel
foreach ($g in ($cfRows | Group-Object { "$($_.User.ToLower())|$($_.Origin)|$($_.Landscape)|$($_.Org)|$($_.Space)" })) {
    $f = $g.Group[0]
    $combined.Add([pscustomobject]@{
        Persoon    = $f.User.ToLower()
        Bron       = "CF"
        Landscape  = $f.Landscape
        Subaccount = ""
        Org        = $f.Org
        Space      = $f.Space
        Login      = $f.Origin
        Rollen     = (($g.Group | Select-Object -ExpandProperty Role | Sort-Object -Unique) -join "; ")
    })
}

# ---------- 4. Overzicht ----------
Write-Host "`n==================== GECOMBINEERD OVERZICHT ====================`n" -ForegroundColor Green
foreach ($p in ($combined | Group-Object Persoon | Sort-Object Name)) {
    Write-Host $p.Name -ForegroundColor White

    $btp = @($p.Group | Where-Object Bron -eq "BTP" | Sort-Object Subaccount)
    $subs = ($btp | Select-Object -ExpandProperty Subaccount -Unique) -join ", "
    Write-Host "  BTP => user op $(@($btp | Select-Object -ExpandProperty Subaccount -Unique).Count) subaccount(s): $subs" -ForegroundColor Cyan
    foreach ($r in $btp) {
        $rc = if ($r.Rollen) { $r.Rollen } else { "<geen role collections>" }
        Write-Host ("     - {0,-35} [{1}]  {2}" -f $r.Subaccount, $r.Login, $rc)
    }

    $cf = @($p.Group | Where-Object Bron -eq "CF")
    $orgs = @($cf | Select-Object -ExpandProperty Org -Unique)
    Write-Host "  CF  => rollen in $($orgs.Count) org(s)" -ForegroundColor Cyan
    foreach ($lg in ($cf | Group-Object Landscape | Sort-Object Name)) {
        Write-Host "     [$($lg.Name)]" -ForegroundColor DarkCyan
        foreach ($og in ($lg.Group | Group-Object Org | Sort-Object Name)) {
            $orgRole = ($og.Group | Where-Object { -not $_.Space } | Select-Object -ExpandProperty Rollen) -join "; "
            if (-not $orgRole) { $orgRole = "-" }
            Write-Host "       $($og.Name)  [org: $orgRole]"
            foreach ($s in ($og.Group | Where-Object { $_.Space } | Sort-Object Space)) {
                Write-Host ("          - {0,-30} {1}" -f $s.Space, $s.Rollen)
            }
        }
    }
    Write-Host ""
}

$combined | Sort-Object Persoon, Bron, Landscape, Subaccount, Org, Space |
    Export-Csv -Path $Csv -NoTypeInformation -Delimiter ";" -Encoding UTF8
Write-Host "Gecombineerde CSV: $((Resolve-Path $Csv).Path)" -ForegroundColor Green
Write-Host "(Losse resultaten: btp-user-access.csv en cf-user-roles.csv - samenvoegen zonder opnieuw te draaien: -UseExisting)" -ForegroundColor DarkGray