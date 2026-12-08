<#
.SYNOPSIS
  Alle role collections van één subaccount, met de gelinkte IAS user groups (en andere attribute mappings).

.DESCRIPTION
  1. Zoekt de subaccount op (op naam of GUID)
  2. Haalt alle role collections van die subaccount op
  3. Haalt per role collection de details op: roles, user groups / attribute mappings, direct toegewezen users
  4. Exporteert naar CSV: één regel per role collection + gelinkte groep
     (role collections zonder groep krijgen één regel met lege Group)

.PARAMETER Subaccount
  Naam (display name) of GUID van de subaccount.

.PARAMETER Csv
  Pad voor de CSV-export. Standaard .\btp-rolecollection-groups.csv

.EXAMPLE
  btp login --sso
  .\btp-rolecollection-groups.ps1 -Subaccount "Integration-PRD"
  .\btp-rolecollection-groups.ps1 -Subaccount 1a2b3c4d-....
#>
param(
    [Parameter(Mandatory = $true)][string]$Subaccount,
    [string]$Csv = ".\btp-rolecollection-groups.csv"
)

$ErrorActionPreference = "Stop"

function Invoke-BtpJson {
    param([string[]]$BtpArgs)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & btp --format json @BtpArgs 2>$null
        $code = $LASTEXITCODE
    } catch {
        $out = $null; $code = 1
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($code -ne 0 -or -not $out) { return $null }
    try { return ($out -join "`n") | ConvertFrom-Json } catch { return $null }
}

function Get-Prop {
    # Eerste niet-lege property uit een lijst kandidaten (veldnamen verschillen per CLI-versie)
    param($Obj, [string[]]$Names)
    if (-not $Obj) { return $null }
    foreach ($n in $Names) {
        if ($Obj.PSObject.Properties.Name -contains $n -and $Obj.$n) { return $Obj.$n }
    }
    return $null
}

if (-not (Get-Command btp -ErrorAction SilentlyContinue)) {
    Write-Error "btp CLI niet gevonden. Installeer de SAP BTP CLI en voer eerst 'btp login' uit."
}

# 1. Subaccount opzoeken (naam of GUID)
Write-Host "Subaccount '$Subaccount' opzoeken..." -ForegroundColor Cyan
$saResult = Invoke-BtpJson @("list", "accounts/subaccount")
if (-not $saResult -or -not $saResult.value) {
    Write-Error "Geen subaccounts gevonden. Ben je ingelogd ('btp login') op de juiste global account?"
}
$sa = @($saResult.value | Where-Object { $_.guid -eq $Subaccount -or $_.displayName -eq $Subaccount })
if ($sa.Count -eq 0) {
    Write-Error "Subaccount '$Subaccount' niet gevonden. Controleer de naam of gebruik de GUID."
}
if ($sa.Count -gt 1) {
    Write-Error "Meerdere subaccounts met naam '$Subaccount' gevonden. Gebruik de GUID."
}
$sa = $sa[0]
Write-Host "  $($sa.displayName) ($($sa.guid))`n"

# 2. Role collections
$rcResult = Invoke-BtpJson @("list", "security/role-collection", "--subaccount", $sa.guid)
if (-not $rcResult) {
    Write-Error "Kon de role collections niet ophalen. Heb je voldoende rechten op deze subaccount?"
}
if ($rcResult.PSObject.Properties.Name -contains "value") { $rcResult = $rcResult.value }
$roleCollections = @($rcResult)
Write-Host "$($roleCollections.Count) role collections gevonden.`n" -ForegroundColor Cyan

$rows = New-Object System.Collections.Generic.List[object]
$i = 0

foreach ($rc in $roleCollections) {
    $i++
    $rcName = if ($rc -is [string]) { $rc } else { Get-Prop $rc @("name", "roleCollectionName") }
    if (-not $rcName) { continue }
    Write-Host "[$i/$($roleCollections.Count)] $rcName" -NoNewline

    # 3. Details
    $d = Invoke-BtpJson @("get", "security/role-collection", $rcName, "--subaccount", $sa.guid)
    if (-not $d) {
        Write-Host "  (details niet opgehaald)" -ForegroundColor DarkYellow
        continue
    }

    $description = Get-Prop $d @("description")

    $roles = @(Get-Prop $d @("roleReferences", "roles")) | Where-Object { $_ } | ForEach-Object {
        if ($_ -is [string]) { $_ } else { Get-Prop $_ @("name", "roleName") }
    }

    $users = @(Get-Prop $d @("userReferences", "users")) | Where-Object { $_ } | ForEach-Object {
        if ($_ -is [string]) { $_ } else {
            $un = Get-Prop $_ @("username", "userName", "email")
            $or = Get-Prop $_ @("origin")
            if ($or) { "$un ($or)" } else { $un }
        }
    }

    # Gelinkte groepen + andere attribute mappings
    $mappings = New-Object System.Collections.Generic.List[object]
    foreach ($g in @(Get-Prop $d @("groupReferences", "groups"))) {
        if (-not $g) { continue }
        if ($g -is [string]) {
            $mappings.Add([pscustomobject]@{ Origin = ""; Attribute = "Groups"; Value = $g })
        } else {
            $mappings.Add([pscustomobject]@{
                Origin    = Get-Prop $g @("origin", "identityProvider", "originKey")
                Attribute = "Groups"
                Value     = Get-Prop $g @("name", "attributeValue", "value", "group")
            })
        }
    }
    foreach ($a in @(Get-Prop $d @("samlAttributeAssignment", "attributeAssignments", "attributeMappings"))) {
        if (-not $a) { continue }
        $attr = Get-Prop $a @("attributeName", "attribute")
        $val  = Get-Prop $a @("attributeValue", "value")
        $orig = Get-Prop $a @("identityProvider", "origin", "originKey")
        # Dubbels vermijden als dezelfde groep al via groupReferences gevonden werd
        $dup = $mappings | Where-Object { $_.Value -eq $val -and ($_.Attribute -eq $attr -or $attr -eq "Groups") }
        if (-not $dup) {
            $mappings.Add([pscustomobject]@{ Origin = $orig; Attribute = $attr; Value = $val })
        }
    }

    $base = @{
        Subaccount     = $sa.displayName
        RoleCollection = $rcName
        Description    = $description
        Roles          = ($roles -join "; ")
        DirectUsers    = ($users -join "; ")
    }

    if ($mappings.Count -eq 0) {
        $rows.Add([pscustomobject]@{
            Subaccount = $base.Subaccount; RoleCollection = $base.RoleCollection; Description = $base.Description
            Origin = ""; Attribute = ""; Group = ""
            Roles = $base.Roles; DirectUsers = $base.DirectUsers
        })
        Write-Host "  - geen groep" -ForegroundColor DarkYellow
    } else {
        foreach ($m in $mappings) {
            $rows.Add([pscustomobject]@{
                Subaccount = $base.Subaccount; RoleCollection = $base.RoleCollection; Description = $base.Description
                Origin = $m.Origin; Attribute = $m.Attribute; Group = $m.Value
                Roles = $base.Roles; DirectUsers = $base.DirectUsers
            })
        }
        Write-Host "  - $($mappings.Count) groep(en)" -ForegroundColor Green
    }
}

if ($rows.Count -eq 0) {
    Write-Host "`nGeen resultaten." -ForegroundColor Yellow
    return
}

# 4. Overzicht + CSV
Write-Host "`n================ OVERZICHT ================`n" -ForegroundColor Green
foreach ($grp in ($rows | Group-Object RoleCollection | Sort-Object Name)) {
    Write-Host $grp.Name -ForegroundColor White
    foreach ($r in $grp.Group) {
        if ($r.Group) {
            Write-Host "   - $($r.Group)  [$($r.Origin) / $($r.Attribute)]"
        } else {
            Write-Host "   - <geen gelinkte groep>" -ForegroundColor DarkYellow
        }
    }
}

$rows | Sort-Object RoleCollection, Origin, Group |
    Select-Object Subaccount, RoleCollection, Description, Origin, Attribute, Group, Roles, DirectUsers |
    Export-Csv -Path $Csv -NoTypeInformation -Delimiter ";" -Encoding UTF8
Write-Host "`nCSV opgeslagen: $((Resolve-Path $Csv).Path)" -ForegroundColor Green