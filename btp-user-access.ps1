<#
.SYNOPSIS
  Overzicht van alle users over alle BTP subaccounts heen, per identity provider,
  met hun role collections per subaccount.

.DESCRIPTION
  1. Haalt alle subaccounts van de getargete global account op
  2. Haalt per subaccount alle identity providers (trust configurations) op
  3. Haalt per IdP alle users op
  4. Haalt per user de details op (e-mail + role collections)
  5. Toont per persoon (e-mail): in welke subaccounts, onder welke IdP/username, met welke role collections
  6. Exporteert alles naar een CSV

.PARAMETER User
  Optioneel. Enkel deze persoon/personen. Matcht op username OF e-mail, dus beide werken:
    -User gilles.muyshondt@belgiantrain.be
    -User gilles.muyshondt@belgiantrain.be, EXV173
  Tip: geef e-mail EN personeelsnummer mee, dan worden IAS-users veel sneller gevonden.

.PARAMETER Idp
  Optioneel. Extra IdP origin keys die altijd geprobeerd worden, naast wat automatisch gevonden wordt.

.PARAMETER Csv
  Pad voor de CSV-export. Standaard .\btp-user-access.csv

.EXAMPLE
  btp login
  .\btp-user-access.ps1
  .\btp-user-access.ps1 -User gilles.muyshondt@belgiantrain.be
#>
param(
    [string[]]$User,
    [string[]]$Idp,
    [string]$Csv = ".\btp-user-access.csv"
)

$ErrorActionPreference = "Stop"

function Invoke-BtpJson {
    param([string[]]$BtpArgs)
    # Fouten van btp.exe (bv. "Authorization failed") mogen het script niet stoppen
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
    foreach ($n in $Names) {
        if ($Obj.PSObject.Properties.Name -contains $n -and $Obj.$n) { return $Obj.$n }
    }
    return $null
}

function Get-Email {
    param($Detail)
    if (-not $Detail) { return $null }
    $e = Get-Prop $Detail @("email", "mail", "eMail")
    if ($e -is [array]) { $e = $e[0] }
    if ($e -and $e.PSObject.Properties.Name -contains "value") { $e = $e.value }
    if (-not $e -and $Detail.PSObject.Properties.Name -contains "emails" -and $Detail.emails) {
        $e = @($Detail.emails)[0]
        if ($e.PSObject.Properties.Name -contains "value") { $e = $e.value }
    }
    return $e
}

if (-not (Get-Command btp -ErrorAction SilentlyContinue)) {
    Write-Error "btp CLI niet gevonden. Installeer de SAP BTP CLI en voer eerst 'btp login' uit."
}

$userFilter = @()
if ($User) { $userFilter = @($User | Where-Object { $_ } | ForEach-Object { $_.ToLower() }) }

# Snelle modus: als er minstens één personeelsnummer/username zonder '@' is meegegeven,
# matchen we enkel op username en vragen we geen details op van niet-matchende users.
$fastMode = @($userFilter | Where-Object { $_ -notlike "*@*" }).Count -gt 0
if ($userFilter.Count -gt 0) {
    if ($fastMode) {
        Write-Host "Snelle modus: enkel matchen op username ($($userFilter -join ', '))" -ForegroundColor Green
    } else {
        Write-Host "Let op: enkel e-mail meegegeven. Voor IAS-users moet elke user opgevraagd worden (traag)." -ForegroundColor Yellow
        Write-Host "Sneller: geef ook je personeelsnummer mee, bv. -User jouw.naam@belgiantrain.be, EXV173`n" -ForegroundColor Yellow
    }
}

# 1. Subaccounts
Write-Host "Subaccounts ophalen..." -ForegroundColor Cyan
$saResult = Invoke-BtpJson @("list", "accounts/subaccount")
if (-not $saResult -or -not $saResult.value) {
    Write-Error "Geen subaccounts gevonden. Ben je ingelogd ('btp login') op de juiste global account?"
}
$subaccounts = $saResult.value
Write-Host "  $($subaccounts.Count) subaccounts gevonden.`n"

$rows = New-Object System.Collections.Generic.List[object]
$skipped = New-Object System.Collections.Generic.List[string]
$i = 0

foreach ($sa in $subaccounts) {
    $i++
    $saName = $sa.displayName
    Write-Host "[$i/$($subaccounts.Count)] $saName" -ForegroundColor Cyan

    # 2. Identity providers van dit subaccount
    $origins = New-Object System.Collections.Generic.List[string]
    $origins.Add("sap.default")
    $trust = Invoke-BtpJson @("list", "security/trust", "--subaccount", $sa.guid)
    if ($trust) {
        if ($trust.PSObject.Properties.Name -contains "value") { $trust = $trust.value }
        foreach ($t in @($trust)) {
            $o = Get-Prop $t @("originKey", "origin")
            if ($o -and -not $origins.Contains($o)) { $origins.Add($o) }
        }
    }
    foreach ($o in @($Idp)) { if ($o -and -not $origins.Contains($o)) { $origins.Add($o) } }

    $anyAccess = $false
    foreach ($origin in $origins) {
        # 3. Users per IdP
        $users = Invoke-BtpJson @("list", "security/user", "--subaccount", $sa.guid, "--of-idp", $origin)
        if ($null -eq $users) { continue }
        $anyAccess = $true
        if ($users.PSObject.Properties.Name -contains "value") { $users = $users.value }
        $userList = @($users)
        Write-Host "  IdP '$origin': $($userList.Count) users " -NoNewline

        foreach ($u in $userList) {
            $userName = if ($u -is [string]) { $u } else { Get-Prop $u @("username", "userName", "mail", "email") }
            if (-not $userName) { continue }

            # Snelle filter: als de username een e-mail is en niet in de filter zit, overslaan
            $nameMatches = $userFilter -contains $userName.ToLower()
            if ($userFilter.Count -gt 0 -and -not $nameMatches -and ($userName -like "*@*" -or $fastMode)) { continue }

            # 4. Details (e-mail + role collections) - puntje als voortgang
            Write-Host "." -NoNewline
            $detail = Invoke-BtpJson @("get", "security/user", $userName, "--subaccount", $sa.guid, "--of-idp", $origin)
            $email = Get-Email $detail
            if (-not $email -and $userName -like "*@*") { $email = $userName }

            if ($userFilter.Count -gt 0 -and -not $nameMatches -and -not ($email -and $userFilter -contains $email.ToLower())) { continue }

            $roles = @()
            if ($detail -and $detail.roleCollections) { $roles = @($detail.roleCollections) }

            $rows.Add([pscustomobject]@{
                Email           = $email
                User            = $userName
                Origin          = $origin
                Subaccount      = $saName
                SubaccountId    = $sa.guid
                Region          = $sa.region
                RoleCollections = ($roles -join "; ")
            })
            Write-Host "+" -NoNewline -ForegroundColor Green
        }
        Write-Host ""
    }
    if (-not $anyAccess) {
        Write-Host "  (geen toegang - overgeslagen)" -ForegroundColor DarkYellow
        $skipped.Add($saName)
    }
}

if ($rows.Count -eq 0) {
    Write-Host "`nGeen users gevonden." -ForegroundColor Yellow
    return
}

# 5. Overzicht per persoon (gegroepeerd op e-mail, anders username)
Write-Host "`n================ OVERZICHT ================`n" -ForegroundColor Green
$grouped = $rows | Group-Object { if ($_.Email) { $_.Email.ToLower() } else { $_.User } } | Sort-Object Name
foreach ($grp in $grouped) {
    $saList = ($grp.Group | Select-Object -ExpandProperty Subaccount -Unique) -join ", "
    Write-Host "$($grp.Name)" -ForegroundColor White
    Write-Host "  => user op subaccounts: $saList"
    foreach ($r in ($grp.Group | Sort-Object Subaccount, Origin)) {
        $rc = if ($r.RoleCollections) { $r.RoleCollections } else { "<geen role collections>" }
        Write-Host "     - $($r.Subaccount) [$($r.Origin) / $($r.User)]: $rc"
    }
    Write-Host ""
}

if ($skipped.Count -gt 0) {
    Write-Host "Overgeslagen (geen leesrechten): $($skipped -join ', ')`n" -ForegroundColor DarkYellow
}

# 6. CSV
$rows | Sort-Object Email, Subaccount, Origin | Export-Csv -Path $Csv -NoTypeInformation -Delimiter ";" -Encoding UTF8
Write-Host "CSV opgeslagen: $((Resolve-Path $Csv).Path)" -ForegroundColor Green