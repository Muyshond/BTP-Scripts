<#
.SYNOPSIS
  Toont alle Cloud Foundry org- en space-rollen van een user, op één of alle CF landscapes.

.DESCRIPTION
  Zonder -AllLandscapes: gebruikt het CF-endpoint waar je nu bent ingelogd.
  Met -AllLandscapes: zoekt via de btp CLI alle CF-landscapes van je subaccounts op,
  logt per landscape in (SSO, je krijgt per landscape een passcode-vraag) en verzamelt alles.

  Neemt alle origins mee (bv. sap.ids én <tenant>-platform).
  Je ziet enkel orgs waar je zelf lid van bent (of alles met CF admin/auditor rechten).

.EXAMPLE
  .\cf-user-roles.ps1 -User gilles.muyshondt@belgiantrain.be
  .\cf-user-roles.ps1 -User gilles.muyshondt@belgiantrain.be -AllLandscapes
  .\cf-user-roles.ps1 -User gilles.muyshondt@belgiantrain.be -AllLandscapes -Origin atfdxakhm-platform
  .\cf-user-roles.ps1                    # alle users op huidig endpoint
  .\cf-user-roles.ps1 -AllLandscapes     # alle users op alle landscapes
#>
param(
    [string[]]$User,          # leeg = alle users
    [switch]$AllLandscapes,
    [string]$Origin,          # optioneel: IdP origin voor cf login (bv. atfdxakhm-platform)
    [string]$Csv = ".\cf-user-roles.csv"
)

$cf = if (Get-Command cf8 -ErrorAction SilentlyContinue) { "cf8" }
      elseif (Get-Command cf -ErrorAction SilentlyContinue) { "cf" }
      else { Write-Error "cf CLI niet gevonden."; return }

function Invoke-Quiet {
    param([scriptblock]$Block)
    $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { & $Block } catch { $null } finally { $ErrorActionPreference = $prev }
}

function Invoke-CfJson {
    param([string]$Path)
    $out = Invoke-Quiet { & $cf curl $Path 2>$null }
    if (-not $out) { return $null }
    try { return ($out -join "`n") | ConvertFrom-Json } catch { return $null }
}

function Get-LandscapeEndpoints {
    if (-not (Get-Command btp -ErrorAction SilentlyContinue)) { Write-Error "btp CLI niet gevonden."; return @() }
    Write-Host "CF-landscapes zoeken over alle subaccounts..." -ForegroundColor Cyan
    $saOut = Invoke-Quiet { & btp --format json list accounts/subaccount 2>$null }
    $subs = (($saOut -join "`n") | ConvertFrom-Json).value
    $endpoints = @{}
    $i = 0
    foreach ($sa in $subs) {
        $i++
        Write-Host "." -NoNewline
        $envOut = Invoke-Quiet { & btp --format json list accounts/environment-instance --subaccount $sa.guid 2>$null }
        if (-not $envOut) { continue }
        try { $envs = ($envOut -join "`n") | ConvertFrom-Json } catch { continue }
        $list = if ($envs.environmentInstances) { $envs.environmentInstances } elseif ($envs.value) { $envs.value } else { @($envs) }
        foreach ($e in @($list)) {
            if ($e.environmentType -ne "cloudfoundry") { continue }
            $ep = $null
            # Probeer het API endpoint uit de labels te halen
            if ($e.labels) {
                try {
                    $lbl = if ($e.labels -is [string]) { $e.labels | ConvertFrom-Json } else { $e.labels }
                    $ep = $lbl."API Endpoint"
                    if (-not $ep) { $ep = $lbl."API Endpoint:" }
                } catch { }
            }
            # Anders afleiden uit de landscape, bv. cf-eu20-001 -> https://api.cf.eu20-001.hana.ondemand.com
            if (-not $ep -and $e.landscapeLabel) {
                $ep = "https://api." + ($e.landscapeLabel -replace '^cf-', 'cf.') + ".hana.ondemand.com"
            }
            if ($ep) {
                $ep = $ep.TrimEnd('/')
                if (-not $endpoints.ContainsKey($ep)) { $endpoints[$ep] = New-Object System.Collections.Generic.List[string] }
                $endpoints[$ep].Add($sa.displayName)
            }
        }
    }
    Write-Host ""
    return $endpoints
}

$roleNames = @{
    organization_user            = "Org User"
    organization_manager         = "Org Manager"
    organization_auditor         = "Org Auditor"
    organization_billing_manager = "Org Billing Manager"
    space_developer              = "Developer"
    space_manager                = "Manager"
    space_auditor                = "Auditor"
    space_supporter              = "Supporter"
}

$rows = New-Object System.Collections.Generic.List[object]

function Get-RolesOnCurrentEndpoint {
    param([string]$Landscape)
    foreach ($u in $User) {
        $usersResp = Invoke-CfJson "/v3/users?usernames=$([uri]::EscapeDataString($u))&per_page=50"
        if (-not $usersResp -or $usersResp.resources.Count -eq 0) {
            Write-Host "  $u : niet gevonden op dit endpoint." -ForegroundColor Yellow
            continue
        }
        foreach ($cfUser in $usersResp.resources) {
            $roles = Invoke-CfJson "/v3/roles?user_guids=$($cfUser.guid)&include=organization,space&per_page=5000"
            if (-not $roles) { continue }

            $orgs = @{}; $spaces = @{}
            foreach ($o in @($roles.included.organizations)) { if ($o) { $orgs[$o.guid] = $o.name } }
            foreach ($s in @($roles.included.spaces)) {
                if ($s) { $spaces[$s.guid] = @{ Name = $s.name; Org = $s.relationships.organization.data.guid } }
            }

            foreach ($r in $roles.resources) {
                $label = if ($roleNames[$r.type]) { $roleNames[$r.type] } else { $r.type }
                if ($r.relationships.organization.data) {
                    $og = $r.relationships.organization.data.guid; $spaceName = ""
                } elseif ($r.relationships.space.data) {
                    $sp = $spaces[$r.relationships.space.data.guid]; $og = $sp.Org; $spaceName = $sp.Name
                } else { continue }
                if (-not $orgs[$og]) { $orgs[$og] = (Invoke-CfJson "/v3/organizations/$og").name }
                $script:rows.Add([pscustomobject]@{
                    Landscape = $Landscape; User = $cfUser.username; Origin = $cfUser.origin
                    Org = $orgs[$og]; Space = $spaceName; Role = $label })
            }
            Write-Host "  $($cfUser.username) ($($cfUser.origin)): $($roles.resources.Count) rollen" -ForegroundColor Green
        }
    }
}

function Get-AllRolesOnCurrentEndpoint {
    # Alle rollen die jij mag zien, met user/org/space erbij, pagina per pagina
    param([string]$Landscape)
    $orgs = @{}; $spaces = @{}; $users = @{}
    $path = "/v3/roles?include=user,organization,space&per_page=5000"
    $page = 0; $count = 0
    while ($path) {
        $page++
        Write-Host "  pagina $page " -NoNewline
        $resp = Invoke-CfJson $path
        if (-not $resp) { Write-Host "(geen antwoord)" -ForegroundColor Yellow; break }

        foreach ($o in @($resp.included.organizations)) { if ($o) { $orgs[$o.guid] = $o.name } }
        foreach ($s in @($resp.included.spaces)) {
            if ($s) { $spaces[$s.guid] = @{ Name = $s.name; Org = $s.relationships.organization.data.guid } }
        }
        foreach ($u in @($resp.included.users)) {
            if ($u) {
                $name = if ($u.username) { $u.username } elseif ($u.presentation_name) { $u.presentation_name } else { $u.guid }
                $users[$u.guid] = @{ Name = $name; Origin = $u.origin }
            }
        }

        foreach ($r in $resp.resources) {
            $label = if ($roleNames[$r.type]) { $roleNames[$r.type] } else { $r.type }
            $ug = $r.relationships.user.data.guid
            $usr = $users[$ug]; if (-not $usr) { $usr = @{ Name = $ug; Origin = "?" } }
            if ($r.relationships.organization.data) {
                $og = $r.relationships.organization.data.guid; $spaceName = ""
            } elseif ($r.relationships.space.data) {
                $sp = $spaces[$r.relationships.space.data.guid]
                if (-not $sp) { continue }
                $og = $sp.Org; $spaceName = $sp.Name
            } else { continue }
            if (-not $orgs[$og]) { $orgs[$og] = (Invoke-CfJson "/v3/organizations/$og").name }
            $script:rows.Add([pscustomobject]@{
                Landscape = $Landscape; User = $usr.Name; Origin = $usr.Origin
                Org = $orgs[$og]; Space = $spaceName; Role = $label })
            $count++
        }
        Write-Host "- $count rollen tot nu toe" -ForegroundColor Green

        $next = $resp.pagination.next
        $path = if ($next -and $next.href) { $next.href -replace '^https?://[^/]+', '' } else { $null }
    }
}

function Get-Roles {
    param([string]$Landscape)
    if ($User) { Get-RolesOnCurrentEndpoint -Landscape $Landscape }
    else       { Get-AllRolesOnCurrentEndpoint -Landscape $Landscape }
}

if ($AllLandscapes) {
    $endpoints = Get-LandscapeEndpoints
    if ($endpoints.Count -eq 0) { Write-Error "Geen CF-landscapes gevonden."; return }
    Write-Host "`nGevonden CF-endpoints:" -ForegroundColor Cyan
    foreach ($ep in $endpoints.Keys) { Write-Host "  $ep  ($($endpoints[$ep].Count) subaccounts)" }

    $origCfHome = $env:CF_HOME
    foreach ($ep in $endpoints.Keys) {
        $landscape = ($ep -replace '^https://api\.', '' -replace '\.hana\.ondemand\.com$', '')
        Write-Host "`n=== $landscape ===" -ForegroundColor Cyan

        # Eigen cf-config per landscape, zodat de login per landscape bewaard blijft
        $env:CF_HOME = Join-Path $env:USERPROFILE ".cf-landscapes\$landscape"
        New-Item -ItemType Directory -Force -Path $env:CF_HOME | Out-Null

        # Nog ingelogd? (cf oauth-token ververst de token automatisch als dat kan)
        $null = Invoke-Quiet { & $cf oauth-token 2>$null }
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  Nog ingelogd - geen passcode nodig." -ForegroundColor Green
        } else {
            $passcodeUrl = ($ep -replace '//api\.', '//login.') + "/passcode"
            if ($Origin) {
                # login_hint zorgt dat je via de juiste IdP inlogt
                $hint = [uri]::EscapeDataString("{`"origin`":`"$Origin`"}")
                $passcodeUrl += "?login_hint=$hint"
            }
            Write-Host "  Browser opent de passcode-pagina - kopieer de passcode en plak ze hieronder."
            Start-Process $passcodeUrl
            $pc = (Read-Host "  Passcode").Trim()
            # Lege regel meesturen = org/space-keuze overslaan
            "`n`n" | & $cf login -a $ep --sso-passcode $pc
            if ($LASTEXITCODE -ne 0) { Write-Host "  Login mislukt - landscape overgeslagen." -ForegroundColor Yellow; continue }
        }
        Get-Roles -Landscape $landscape
    }
    $env:CF_HOME = $origCfHome
} else {
    $api = (Invoke-Quiet { & $cf api 2>$null }) | Select-String "https://\S+" | ForEach-Object { $_.Matches[0].Value } | Select-Object -First 1
    $landscape = if ($api) { $api -replace '^https://api\.', '' -replace '\.hana\.ondemand\.com$', '' } else { "?" }
    Write-Host "CF endpoint: $api`n" -ForegroundColor Cyan
    Get-Roles -Landscape $landscape
}

if ($rows.Count -eq 0) { Write-Host "`nGeen rollen gevonden."; return }

# Overzicht
Write-Host "`n================ OVERZICHT ================`n" -ForegroundColor Green
foreach ($ug in ($rows | Group-Object { "$($_.User) ($($_.Origin))" } | Sort-Object Name)) {
    Write-Host "$($ug.Name)" -ForegroundColor White
    foreach ($lg in ($ug.Group | Group-Object Landscape | Sort-Object Name)) {
        Write-Host "  [$($lg.Name)]" -ForegroundColor DarkCyan
        foreach ($og in ($lg.Group | Group-Object Org | Sort-Object Name)) {
            $orgRoles = ($og.Group | Where-Object { -not $_.Space } | Select-Object -ExpandProperty Role) -join ", "
            if (-not $orgRoles) { $orgRoles = "-" }
            Write-Host "    $($og.Name)  [org: $orgRoles]" -ForegroundColor Cyan
            foreach ($sg in ($og.Group | Where-Object { $_.Space } | Group-Object Space | Sort-Object Name)) {
                $sr = ($sg.Group | Select-Object -ExpandProperty Role | Sort-Object) -join ", "
                Write-Host ("       - {0,-30} {1}" -f $sg.Name, $sr)
            }
        }
    }
    Write-Host ""
}

$rows | Sort-Object User, Origin, Landscape, Org, Space, Role |
    Export-Csv -Path $Csv -NoTypeInformation -Delimiter ";" -Encoding UTF8
Write-Host "CSV opgeslagen: $((Resolve-Path $Csv).Path)" -ForegroundColor Green