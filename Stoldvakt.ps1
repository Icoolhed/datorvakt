#Requires -Version 5.1
<#
Stöldvakten: larmar när ett annat program än webbläsaren läser webbläsarens sparade inloggningar.
Det är så stöldprogram tar över konton: de kopierar kakorna (den inloggade sessionen) och lösenorden.

  .\Stoldvakt.ps1                     slår på. Måste köras som administratör. Kör igen efter att en ny webbläsare installerats.
  .\Stoldvakt.ps1 -TaBort             stänger av. Måste köras som administratör.
  .\Stoldvakt.ps1 -Visa               visar vad som bevakas och vilka program som får läsa
  .\Stoldvakt.ps1 -Tillat 'C:\...\program.exe'   låter ett program läsa utan larm (vid falsklarm). Kräver inte administratör.

Vad som ändras när den slås på:
  1. Windows börjar logga filåtkomst. Det gäller bara filer som märkts för det.
  2. Filerna med kakor och lösenord i Chrome, Edge, Brave och Firefox märks, och mappen med Discords inloggning.
  3. Uppgiften "Datorvakt stöldvakt" skapas. Den startar Datorvakt när ett annat program än webbläsaren läser filerna.

Inget i filerna läses eller ändras. Inställningarna sparas i state\stoldvakt.json.
#>
[CmdletBinding()]
param(
    [switch]$TaBort,
    [switch]$Visa,
    [string]$Tillat
)

$ErrorActionPreference = 'Stop'
$ConfigFil = Join-Path $PSScriptRoot 'state\stoldvakt.json'
$Skript    = Join-Path $PSScriptRoot 'Vakt.ps1'
$Uppgift   = 'Datorvakt stöldvakt'
# Underkategorin "Filsystem" i granskningsprincipen. Id:t används eftersom namnet är olika på svenska och engelska.
$Filsystem = '{0CCE921D-69AE-11D9-BED3-505054503030}'
$Alla      = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
$FilRegel  = New-Object Security.AccessControl.FileSystemAuditRule($Alla, 'ReadData', 'Success')
# För en mapp: gäller filerna i mappen, även de som skapas senare, men inte mappen själv.
$MappRegel = New-Object Security.AccessControl.FileSystemAuditRule($Alla, 'ReadData', 'ObjectInherit', 'InheritOnly', 'Success')

function Read-Config {
    if (-not (Test-Path $ConfigFil)) { return $null }
    Get-Content $ConfigFil -Raw -Encoding UTF8 | ConvertFrom-Json
}

if ($Visa) {
    $c = Read-Config
    if (-not $c) { 'Stöldvakten är inte påslagen. Kör .\Stoldvakt.ps1 som administratör.'; return }
    'Bevakas:'
    foreach ($f in @($c.Filer) + @($c.Mappar)) {
        "  {0}  {1}  ({2})" -f $(if (Test-Path -LiteralPath $f.Sokvag) { 'finns  ' } else { 'SAKNAS' }), $f.Sokvag, $f.Vad
    }
    ''
    'Program som får läsa utan larm:'
    foreach ($t in @($c.Tillatna)) { "  $t" }
    ''
    $u = Get-ScheduledTask -TaskName $Uppgift -ErrorAction SilentlyContinue
    "Uppgiften '$Uppgift': $(if ($u) { $u.State } else { 'SAKNAS' })"
    return
}

if ($Tillat) {
    $c = Read-Config
    if (-not $c) { 'Stöldvakten är inte påslagen än.'; return }
    $ny = $Tillat.Trim().Trim('"')
    if ($ny -notmatch '^[A-Za-z]:\\') { 'Ange hela sökvägen till programmet, t.ex. C:\Program Files\Program\program.exe'; return }
    [ordered]@{ Filer = @($c.Filer); Mappar = @($c.Mappar); Tillatna = @(@($c.Tillatna) + $ny | Sort-Object -Unique) } |
        ConvertTo-Json -Depth 4 | Set-Content -Path $ConfigFil -Encoding UTF8
    "Får nu läsa utan larm: $ny"
    return
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { 'Inte administratör. Starta skriptet från en PowerShell som körs som administratör.'; return }

if ($TaBort) {
    Get-ScheduledTask -TaskName $Uppgift -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    $c = Read-Config
    if ($c) {
        foreach ($f in @($c.Filer)) {
            if (-not (Test-Path -LiteralPath $f.Sokvag)) { continue }
            try {
                $acl = Get-Acl -LiteralPath $f.Sokvag -Audit
                [void]$acl.RemoveAuditRule($FilRegel)
                Set-Acl -LiteralPath $f.Sokvag -AclObject $acl
            }
            catch { "Kunde inte ta bort märkningen på $($f.Sokvag): $($_.Exception.Message)" }
        }
        foreach ($m in @($c.Mappar)) {
            if (-not (Test-Path -LiteralPath $m.Sokvag)) { continue }
            try {
                $acl = Get-Acl -LiteralPath $m.Sokvag -Audit
                [void]$acl.RemoveAuditRule($MappRegel)
                Set-Acl -LiteralPath $m.Sokvag -AclObject $acl
            }
            catch { "Kunde inte ta bort märkningen på $($m.Sokvag): $($_.Exception.Message)" }
        }
        Remove-Item -LiteralPath $ConfigFil -Force
    }
    # Loggningen av filåtkomst lämnas på om lockbetet fortfarande använder den.
    if (-not (Get-ScheduledTask -TaskName 'Datorvakt lockbete' -ErrorAction SilentlyContinue)) {
        & auditpol.exe /set /subcategory:$Filsystem /success:disable | Out-Null
    }
    'Stöldvakten är avstängd.'
    return
}

# ---------- Vems webbläsare? ----------
# Samma användare som den vanliga Datorvakt-uppgiften, även om skriptet körs med ett annat administratörskonto.
$anvandare = (Get-ScheduledTask -TaskName 'Datorvakt' -ErrorAction SilentlyContinue).Principal.UserId
$profil = $env:USERPROFILE
if ($anvandare) {
    try {
        $sid = (New-Object Security.Principal.NTAccount $anvandare).Translate([Security.Principal.SecurityIdentifier]).Value
        $p = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction Stop).ProfileImagePath
        if ($p -and (Test-Path -LiteralPath $p)) { $profil = $p }
    }
    catch { }
}
else { $anvandare = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
$lokal   = Join-Path $profil 'AppData\Local'
$roaming = Join-Path $profil 'AppData\Roaming'
$pf      = $env:ProgramFiles
$pf86    = ${env:ProgramFiles(x86)}

# ---------- Vad ska bevakas? ----------
$filer  = @()
$mappar = @()
$chromium = @(
    @{ Namn = 'Chrome'; Rot = "$lokal\Google\Chrome\User Data" }
    @{ Namn = 'Edge';   Rot = "$lokal\Microsoft\Edge\User Data" }
    @{ Namn = 'Brave';  Rot = "$lokal\BraveSoftware\Brave-Browser\User Data" }
)
foreach ($b in $chromium) {
    if (-not (Test-Path -LiteralPath $b.Rot)) { continue }
    $profiler = Get-ChildItem -LiteralPath $b.Rot -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' }
    foreach ($pr in $profiler) {
        $kakor = Join-Path $pr.FullName 'Network\Cookies'
        $losen = Join-Path $pr.FullName 'Login Data'
        if (Test-Path -LiteralPath $kakor) { $filer += @{ Sokvag = $kakor; Vad = "de inloggade sessionerna (kakorna) i $($b.Namn)" } }
        if (Test-Path -LiteralPath $losen) { $filer += @{ Sokvag = $losen; Vad = "de sparade lösenorden i $($b.Namn)" } }
    }
}
$ffRot = "$roaming\Mozilla\Firefox\Profiles"
if (Test-Path -LiteralPath $ffRot) {
    foreach ($pr in Get-ChildItem -LiteralPath $ffRot -Directory -ErrorAction SilentlyContinue) {
        $kakor = Join-Path $pr.FullName 'cookies.sqlite'
        $nyckel = Join-Path $pr.FullName 'key4.db'
        if (Test-Path -LiteralPath $kakor)  { $filer += @{ Sokvag = $kakor;  Vad = 'de inloggade sessionerna (kakorna) i Firefox' } }
        if (Test-Path -LiteralPath $nyckel) { $filer += @{ Sokvag = $nyckel; Vad = 'nyckeln till de sparade lösenorden i Firefox' } }
    }
}
$discord = "$roaming\discord\Local Storage\leveldb"
if (Test-Path -LiteralPath $discord) { $mappar += @{ Sokvag = $discord; Vad = 'inloggningen i Discord' } }
# Discord Phoenix (den nya appen) har egna sessionsfiler, även i undermappar för varje konto. Regeln ärvs dit.
$phoenix = "$roaming\discord\phoenix"
if (Test-Path -LiteralPath $phoenix) { $mappar += @{ Sokvag = $phoenix; Vad = 'inloggningen i Discord' } }

if ($filer.Count + $mappar.Count -eq 0) { "Hittade inga webbläsarfiler att bevaka under $profil."; return }

# ---------- Vilka program får läsa? ----------
# Hela sökvägen, så att ett annat program inte slipper undan genom att heta chrome.exe.
$tillatna = @(
    "$pf\Google\Chrome\Application\chrome.exe"
    "$pf86\Google\Chrome\Application\chrome.exe"
    "$lokal\Google\Chrome\Application\chrome.exe"
    "$pf86\Microsoft\Edge\Application\msedge.exe"
    "$pf\Microsoft\Edge\Application\msedge.exe"
    "$pf\BraveSoftware\Brave-Browser\Application\brave.exe"
    "$pf\Mozilla Firefox\firefox.exe"
    "$pf86\Mozilla Firefox\firefox.exe"
    "$lokal\Discord\app-*\Discord.exe"
    "$lokal\Discord\phoenix-*\Discord.exe"
)
# Program som tidigare lagts till med -Tillat behålls.
$gammal = Read-Config
if ($gammal) { $tillatna = @($tillatna + @($gammal.Tillatna) | Where-Object { $_ } | Sort-Object -Unique) }

# ---------- 1. Slå på loggning av filåtkomst ----------
& auditpol.exe /set /subcategory:$Filsystem /success:enable | Out-Null
if ($LASTEXITCODE -ne 0) { "FEL: kunde inte slå på loggning av filåtkomst (auditpol gav kod $LASTEXITCODE)."; return }

# ---------- 2. Märk filerna ----------
$marktaFiler  = @()
$marktaMappar = @()
foreach ($f in $filer) {
    try {
        $acl = Get-Acl -LiteralPath $f.Sokvag -Audit
        $acl.AddAuditRule($FilRegel)
        Set-Acl -LiteralPath $f.Sokvag -AclObject $acl
        $marktaFiler += $f
        "Bevakas: $($f.Sokvag)"
    }
    catch { "FEL: kunde inte märka $($f.Sokvag): $($_.Exception.Message)" }
}
foreach ($m in $mappar) {
    try {
        $acl = Get-Acl -LiteralPath $m.Sokvag -Audit
        $acl.AddAuditRule($MappRegel)
        Set-Acl -LiteralPath $m.Sokvag -AclObject $acl
        $marktaMappar += $m
        "Bevakas: $($m.Sokvag)\ (alla filer i mappen)"
    }
    catch { "FEL: kunde inte märka $($m.Sokvag): $($_.Exception.Message)" }
}
if ($marktaFiler.Count + $marktaMappar.Count -eq 0) { 'Inget kunde märkas, så ingen uppgift skapas.'; return }

[ordered]@{ Filer = @($marktaFiler); Mappar = @($marktaMappar); Tillatna = @($tillatna) } |
    ConvertTo-Json -Depth 4 | Set-Content -Path $ConfigFil -Encoding UTF8

# ---------- 3. Uppgiften ----------
# Uppgiften startar för varje loggad filläsning, utom dem som görs av webbläsarna själva. Windows kan inte
# jämföra med jokertecken här, så bara program med en bestämd sökväg som finns på datorn sorteras bort redan
# i uppgiften. Resten (och filer som inte hör hit) sorteras bort av Vakt.ps1.
$kanda = @()
foreach ($t in $tillatna) {
    if ($t -match "'") { continue }
    if ($t -match '[*?]') { $kanda += @(Get-Item -Path $t -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
    elseif (Test-Path -LiteralPath $t) { $kanda += $t }
}
$kanda = @($kanda | Sort-Object -Unique | Select-Object -First 15)

$esc = { param($s) [Security.SecurityElement]::Escape($s) }
$fraga = '*[System[EventID=4663]]'
if ($kanda.Count -gt 0) {
    $inte = ($kanda | ForEach-Object { "Data[@Name='ProcessName']!='$_'" }) -join ' and '
    $fraga += " and *[EventData[$inte]]"
}
$fraga = "<QueryList><Query Id=`"0`" Path=`"Security`"><Select Path=`"Security`">$(& $esc $fraga)</Select></Query></QueryList>"
$argument = '--headless powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "' + $Skript +
            '" -Stold -LockFil "$(fil)" -LockProgram "$(program)"'

$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Larmar när ett annat program än webbläsaren läser webbläsarens sparade inloggningar.</Description>
  </RegistrationInfo>
  <Triggers>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>$(& $esc $fraga)</Subscription>
      <ValueQueries>
        <Value name="fil">Event/EventData/Data[@Name='ObjectName']</Value>
        <Value name="program">Event/EventData/Data[@Name='ProcessName']</Value>
      </ValueQueries>
    </EventTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>$(& $esc $anvandare)</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>conhost.exe</Command>
      <Arguments>$(& $esc $argument)</Arguments>
      <WorkingDirectory>$(& $esc $PSScriptRoot)</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@
Register-ScheduledTask -TaskName $Uppgift -Xml $xml -Force | Out-Null

''
"Klart. $($marktaFiler.Count) filer och $($marktaMappar.Count) mappar bevakas, och uppgiften '$Uppgift' är skapad."
'Webbläsarna själva får läsa filerna utan larm. Läser något annat program dem larmar Datorvakt på datorn och mobilen.'
'Larmar ett program som du vet är ofarligt: .\Stoldvakt.ps1 -Tillat ''C:\hela\sökvägen\program.exe'''
'Stäng av med: .\Stoldvakt.ps1 -TaBort'
