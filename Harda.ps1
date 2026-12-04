#Requires -Version 5.1
<#
Härdar Windows mot den typ av intrång som drabbade laptopen 2026-12-04. Måste köras som administratör.

  .\Harda.ps1              slår på skydden och visar resultatet
  .\Harda.ps1 -Aterstall   återställer till läget före första körningen

Vad som ändras:
  1. Windows Script Host stängs av (wscript/cscript kör inte längre .vbs, .wsf, .js).
  2. Defenders regler mot vanliga intrångsmetoder (ASR) slås på.
  3. Defenders nätverksskydd slås på.
  4. BitLocker-status visas (ändras inte).

Läget före första körningen sparas i state\harda-fore.json.
#>
[CmdletBinding()]
param([switch]$Aterstall)

$ErrorActionPreference = 'Stop'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { 'Inte administratör. Starta skriptet från en PowerShell som körs som administratör.'; return }

$StateDir = Join-Path $PSScriptRoot 'state'
$ForeFil  = Join-Path $StateDir 'harda-fore.json'
$WshNyckel = 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings'
New-Item -ItemType Directory -Force $StateDir | Out-Null

# Id:n kontrollerade 2026-12-04 mot
# https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
# Enabled = blockerar. AuditMode = loggar bara, för regler som kan störa utveckling och egna byggen.
$Regler = @(
    @{ Id = '56a863a9-875e-4185-98a7-b882c64b5ce5'; Lage = 'Enabled';   Namn = 'Sårbara signerade drivrutiner' }
    @{ Id = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'; Lage = 'Enabled';   Namn = 'Stöld av inloggningar ur Windows (LSASS)' }
    @{ Id = 'e6db77e5-3df2-4cf1-b95a-636979351e5b'; Lage = 'Enabled';   Namn = 'Dold autostart via WMI' }
    @{ Id = 'd3e037e1-3eb8-44c8-a917-57927947596d'; Lage = 'Enabled';   Namn = 'Skript som startar nedladdade program' }
    @{ Id = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'; Lage = 'Enabled';   Namn = 'Program ur mejl och webbmejl' }
    @{ Id = 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'; Lage = 'Enabled';   Namn = 'Osignerade program från USB' }
    @{ Id = '33ddedf1-c6e0-47cb-833e-de6133960387'; Lage = 'Enabled';   Namn = 'Omstart till felsäkert läge' }
    @{ Id = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'; Lage = 'Enabled';   Namn = 'Office startar andra program' }
    @{ Id = '3b576869-a4ec-4529-8536-b80a7769e899'; Lage = 'Enabled';   Namn = 'Office skapar programfiler' }
    @{ Id = '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'; Lage = 'Enabled';   Namn = 'Office injicerar kod i andra program' }
    @{ Id = '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'; Lage = 'Enabled';   Namn = 'Systemanrop från Office-makron' }
    @{ Id = '26190899-1602-49e8-8b27-eb1d0a1ce869'; Lage = 'Enabled';   Namn = 'Outlook/Teams startar andra program' }
    @{ Id = '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'; Lage = 'Enabled';   Namn = 'Adobe Reader startar andra program' }
    @{ Id = '5beb7efe-fd9a-4556-801d-275e5ffc04cc'; Lage = 'AuditMode'; Namn = 'Förvrängda skript (loggas bara)' }
    @{ Id = 'c1db55ab-c21a-4637-bb3f-a12568109d35'; Lage = 'AuditMode'; Namn = 'Utökat skydd mot utpressningsprogram (loggas bara)' }
    @{ Id = 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'; Lage = 'AuditMode'; Namn = 'Kopierade eller förfalskade systemverktyg (loggas bara)' }
)
$LageNamn = @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'AuditMode'; 6 = 'Warn' }

function Get-Lage {
    $p = Get-MpPreference
    $asr = @{}
    $ids = @($p.AttackSurfaceReductionRules_Ids)
    $act = @($p.AttackSurfaceReductionRules_Actions)
    for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i]) { $asr["$($ids[$i])".ToLower()] = [int]$act[$i] } }
    [pscustomobject]@{
        Wsh            = (Get-ItemProperty $WshNyckel -ErrorAction SilentlyContinue).Enabled
        Natverksskydd  = [int]$p.EnableNetworkProtection
        Asr            = $asr
    }
}

function Show-Lage {
    $l = Get-Lage
    ''
    '=== Läget nu ==='
    "Windows Script Host: $(if ("$($l.Wsh)" -eq '0') { 'AVSTÄNGD' } else { 'påslagen' })"
    "Nätverksskydd:       $($LageNamn[$l.Natverksskydd])"
    'Regler:'
    foreach ($r in $Regler) {
        $nu = if ($l.Asr.ContainsKey($r.Id)) { $LageNamn[$l.Asr[$r.Id]] } else { 'inte satt' }
        "  {0,-10} {1}" -f $nu, $r.Namn
    }
    ''
    '=== BitLocker ==='
    try {
        Get-BitLockerVolume | ForEach-Object {
            "  {0}  {1}, skydd {2}, krypterat {3} %" -f $_.MountPoint, $_.VolumeStatus, $_.ProtectionStatus, $_.EncryptionPercentage
        }
    }
    catch { "  kunde inte läsas: $($_.Exception.Message)" }
}

if ($Aterstall) {
    if (-not (Test-Path $ForeFil)) { "Hittar inte $ForeFil, så det finns inget sparat läge att återställa till."; return }
    $f = Get-Content $ForeFil -Raw -Encoding UTF8 | ConvertFrom-Json

    if ($null -eq $f.Wsh) { Remove-ItemProperty -Path $WshNyckel -Name Enabled -ErrorAction SilentlyContinue }
    else { Set-ItemProperty -Path $WshNyckel -Name Enabled -Value ([int]$f.Wsh) -Type DWord }

    foreach ($r in $Regler) {
        $tidigare = $f.Asr.PSObject.Properties | Where-Object Name -eq $r.Id
        if ($tidigare) {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $r.Id -AttackSurfaceReductionRules_Actions $LageNamn[[int]$tidigare.Value]
        }
        else { Remove-MpPreference -AttackSurfaceReductionRules_Ids $r.Id }
    }
    Set-MpPreference -EnableNetworkProtection $LageNamn[[int]$f.Natverksskydd]
    'Återställt till läget före härdningen.'
    Show-Lage
    return
}

# Spara läget före bara första gången, så att en omkörning inte skriver över det ursprungliga.
if (-not (Test-Path $ForeFil)) {
    Get-Lage | ConvertTo-Json -Depth 3 | Set-Content -Path $ForeFil -Encoding UTF8
    "Läget före sparat i $ForeFil"
}

$fel = 0
try {
    if (-not (Test-Path $WshNyckel)) { New-Item -Path $WshNyckel -Force | Out-Null }
    Set-ItemProperty -Path $WshNyckel -Name Enabled -Value 0 -Type DWord
}
catch { $fel++; "FEL Windows Script Host: $($_.Exception.Message)" }

foreach ($r in $Regler) {
    try { Add-MpPreference -AttackSurfaceReductionRules_Ids $r.Id -AttackSurfaceReductionRules_Actions $r.Lage }
    catch { $fel++; "FEL regel '$($r.Namn)': $($_.Exception.Message)" }
}

try { Set-MpPreference -EnableNetworkProtection Enabled }
catch { $fel++; "FEL nätverksskydd: $($_.Exception.Message)" }

Show-Lage
''
if ($fel -eq 0) { 'Klart utan fel. Jämför listan ovan: allt ska stå som Enabled eller AuditMode, och skriptvärden som AVSTÄNGD.' }
else { "Klart med $fel fel, se raderna som börjar med FEL ovan." }
'Ångra med: .\Harda.ps1 -Aterstall'
