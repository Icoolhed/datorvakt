#Requires -Version 5.1
<#
Slår på bevakningen av lockbetesfilerna. Måste köras som administratör.

  .\Lockbete-Bevakning.ps1            slår på (kör igen efter att lockbeten lagts till eller flyttats)
  .\Lockbete-Bevakning.ps1 -TaBort    stänger av

Vad som ändras:
  1. Windows börjar logga filåtkomst. Det gäller bara filer som märkts för det, alltså lockbetena.
  2. Varje lockbetesfil märks så att läsning av den loggas (händelse 4663 i säkerhetsloggen).
  3. Uppgiften "Datorvakt lockbete" skapas. Den startar Datorvakt i samma stund som en sådan händelse loggas.

Kör .\Lockbete.ps1 först, så att det finns filer att bevaka.
#>
[CmdletBinding()]
param([switch]$TaBort)

$ErrorActionPreference = 'Stop'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { 'Inte administratör. Starta skriptet från en PowerShell som körs som administratör.'; return }

$ConfigFil = Join-Path $PSScriptRoot 'state\lockbete.json'
$Skript    = Join-Path $PSScriptRoot 'Vakt.ps1'
$Uppgift   = 'Datorvakt lockbete'
# Underkategorin "Filsystem" i granskningsprincipen. Id:t används eftersom namnet är olika på svenska och engelska.
$Filsystem = '{0CCE921D-69AE-11D9-BED3-505054503030}'
$Alla      = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
$Regel     = New-Object Security.AccessControl.FileSystemAuditRule($Alla, 'ReadData', 'Success')

if (-not (Test-Path $ConfigFil)) { 'Hittar inga lockbeten. Kör .\Lockbete.ps1 först (utan administratörsrätt).'; return }
$cfg   = Get-Content $ConfigFil -Raw -Encoding UTF8 | ConvertFrom-Json
$filer = @($cfg.Filer | Where-Object { $_ -and (Test-Path -LiteralPath $_) })

if ($TaBort) {
    Get-ScheduledTask -TaskName $Uppgift -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    foreach ($f in $filer) {
        try {
            $acl = Get-Acl -LiteralPath $f -Audit
            [void]$acl.RemoveAuditRule($Regel)
            Set-Acl -LiteralPath $f -AclObject $acl
        }
        catch { "Kunde inte ta bort märkningen på $f`: $($_.Exception.Message)" }
    }
    & auditpol.exe /set /subcategory:$Filsystem /success:disable | Out-Null
    'Bevakningen av lockbetet är avstängd.'
    return
}

if ($filer.Count -eq 0) { 'Ingen av lockbetesfilerna finns kvar. Kör .\Lockbete.ps1 igen.'; return }

# 1. Slå på loggning av filåtkomst.
& auditpol.exe /set /subcategory:$Filsystem /success:enable | Out-Null
if ($LASTEXITCODE -ne 0) { "FEL: kunde inte slå på loggning av filåtkomst (auditpol gav kod $LASTEXITCODE)."; return }

# 2. Märk filerna.
$markta = @()
foreach ($f in $filer) {
    try {
        $acl = Get-Acl -LiteralPath $f -Audit
        $acl.AddAuditRule($Regel)
        Set-Acl -LiteralPath $f -AclObject $acl
        $markta += $f
        "Bevakas: $f"
    }
    catch { "FEL: kunde inte märka $f`: $($_.Exception.Message)" }
}
if ($markta.Count -eq 0) { 'Ingen fil kunde märkas, så ingen uppgift skapas.'; return }

# 3. Uppgiften som startar Datorvakt när en av filerna läses.
# Den körs som samma användare som den vanliga Datorvakt-uppgiften, så att notisen hamnar hos rätt person.
$anvandare = (Get-ScheduledTask -TaskName 'Datorvakt' -ErrorAction SilentlyContinue).Principal.UserId
if (-not $anvandare) { $anvandare = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }

$esc = { param($s) [Security.SecurityElement]::Escape($s) }
$villkor = ($markta | ForEach-Object { "Data[@Name='ObjectName']='$(& $esc $_)'" }) -join ' or '
$fraga = "<QueryList><Query Id=`"0`" Path=`"Security`"><Select Path=`"Security`">" +
         "*[System[EventID=4663]] and *[EventData[$villkor]]</Select></Query></QueryList>"
$argument = '--headless powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "' + $Skript +
            '" -Lockbete -LockFil "$(fil)" -LockProgram "$(program)"'

$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Larmar direkt när någon läser en lockbetesfil.</Description>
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
"Klart. $($markta.Count) lockbeten bevakas och uppgiften '$Uppgift' är skapad."
'Prova: öppna en av filerna i Anteckningar. Inom några sekunder ska Datorvakt larma på datorn och mobilen.'
'Stäng av med: .\Lockbete-Bevakning.ps1 -TaBort'
