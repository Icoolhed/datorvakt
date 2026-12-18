#Requires -Version 5.1
# Schemalägger Datorvakt att köra var 15:e minut som den inloggade användaren. Kräver inte admin.
$ErrorActionPreference = 'Stop'
$skript = Join-Path $PSScriptRoot 'Vakt.ps1'

# Filer som kopierats från en annan dator kan vara märkta som hämtade från internet.
# Då vägrar den schemalagda uppgiften köra dem utan att säga till, så märkningen tas bort här.
Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File | Unblock-File

# conhost --headless gör att inget fönster blinkar till vid varje körning.
$action = New-ScheduledTaskAction -Execute 'conhost.exe' `
    -Argument "--headless powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File `"$skript`"" -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)

# Vakten startas också direkt när Windows loggar en säkerhetsändring, så att larmet inte väntar på nästa kvart.
# Defender: skydd avstängt, inställning ändrad, hot hittat. Brandväggen: inställning eller regel ändrad. System: ny tjänst.
$defLogg = 'Microsoft-Windows-Windows Defender/Operational'
$bvLogg  = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
$fraga = @"
<QueryList>
  <Query Id="0" Path="$defLogg"><Select Path="$defLogg">*[System[(EventID=1116 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012 or EventID=5013)]]</Select></Query>
  <Query Id="1" Path="$bvLogg"><Select Path="$bvLogg">*[System[(EventID=2003 or EventID=2004 or EventID=2005 or EventID=2006 or EventID=2052 or EventID=2083 or EventID=2097 or EventID=2099)]]</Select></Query>
  <Query Id="2" Path="System"><Select Path="System">*[System[Provider[@Name='Service Control Manager'] and (EventID=7045)]]</Select></Query>
</QueryList>
"@
$handelse = New-CimInstance -ClientOnly -CimClass (Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler)
$handelse.Enabled = $true
$handelse.Subscription = $fraga

Register-ScheduledTask -TaskName 'Datorvakt' -Action $action -Trigger @($trigger, $handelse) -Settings $settings `
    -Description 'Larmar när datorns säkerhetsläge ändras.' -Force | Out-Null
'Datorvakt är schemalagd var 15:e minut och startas direkt när Windows loggar en säkerhetsändring.'

# Dagligt livstecken till mobilen. Uteblir det en dag datorn varit på har larmet slutat gå.
$liv = New-ScheduledTaskAction -Execute 'conhost.exe' `
    -Argument "--headless powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File `"$skript`" -Livstecken" -WorkingDirectory $PSScriptRoot
Register-ScheduledTask -TaskName 'Datorvakt livstecken' -Action $liv -Settings $settings `
    -Trigger (New-ScheduledTaskTrigger -Daily -At '20:00') `
    -Description 'Skickar ett dagligt livstecken från Datorvakt till mobilen.' -Force | Out-Null
'Livstecken till mobilen är schemalagt varje dag 20:00.'

# Regelbunden genomsökning med Defender. StartWhenAvailable gör att en missad körning tas igen när datorn är på.
$mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
$sokInst = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 8)

$snabb = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument "--headless `"$mp`" -Scan -ScanType 1"
Register-ScheduledTask -TaskName 'Datorvakt snabbsökning' -Action $snabb -Settings $sokInst `
    -Trigger (New-ScheduledTaskTrigger -Daily -At '12:00') `
    -Description 'Daglig snabbsökning med Defender.' -Force | Out-Null

$full = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument "--headless `"$mp`" -Scan -ScanType 2"
Register-ScheduledTask -TaskName 'Datorvakt fullsökning' -Action $full -Settings $sokInst `
    -Trigger (New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At '04:00') `
    -Description 'Fullständig genomsökning med Defender varje vecka.' -Force | Out-Null
'Genomsökning är schemalagd: snabbsökning varje dag 12:00, fullsökning söndagar 04:00.'
'Ta bort allt med .\Avinstallera.ps1'
