#Requires -Version 5.1
<#
Ställer in vart Datorvakt skickar larm till mobilen (appen ntfy).

  .\Mobil.ps1                              skapar en ny hemlig adress om ingen finns, och visar den
  .\Mobil.ps1 -Adress 'https://ntfy.sh/...'   använder en adress du redan har, t.ex. den som mobilen redan prenumererar på

Adressen fungerar som ett lösenord: den som kan den kan läsa larmen. Den sparas i state\mobil.json,
som aldrig laddas upp till GitHub.
#>
[CmdletBinding()]
param([string]$Adress)

$ErrorActionPreference = 'Stop'
$StateDir = Join-Path $PSScriptRoot 'state'
$Fil      = Join-Path $StateDir 'mobil.json'
New-Item -ItemType Directory -Force $StateDir | Out-Null

if ($Adress) {
    $Adress = $Adress.Trim().TrimEnd('/')
    if ($Adress -notmatch '^https://\S+/\S+$') { 'Adressen ska se ut så här: https://ntfy.sh/namnet'; return }
}
elseif (Test-Path $Fil) {
    $Adress = "$((Get-Content $Fil -Raw -Encoding UTF8 | ConvertFrom-Json).Url)"
    'Mobilen är redan inställd. Adressen är:'
    "  $Adress"
    return
}
else {
    $b = New-Object byte[] 16
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    $Adress = 'https://ntfy.sh/datorvakt-' + (($b | ForEach-Object { $_.ToString('x2') }) -join '')
}

[ordered]@{ Url = $Adress } | ConvertTo-Json | Set-Content -Path $Fil -Encoding UTF8
'Sparat. Prenumerera på den här adressen i ntfy-appen (plustecknet, klistra in namnet efter ntfy.sh/):'
"  $Adress"
'Prova med: .\Vakt.ps1 -TestaLarm'
