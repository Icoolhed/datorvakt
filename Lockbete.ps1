#Requires -Version 5.1
<#
Lockbete: falska filer som ser ut att innehålla lösenord. Ingen har anledning att öppna dem,
så om någon gör det är det ett tecken på att någon rotar på datorn eller har stulit filerna.

  .\Lockbete.ps1              lägger ut lockbetesfilerna (rör inte filer som redan finns)
  .\Lockbete.ps1 -Visa        visar var filerna ligger och adressen som mobilen ska prenumerera på
  .\Lockbete.ps1 -Testa       skickar ett prov till mobilen, som om någon hade använt länken i en fil
  .\Lockbete.ps1 -LaggTill C:\sökväg\fil    bevakar en egen fil som lockbete (t.ex. en från canarytokens.org)
  .\Lockbete.ps1 -TaBort      tar bort lockbetesfilerna
  .\Lockbete.ps1 -BytLank 'https://...'    byter länken i lockbetesfilerna, t.ex. till en från canarytokens.org
                              som visar varifrån länken öppnades. Filerna skrivs om utan att läsas, så larmet går inte.

Två larm hör till lockbetet:
  1. Någon läser en fil på datorn    -> Datorvakt larmar direkt. Kräver att Lockbete-Bevakning.ps1 körts som administratör.
  2. Någon använder länken i en fil  -> ett meddelande kommer till mobilen. Kräver bara att mobilen prenumererar.

Allt i filerna är påhittat. Inställningarna sparas i state\lockbete.json.
#>
[CmdletBinding()]
param(
    [switch]$Visa,
    [switch]$Testa,
    [switch]$TaBort,
    [string]$LaggTill,
    [string]$BytLank
)

$ErrorActionPreference = 'Stop'
$StateDir  = Join-Path $PSScriptRoot 'state'
$ConfigFil = Join-Path $StateDir 'lockbete.json'
New-Item -ItemType Directory -Force $StateDir | Out-Null

$Rng = [Security.Cryptography.RandomNumberGenerator]::Create()
# Slumpad hexsträng med så många byte.
function Get-Hex([int]$Bytes) {
    $b = New-Object byte[] $Bytes
    $Rng.GetBytes($b)
    ($b | ForEach-Object { $_.ToString('x2') }) -join ''
}
# Slumptal från 0 upp till (men inte med) $Max.
function Get-Tal([int]$Max) {
    $b = New-Object byte[] 4
    $Rng.GetBytes($b)
    [int]([BitConverter]::ToUInt32($b, 0) % $Max)
}

function Read-Config {
    if (Test-Path $ConfigFil) {
        $o = Get-Content $ConfigFil -Raw -Encoding UTF8 | ConvertFrom-Json
        return @{ Url = "$($o.Url)"; Lank = "$($o.Lank)"; Filer = @($o.Filer | Where-Object { $_ }) }
    }
    # Egen adress för lockbetet, skild från Datorvakts vanliga. Den står i klartext i filerna (det är meningen),
    # så den som hittar den kan bara utlösa larmet, inte läsa Datorvakts andra meddelanden.
    $amne = 'arkiv-' + (Get-Hex 12)
    @{ Url = "https://ntfy.sh/$amne"; Lank = ''; Filer = @() }
}

# Lank är länken som står i filerna. Är den tom används Url + /trigger.
function Save-Config($c) {
    [ordered]@{ Url = $c.Url; Lank = "$($c.Lank)"; Filer = @($c.Filer | Sort-Object -Unique) } | ConvertTo-Json |
        Set-Content -Path $ConfigFil -Encoding UTF8
}

$cfg = Read-Config

if ($Visa) {
    'Lockbetesfiler:'
    if ($cfg.Filer.Count -eq 0) { '  (inga utlagda än)' }
    foreach ($f in $cfg.Filer) { "  {0}  {1}" -f $(if (Test-Path -LiteralPath $f) { 'finns  ' } else { 'SAKNAS' }), $f }
    ''
    'Prenumerera på den här adressen i ntfy-appen på mobilen (plustecknet, klistra in namnet efter ntfy.sh/):'
    "  $($cfg.Url)"
    'Döp gärna prenumerationen till "Lockbete" i appen, och sätt den till att alltid ge ljud.'
    return
}

if ($Testa) {
    if (-not (Test-Path $ConfigFil)) { 'Inget lockbete är utlagt än. Kör .\Lockbete.ps1 först.'; return }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-RestMethod -Uri "$($cfg.Url)/trigger" -Method Get -TimeoutSec 15 | Out-Null
    'Prov skickat. Mobilen ska visa ett meddelande med texten "triggered", om den prenumererar på lockbetets adress.'
    return
}

if ($TaBort) {
    foreach ($f in $cfg.Filer) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force; "Borttagen: $f" }
    }
    $cfg.Filer = @()
    Save-Config $cfg
    'Lockbetesfilerna är borta. Bevakningen tas bort med .\Lockbete-Bevakning.ps1 -TaBort (som administratör).'
    return
}

if ($LaggTill) {
    $full = (Resolve-Path -LiteralPath $LaggTill).Path
    $cfg.Filer = @($cfg.Filer) + $full
    Save-Config $cfg
    "Tillagd som lockbete: $full"
    'Kör .\Lockbete-Bevakning.ps1 som administratör igen, så bevakas den också.'
    return
}

# ---------- Lägg ut filerna ----------

if ($BytLank) {
    $BytLank = $BytLank.Trim()
    if ($BytLank -notmatch '^https?://\S+$') { 'Det där ser inte ut som en länk. Den ska börja med http:// eller https://.'; return }
    $cfg.Lank = $BytLank
}
$lank = if ($cfg.Lank) { $cfg.Lank } else { "$($cfg.Url)/trigger" }

function Get-Ord([int]$Antal) {
    $ord = 'abandon', 'ability', 'able', 'about', 'above', 'absent', 'absorb', 'abstract', 'absurd', 'abuse', 'access', 'accident',
           'account', 'accuse', 'achieve', 'acid', 'acoustic', 'acquire', 'across', 'act', 'action', 'actor', 'actress', 'actual',
           'adapt', 'add', 'addict', 'address', 'adjust', 'admit', 'adult', 'advance', 'advice', 'aerobic', 'affair', 'afford',
           'afraid', 'again', 'age', 'agent', 'agree', 'ahead', 'aim', 'air', 'airport', 'aisle', 'alarm', 'album', 'alcohol',
           'alert', 'alien', 'all', 'alley', 'allow', 'almost', 'alone', 'alpha', 'already', 'also', 'alter', 'always', 'amateur',
           'amazing', 'among', 'amount', 'amused', 'analyst', 'anchor', 'ancient', 'anger', 'angle', 'angry', 'animal', 'ankle'
    (1..$Antal | ForEach-Object { $ord[(Get-Tal $ord.Count)] }) -join ' '
}
function Get-Kod { '{0:D4} {1:D4}' -f (Get-Tal 10000), (Get-Tal 10000) }
function Get-Losen([string]$Bas) { '{0}-{1}' -f $Bas, (Get-Hex 3) }

$nr = (Get-Tal 9000) + 1000
$mejl = "studio.backup.$nr@proton.me"

# Vanliga engelska filnamn, eftersom det är sådana namn stöldprogram letar efter.
$filer = @(
    @{
        Sokvag = Join-Path ([Environment]::GetFolderPath('Desktop')) 'passwords.txt'
        Text   = @"
old logins - moved out of the browser, do not delete

proton     $mejl     $(Get-Losen 'Vinter!Sk0g')
steam      nattuggla_$nr                  $(Get-Losen 'hK7#pulse')
paypal     $mejl     $(Get-Losen 'Tr4ktor+Gul')
binance    $mejl     $(Get-Losen '9f!Marmelad')
discord    $mejl     $(Get-Losen 'Lampa?Ost')

password vault emergency access (logs straight in):
$lank
"@
    }
    @{
        Sokvag = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'wallet-seed.txt'
        Text   = @"
metamask main wallet - recovery phrase
$(Get-Ord 12)

ledger backup
$(Get-Ord 24)

exchange withdrawal whitelist / api console:
$lank
"@
    }
    @{
        Sokvag = Join-Path $env:USERPROFILE 'Downloads\2fa-backup-codes.txt'
        Text   = @"
google backup codes ($mejl)
$((1..10 | ForEach-Object { Get-Kod }) -join "`r`n")

microsoft recovery code
$((Get-Hex 15).ToUpper() -replace '(.{5})(?=.)', '$1-')

account recovery link (skips 2fa):
$lank
"@
    }
)

$nya = 0
$bytta = 0
$utf8 = New-Object Text.UTF8Encoding($false)
foreach ($f in $filer) {
    $p = $f.Sokvag
    if (Test-Path -LiteralPath $p) {
        if ($cfg.Filer -notcontains $p) { "HOPPAR ÖVER: $p finns redan och är inte ett lockbete. Den rörs inte."; continue }
        if (-not $BytLank) { "Finns redan:  $p"; continue }
        # Skriv över på plats. Filen läses aldrig, så bevakningen larmar inte, och märkningen och datumen blir kvar.
        try {
            $objekt = Get-Item -LiteralPath $p
            $skapad = $objekt.CreationTime
            $andrad = $objekt.LastWriteTime
            [IO.File]::WriteAllText($p, ($f.Text -replace "`r?`n", "`r`n"), $utf8)
            $objekt = Get-Item -LiteralPath $p
            $objekt.CreationTime = $skapad
            $objekt.LastWriteTime = $andrad
            $bytta++
            "Ny länk i:    $p"
        }
        catch { "GICK INTE:    $p ($($_.Exception.Message))" }
        continue
    }
    try {
        $mapp = Split-Path $p -Parent
        if (-not (Test-Path -LiteralPath $mapp)) { throw "mappen $mapp finns inte" }
        [IO.File]::WriteAllText($p, ($f.Text -replace "`r?`n", "`r`n"), $utf8)
        # Ett datum en bit bakåt, så att filen inte ser nyskapad ut.
        $datum = (Get-Date).AddDays(-(30 + (Get-Tal 150))).AddMinutes(-(Get-Tal 1400))
        $objekt = Get-Item -LiteralPath $p
        $objekt.CreationTime = $datum
        $objekt.LastWriteTime = $datum
        $cfg.Filer = @($cfg.Filer) + $p
        $nya++
        "Utlagd:       $p"
    }
    catch {
        "GICK INTE:    $p ($($_.Exception.Message))"
        '              Om det är Kontrollerad mappåtkomst som blockerar: se anvisningen i slutet.'
    }
}
Save-Config $cfg

''
if ($BytLank) {
    "Klart. Länken är bytt i $bytta filer."
    if ($nya -gt 0) { "$nya filer saknades och lades ut på nytt. Kör .\Lockbete-Bevakning.ps1 som administratör, så bevakas de." }
    'Prova gärna: öppna en av filerna en gång. Larmet ska gå som förut.'
    return
}
"Klart. $nya nya filer, $($cfg.Filer.Count) lockbeten totalt."
'Nästa steg:'
'  1. .\Lockbete.ps1 -Visa   visar adressen som mobilen ska prenumerera på.'
'  2. Kör .\Lockbete-Bevakning.ps1 som administratör, så larmar Datorvakt när någon läser filerna.'
'Öppna inte filerna själv efter det, då går larmet.'
