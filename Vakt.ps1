#Requires -Version 5.1
<#
Datorvakt: larmar när datorns säkerhetsläge ändras.

  .\Vakt.ps1              jämför nuläget mot utgångsläget och larmar vid ändringar
  .\Vakt.ps1 -Init        sparar nuläget som nytt utgångsläge utan att larma
  .\Vakt.ps1 -TestaLarm   visar en provnotis (och skickar en till mobilen om den är inställd)
  .\Vakt.ps1 -Livstecken  vanlig kontroll, och dessutom ett kort "larmet går" till mobilen
  .\Vakt.ps1 -Simulera    övning: låtsas att ett allvarligt intrång har skett och larmar som på riktigt.
                          Inget ändras på datorn och utgångsläget rörs inte. Allt märks med TEST.

Varje ändring larmar en gång och blir sedan en del av utgångsläget.
Kritiska fel (skydd avstängt) larmar vid varje körning tills de är åtgärdade.
Loggar: state\larm.log (händelser) och state\fel.log (sådant som inte gick att läsa av).
#>
[CmdletBinding()]
param(
    [switch]$Init,
    [switch]$TestaLarm,
    [switch]$Livstecken,
    [switch]$Simulera,
    # Används av uppgiften "Datorvakt lockbete", som startas när Windows loggat att en lockbetesfil lästs.
    [switch]$Lockbete,
    # Används av uppgiften "Datorvakt stöldvakt", som startas när ett annat program än webbläsaren
    # läst webbläsarens sparade inloggningar. Inställningarna ligger i state\stoldvakt.json.
    [switch]$Stold,
    [string]$LockFil,
    [string]$LockProgram
)

$ErrorActionPreference = 'Stop'
# Utan detta ritar Windows en förloppsrad i konsolfönstret. Försvinner fönstret mitt i en kontroll
# misslyckas då avläsningen av Defender, brandväggen med flera, fast inget är fel på dem.
$ProgressPreference = 'SilentlyContinue'
$StateDir    = Join-Path $PSScriptRoot 'state'
$BaslinjeFil = Join-Path $StateDir 'baslinje.json'
$LoggFil     = Join-Path $StateDir 'larm.log'
$FelFil      = Join-Path $StateDir 'fel.log'
$StatusFil   = Join-Path $StateDir 'status.json'
$HardadFil   = Join-Path $StateDir 'harda-fore.json'   # finns om Harda.ps1 har körts på den här datorn
$HandelseFil = Join-Path $StateDir 'handelser.json'    # hur långt fram i Windows händelselogg vakten har läst
$EgenTask    = 'Datorvakt'
New-Item -ItemType Directory -Force $StateDir | Out-Null

# Nycklar som aldrig tas bort ur utgångsläget (program som startas och stängs ska inte larma om och om igen).
$Klibbiga = @('port/')

# Lägen som ska larma vid varje körning så länge de är fel.
$Kritiska = [ordered]@{
    'defender/AntivirusEnabled'          = 'True'
    'defender/RealTimeProtectionEnabled' = 'True'
    'defender/IsTamperProtected'         = 'True'
    'brandvägg/Domain'                   = 'True'
    'brandvägg/Private'                  = 'True'
    'brandvägg/Public'                   = 'True'
    'uac/EnableLUA'                      = '1'
}
# Gäller bara på datorer där Harda.ps1 har körts, annars skulle de larma i ett.
$KritiskaEfterHardning = [ordered]@{
    'defender/EnableNetworkProtection' = '1'
    'skriptvärd/Avstängd'              = 'True'
}

# ---------- Namn som används i larm och logg ----------

$DefNamn = @{
    AntivirusEnabled             = 'Defender antivirus'
    RealTimeProtectionEnabled    = 'Defenders realtidsskydd'
    IsTamperProtected            = 'Defenders manipuleringsskydd'
    BehaviorMonitorEnabled       = 'Defenders beteendeövervakning'
    IoavProtectionEnabled        = 'Defenders genomsökning av nedladdade filer'
    EnableControlledFolderAccess = 'Kontrollerad mappåtkomst'
    PUAProtection                = 'Skyddet mot oönskade program'
    EnableNetworkProtection      = 'Defenders nätverksskydd'
    MAPSReporting                = 'Defenders molnskydd'
}
$NatNamn = @{ Domain = 'domännätverk'; Private = 'privata nätverk'; Public = 'offentliga nätverk' }
$UacNamn = @{
    EnableLUA                  = 'UAC (frågan om administratörsrätt)'
    ConsentPromptBehaviorAdmin = 'UAC-nivån för administratörer'
    PromptOnSecureDesktop      = 'UAC på säkert skrivbord'
}
# Samma regler som Harda.ps1 slår på.
$RegelNamn = @{
    '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Sårbara signerade drivrutiner'
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Stöld av inloggningar ur Windows'
    'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Dold autostart via WMI'
    'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Skript som startar nedladdade program'
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Program ur mejl och webbmejl'
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Osignerade program från USB'
    '33ddedf1-c6e0-47cb-833e-de6133960387' = 'Omstart till felsäkert läge'
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Office startar andra program'
    '3b576869-a4ec-4529-8536-b80a7769e899' = 'Office skapar programfiler'
    '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Office injicerar kod i andra program'
    '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Systemanrop från Office-makron'
    '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Outlook/Teams startar andra program'
    '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Adobe Reader startar andra program'
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Förvrängda skript'
    'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Utökat skydd mot utpressningsprogram'
    'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = 'Kopierade eller förfalskade systemverktyg'
}
# Vad varje bevakning heter när den läggs till eller inte går att läsa av.
$DelNamn = @{
    'defender/' = 'Defender'; 'skriptvärd/' = 'Windows Script Host'; 'brandvägg/' = 'brandväggen'; 'uac/' = 'UAC'
    'fjärrskrivbord/' = 'fjärrskrivbord'; 'admin/' = 'administratörer'; 'konto/' = 'användarkonton'
    'port/' = 'program som lyssnar på nätverket'; 'autostart/' = 'autostart'; 'schemalagt/' = 'schemalagda uppgifter'
    'tjänst/' = 'tjänster'; 'hosts/' = 'hosts-filen'; 'hot/' = 'Defender-fynd'; 'proxy/' = 'proxyinställningar'
    'dns/' = 'fasta DNS-servrar'; 'rotcert/' = 'rotcertifikat'; 'tillägg/' = 'webbläsartillägg'
    'tailscale/' = 'enheter i Tailscale-nätet'; 'brandregel/' = 'brandväggsregler för inkommande trafik'
}

function Get-PaAv($v) {
    switch ("$v") { 'True' { 'på' } 'False' { 'av' } '1' { 'på' } '0' { 'av' } '2' { 'bara loggning' } default { "$v" } }
}
function Get-UacVarde([string]$Namn, $v) {
    if ($Namn -eq 'ConsentPromptBehaviorAdmin') {
        switch ("$v") {
            '0' { 'godkänner allt utan att fråga' } '1' { 'kräver lösenord varje gång' } '2' { 'frågar varje gång' }
            '3' { 'kräver lösenord' } '4' { 'frågar' } '5' { 'frågar när ett program vill ändra datorn (standard)' } default { "$v" }
        }
    }
    else { Get-PaAv $v }
}
function Get-RegelLage($v) {
    switch ("$v") { '0' { 'av' } '1' { 'blockerar' } '2' { 'loggar bara' } '6' { 'varnar' } default { "$v" } }
}

# Sätter citattecken runt ett namn, så att det syns var namnet börjar och slutar i en mening.
function Q([string]$s) { '"' + $s + '"' }

# Säger om ett rotcertifikat finns i Microsofts lista över betrodda certifikat: 'ja', 'nej' eller 'okänt'.
# Windows hämtar sådana certifikat själv när en webbplats behöver dem, så de flesta nya är ofarliga.
# Listan hämtas från Windows Update med certutil och sparas i state\ms-rotlista.json i sju dagar.
$script:MsRotlista = $null
function Get-MsRotlista([switch]$Ny) {
    $fil = Join-Path $StateDir 'ms-rotlista.json'
    if (-not $Ny) {
        if ($script:MsRotlista) { return $script:MsRotlista }
        try {
            if (Test-Path $fil) {
                $o = Get-Content $fil -Raw -Encoding UTF8 | ConvertFrom-Json
                if (((Get-Date) - [datetime]$o.Hamtad).TotalDays -lt 7 -and @($o.Fingeravtryck).Count -gt 100) {
                    $script:MsRotlista = $o; return $o
                }
            }
        } catch { }
    }
    $sst = Join-Path $StateDir 'ms-rotlista.sst'
    try {
        & certutil.exe -generateSSTFromWU $sst 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $sst)) { throw "certutil gav kod $LASTEXITCODE" }
        $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
        $c.Import($sst)
        if ($c.Count -lt 100) { throw "listan innehöll bara $($c.Count) certifikat" }
        $o = [pscustomobject]@{ Hamtad = (Get-Date).ToString('s'); Fingeravtryck = @($c | ForEach-Object { $_.Thumbprint }) }
        $o | ConvertTo-Json | Set-Content -Path $fil -Encoding UTF8
        $script:MsRotlista = $o
        return $o
    } catch {
        Write-Fel "Microsofts lista över rotcertifikat gick inte att hämta: $($_.Exception.Message)"
        return $null
    } finally {
        Remove-Item $sst -Force -ErrorAction SilentlyContinue
    }
}
function Test-MsRot([string]$Fingeravtryck) {
    $l = Get-MsRotlista
    if (-not $l) { return 'okänt' }
    if (@($l.Fingeravtryck) -contains $Fingeravtryck) { return 'ja' }
    # Finns det inte i en sparad lista kan listan vara för gammal. Hämta en färsk innan svaret blir nej.
    if (((Get-Date) - [datetime]$l.Hamtad).TotalMinutes -gt 10) {
        $l = Get-MsRotlista -Ny
        if (-not $l) { return 'okänt' }
        if (@($l.Fingeravtryck) -contains $Fingeravtryck) { return 'ja' }
    }
    'nej'
}

# Plockar ut programmets namn ur en startrad och säger i ord var det ligger, utan att visa hela sökvägen.
function Get-StartProgram([string]$Rad) {
    $fil = ''; $butik = $false
    if ($Rad -match '^PackagedCWALauncher\.exe\s+\S+\s+"([^"]+)"') { $fil = $Matches[1]; $butik = $true }
    elseif ($Rad -match '^"([^"]+)"') { $fil = $Matches[1] }
    elseif ($Rad -match '^(.+?\.(exe|cmd|bat|com|scr|ps1|vbs|js|wsf))(\s|$)') { $fil = $Matches[1] }
    else { $fil = ($Rad -split '\s+')[0] }
    $fil = [Environment]::ExpandEnvironmentVariables($fil)
    $namn = ($fil -split '[\\/]')[-1]
    $visa = if ($namn) { Q $namn } else { 'ett okänt program' }
    if (-not $namn) { $namn = 'okänt program' }
    # Ett skriptprogram är bara ett verktyg. Det som spelar roll är vilken fil det kör och var den ligger.
    if ($namn -match '^(wscript|cscript|powershell|pwsh|cmd|mshta|rundll32|regsvr32|conhost)(\.exe)?$') {
        $rest = $Rad.Substring([Math]::Min($Rad.Length, $Rad.IndexOf($Matches[0]) + $Matches[0].Length))
        $mal = if ($rest -match '"([^"]*\\[^"]*)"') { $Matches[1] } elseif ($rest -match '(\S*\\\S+)') { $Matches[1] } else { '' }
        if ($mal) {
            $fil = [Environment]::ExpandEnvironmentVariables($mal)
            $visa = "$(Q (($fil -split '[\\/]')[-1])) via $(Q $namn)"
            $namn = "$(($fil -split '[\\/]')[-1]) via $namn"
        }
    }
    $plats =
        if ($butik -or $fil -like '*\WindowsApps\*') { 'app från Microsoft Store' }
        elseif ($fil -notmatch '[\\/]') { '' }
        elseif ($fil -match '\\(Temp|Tmp|Downloads|Hämtade filer)\\' -or $fil -like '*\Users\Public\*') { 'ligger i en tillfällig mapp, det är ovanligt' }
        elseif ($fil -like '*\DriverStore\*') { 'hör till en drivrutin' }
        elseif ($fil -like "$env:SystemRoot\*") { 'del av Windows' }
        elseif ($fil -like "$env:ProgramFiles\*" -or $fil -like "${env:ProgramFiles(x86)}\*") { 'installerat program' }
        elseif ($fil -like '*\Users\*' -or $fil -like '%*') { 'ligger i användarmappen' }
        else { 'ligger på en annan plats' }
    [pscustomobject]@{ Namn = $namn; Visa = $visa; Plats = $plats }
}

# Gör en ändring till en vanlig mening. Text = hela meningen (logg och notis på datorn),
# Kort = samma utan sökvägar och kommandon (skickas till mobilen).
function Format-Handelse([string]$Typ, [string]$K, $Gammalt, $Nytt) {
    $delar = $K.Split('/')
    $kat   = $delar[0]
    $namn  = ($delar | Select-Object -Skip 1) -join '/'
    $sist  = $delar[-1]
    $t = "$Typ`: $K"
    $d = $null
    $detalj = switch ($Typ) { 'Nytt' { "$Nytt" } 'Ändrat' { "$Nytt (tidigare: $Gammalt)" } default { "(tidigare: $Gammalt)" } }
    function Valj($n, $a, $b) { switch ($Typ) { 'Nytt' { $n } 'Ändrat' { $a } default { $b } } }

    switch ($kat) {
        'defender' {
            if ($namn -like 'regel/*') {
                $n = if ($RegelNamn.ContainsKey($sist)) { $RegelNamn[$sist] } else { $sist }
                $t = Valj "Defender-regeln $(Q $n) är nu: $(Get-RegelLage $Nytt)" `
                          "Defender-regeln $(Q $n) ändrades från $(Get-RegelLage $Gammalt) till $(Get-RegelLage $Nytt)" `
                          "Defender-regeln $(Q $n) togs bort (var: $(Get-RegelLage $Gammalt))"
            }
            elseif ($namn -like 'undantag/*') {
                $sak = switch ($delar[2]) { 'ExclusionPath' { 'en mapp eller fil' } 'ExclusionProcess' { 'ett program' } 'ExclusionExtension' { 'en filtyp' } default { 'något' } }
                $t = Valj "Nytt undantag i Defender: $sak genomsöks inte längre" 'Ett undantag i Defender ändrades' "Ett undantag i Defender togs bort: $sak genomsöks igen"
                $d = ($delar | Select-Object -Skip 3) -join '/'
            }
            elseif ($namn -eq 'SignaturerFärska') {
                $t = if ("$Nytt" -eq 'True') { 'Defenders virusdefinitioner är aktuella' }
                     elseif ($Typ -eq 'Borta') { 'Defenders virusdefinitioner rapporteras inte längre' }
                     else { 'Defenders virusdefinitioner är äldre än tre dagar' }
            }
            else {
                $n = if ($DefNamn.ContainsKey($namn)) { $DefNamn[$namn] } else { "Defender-inställningen $namn" }
                $t = Valj "$n är $(Get-PaAv $Nytt)" "$n ändrades från $(Get-PaAv $Gammalt) till $(Get-PaAv $Nytt)" "$n rapporteras inte längre"
            }
        }
        'brandvägg' {
            $n = if ($NatNamn.ContainsKey($namn)) { $NatNamn[$namn] } else { $namn }
            $t = Valj "Brandväggen för $n är $(Get-PaAv $Nytt)" "Brandväggen för $n ändrades från $(Get-PaAv $Gammalt) till $(Get-PaAv $Nytt)" "Brandväggen för $n rapporteras inte längre"
        }
        'uac' {
            $n = if ($UacNamn.ContainsKey($namn)) { $UacNamn[$namn] } else { "UAC-inställningen $namn" }
            $t = Valj "$n är inställd på: $(Get-UacVarde $namn $Nytt)" "$n ändrades från $(Q (Get-UacVarde $namn $Gammalt)) till $(Q (Get-UacVarde $namn $Nytt))" "$n rapporteras inte längre"
        }
        'fjärrskrivbord' {
            $t = if ($Typ -eq 'Borta') { 'Fjärrskrivbord rapporteras inte längre' }
                 elseif ("$Nytt" -eq 'True') { 'Fjärrskrivbord slogs på' }
                 elseif ($Typ -eq 'Ändrat') { 'Fjärrskrivbord slogs av' }
                 else { 'Fjärrskrivbord är av' }
        }
        'skriptvärd' {
            $t = if ($Typ -eq 'Borta') { 'Windows Script Host rapporteras inte längre' }
                 elseif ("$Nytt" -eq 'True') { 'Windows Script Host är avstängd (så ska det vara)' }
                 else { 'Windows Script Host är påslagen (kan köra .vbs- och .wsf-skript)' }
        }
        'admin' { $t = Valj "Nytt administratörskonto: $(Q $namn)" "Administratörskontot $(Q $namn) ändrades" "Kontot $(Q $namn) är inte längre administratör" }
        'konto' { $t = Valj "Nytt användarkonto: $(Q $namn) ($Nytt)" "Kontot $(Q $namn) ändrades från $Gammalt till $Nytt" "Kontot $(Q $namn) togs bort" }
        'port' {
            $p = if ($delar[1] -eq 'dynamisk') { '' } else { " (port $($delar[1]))" }
            $prog = if ($sist -match '^pid\d+$') { 'Ett program som redan har avslutats' } else { "Programmet $(Q $sist)" }
            $t = Valj "$prog tar nu emot anslutningar från nätverket$p" "$prog tar emot anslutningar från nätverket$p" "$prog tar inte längre emot anslutningar från nätverket$p"
        }
        'autostart' {
            $d = $detalj
            if ($delar[1] -in 'Startup', 'CommonStartup') {
                $t = Valj "Ny fil i autostartmappen: $(Q $sist)" "Filen $(Q $sist) i autostartmappen ändrades" "Filen $(Q $sist) finns inte längre i autostartmappen"
            }
            else {
                # Säg vilket program det gäller och var det ligger, i stället för namnet på posten i registret.
                $p = Get-StartProgram $(if ($Typ -eq 'Borta') { $Gammalt } else { $Nytt })
                $vad = if ($p.Plats) { "$($p.Visa) ($($p.Plats))" } else { $p.Visa }
                if ($sist -like 'Application Restart #*') {
                    $t = Valj "Windows öppnar $vad igen efter omstarten" "Windows öppnar $vad igen efter omstarten" "Windows har öppnat $($p.Visa) igen efter omstarten"
                }
                else {
                    $t = Valj "Nytt program startar automatiskt: $vad" "Autostarten $(Q $sist) pekar nu på $vad" "Programmet $($p.Visa) startar inte längre automatiskt"
                }
            }
        }
        'schemalagt' {
            # Visa uppgiftens namn utan användar-id och löpnummer, och säg vilket program den kör.
            $led = @($namn.TrimStart('\').Split('\') | Where-Object { $_ -and $_ -notmatch '^S-1-\d+(-\d+)+$' })
            $u = $led[-1] -replace '[-_ ]?\{?[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?', '' -replace '[-_ ]?S-1-\d+(-\d+)+$', ''
            if (-not $u) { $u = $led[-1] }
            $u = Q $u
            if ($led.Count -gt 1) { $u = "$u i mappen $(Q ($led[0..($led.Count - 2)] -join '\'))" }
            $rad = if ($Typ -eq 'Borta') { "$Gammalt" } else { "$Nytt" }
            $avNu = $rad.StartsWith('(avstängd)')
            $steg = @(($rad -replace '^\(avstängd\) ?', '') -split ' \| ' | Where-Object { $_ })
            $vad = if ($steg.Count -eq 0) { 'en inbyggd funktion i Windows' }
                   else {
                       $p = Get-StartProgram $steg[0]
                       $v = if ($p.Plats) { "$($p.Visa) ($($p.Plats))" } else { $p.Visa }
                       if ($steg.Count -gt 1) { "$v och $($steg.Count - 1) program till" } else { $v }
                   }
            $baraAvPa = $Typ -eq 'Ändrat' -and (("$Gammalt" -replace '^\(avstängd\) ?', '') -eq ("$Nytt" -replace '^\(avstängd\) ?', ''))
            $t = if ($Typ -eq 'Borta') { "Den schemalagda uppgiften $u togs bort" }
                 elseif ($baraAvPa) { if ($avNu) { "Den schemalagda uppgiften $u stängdes av" } else { "Den schemalagda uppgiften $u slogs på. Den kör $vad" } }
                 elseif ($Typ -eq 'Ändrat') { "Den schemalagda uppgiften $u kör nu $vad" }
                 elseif ($avNu) { "Ny schemalagd uppgift: $u. Den är avstängd men skulle köra $vad" }
                 else { "Ny schemalagd uppgift: $u. Den kör $vad" }
            $d = if ($steg.Count -eq 0) { $null } else { $detalj }
        }
        'tjänst' {
            $visn = Q $namn
            $tj = Get-Service -Name $namn -ErrorAction SilentlyContinue
            if ($tj -and $tj.DisplayName -and $tj.DisplayName -ne $namn) {
                $visn = if ($tj.DisplayName -like "*($namn)*") { Q $tj.DisplayName } else { "$(Q $tj.DisplayName) ($namn)" }
            }
            $p = Get-StartProgram $(if ($Typ -eq 'Borta') { "$Gammalt" } else { "$Nytt" })
            $vad = if ($p.Plats) { "$($p.Visa) ($($p.Plats))" } else { $p.Visa }
            $t = if ($Typ -eq 'Borta') { "Tjänsten $visn startar inte längre automatiskt" }
                 elseif ($Typ -eq 'Nytt') { "Ny tjänst som startar automatiskt: $visn. Den kör $vad" }
                 else {
                     $pg = Get-StartProgram "$Gammalt"
                     if ($pg.Namn -eq $p.Namn -and $pg.Plats -eq $p.Plats) { "Tjänsten $visn har fått en ny mapp, troligen en uppdatering. Den kör fortfarande $vad" }
                     else { "Tjänsten $visn kör nu ett annat program: $vad" }
                 }
            $d = $detalj
        }
        'hosts' { $t = Valj 'Hosts-filen bevakas' 'Hosts-filen har ändrats (den styr vilka adresser namn pekar på)' 'Hosts-filen kunde inte läsas' }
        'hot' {
            $t = Valj 'Defender hittade ett hot' 'Ett Defender-fynd ändrades' 'Ett äldre Defender-fynd har fallit ur historiken'
            $d = $detalj
        }
        'proxy' {
            if ($namn -eq 'Påslagen') {
                $t = if ($Typ -eq 'Borta') { 'Proxyinställningen rapporteras inte längre' }
                     elseif ("$Nytt" -eq 'True') { 'Webbproxy slogs på (trafiken kan ledas via en annan dator)' }
                     else { 'Webbproxy är av' }
            }
            else {
                $t = Valj 'En proxyadress har ställts in (trafiken kan ledas via en annan dator)' 'Proxyadressen ändrades' 'Proxyadressen togs bort'
                $d = $detalj
            }
        }
        'dns' {
            $t = Valj "Nätverkskortet $(Q $namn) använder nu en fast DNS-server: $Nytt (den avgör vart webbadresser leder)" "Nätverkskortet $(Q $namn) har bytt fast DNS-server till $Nytt (den avgör vart webbadresser leder)" "Den fasta DNS-servern på nätverkskortet $(Q $namn) togs bort"
            if ($Typ -ne 'Nytt') { $d = "(tidigare: $Gammalt)" }
        }
        'rotcert' {
            $amne = if ($Typ -eq 'Borta') { "$Gammalt" } else { "$Nytt" }
            $cn = if ($amne -match 'CN=("[^"]+"|[^,]+)') { $Matches[1].Trim('"') } elseif ($amne -match 'O=("[^"]+"|[^,]+)') { $Matches[1].Trim('"') } else { 'utan namn' }
            $cn = Q $cn
            $nyRot = switch ($(if ($Typ -eq 'Nytt') { Test-MsRot $sist } else { '' })) {
                'ja'    { "Nytt rotcertifikat från $cn. Det finns i Microsofts lista över betrodda certifikat, så Windows har troligen hämtat det själv" }
                'nej'   { "Nytt rotcertifikat från $cn som INTE finns i Microsofts lista över betrodda certifikat (kan användas för att läsa krypterad trafik)" }
                default { "Nytt rotcertifikat installerat, utfärdat av $cn (kan användas för att läsa krypterad trafik). Det gick inte att jämföra med Microsofts lista" }
            }
            $t = Valj $nyRot "Rotcertifikatet från $cn ändrades" "Rotcertifikatet från $cn togs bort"
            $d = if ($Typ -eq 'Nytt') { "$Nytt, fingeravtryck $sist" } else { $detalj }
        }
        'tillägg' {
            $v = if ($Typ -eq 'Borta') { $Gammalt } else { $Nytt }
            $t = Valj "Nytt webbläsartillägg i $($delar[1]): $(Q $v)" "Tillägget $(Q $v) i $($delar[1]) bytte namn (tidigare: $(Q $Gammalt))" "Tillägget $(Q $v) togs bort ur $($delar[1])"
        }
        'tailscale' {
            $t = Valj "Ny enhet i Tailscale-nätet: $(Q $namn)" "Enheten $(Q $namn) i Tailscale-nätet ändrades" "Enheten $(Q $namn) finns inte längre i Tailscale-nätet"
            $d = $detalj
        }
        'brandregel' {
            $kortnamn = if ($namn -like '*\*') { Split-Path $namn -Leaf } else { $namn -replace '^regel: ', '' }
            $kortnamn = Q $kortnamn
            $t = Valj "Ny brandväggsregel släpper in trafik till $kortnamn" "Brandväggsregeln för $kortnamn ändrades" "Brandväggsregeln för $kortnamn togs bort"
            if ($namn -like '*\*') { $d = if ($Typ -eq 'Borta') { "($namn)" } else { $namn } }
        }
        default { $d = $detalj }
    }
    $text = if (-not $d) { $t } elseif ("$d".StartsWith('(')) { "$t $d" } else { "$t`: $d" }
    [pscustomobject]@{ Kort = $t; Text = $text }
}

function Get-KritiskText([string]$K) {
    $namn = ($K.Split('/') | Select-Object -Skip 1) -join '/'
    switch ($K.Split('/')[0]) {
        'defender' {
            if ($namn -like 'regel/*') {
                $id = $K.Split('/')[-1]
                "KRITISKT: Defender-regeln $(Q $RegelNamn[$id]) är avstängd"
            }
            else { "KRITISKT: $($DefNamn[$namn]) är av" }
        }
        'brandvägg'  { "KRITISKT: brandväggen för $($NatNamn[$namn]) är av" }
        'uac'        { 'KRITISKT: UAC (frågan om administratörsrätt) är avstängt' }
        'skriptvärd' { 'KRITISKT: Windows Script Host är påslagen igen' }
        default      { "KRITISKT: $K" }
    }
}

# ---------- Insamling ----------
# Varje insamlare returnerar en hashtabell nyckel -> värde. Alla nycklar börjar med insamlarens prefix.
# Kastar en insamlare ett fel behålls det gamla läget för den delen (se körningen längre ner).

$Insamlare = [ordered]@{}

$Insamlare['defender/'] = {
    $h = @{}
    $s = Get-MpComputerStatus
    $p = Get-MpPreference
    foreach ($n in 'AntivirusEnabled', 'RealTimeProtectionEnabled', 'IsTamperProtected', 'BehaviorMonitorEnabled', 'IoavProtectionEnabled') {
        $h["defender/$n"] = "$($s.$n)"
    }
    foreach ($n in 'EnableControlledFolderAccess', 'PUAProtection', 'EnableNetworkProtection', 'MAPSReporting') {
        $h["defender/$n"] = "$($p.$n)"
    }
    $h['defender/SignaturerFärska'] = "$(((Get-Date) - $s.AntivirusSignatureLastUpdated).TotalDays -le 3)"
    foreach ($typ in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension') {
        foreach ($v in @($p.$typ)) {
            if ($v -and "$v" -notlike 'N/A*') { $h["defender/undantag/$typ/$v"] = 'finns' }
        }
    }
    $ids = @($p.AttackSurfaceReductionRules_Ids)
    $act = @($p.AttackSurfaceReductionRules_Actions)
    for ($i = 0; $i -lt $ids.Count; $i++) {
        if ($ids[$i]) { $h["defender/regel/$("$($ids[$i])".ToLower())"] = "$($act[$i])" }
    }
    $h
}

$Insamlare['skriptvärd/'] = {
    $v = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' -ErrorAction SilentlyContinue).Enabled
    @{ 'skriptvärd/Avstängd' = "$("$v" -eq '0')" }
}

$Insamlare['brandvägg/'] = {
    $h = @{}
    Get-NetFirewallProfile | ForEach-Object { $h["brandvägg/$($_.Name)"] = "$($_.Enabled)" }
    $h
}

$Insamlare['uac/'] = {
    $h = @{}
    $r = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    foreach ($n in 'EnableLUA', 'ConsentPromptBehaviorAdmin', 'PromptOnSecureDesktop') { $h["uac/$n"] = "$($r.$n)" }
    $h
}

$Insamlare['fjärrskrivbord/'] = {
    $r = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    @{ 'fjärrskrivbord/Påslaget' = "$($r.fDenyTSConnections -eq 0)" }
}

$Insamlare['admin/'] = {
    $h = @{}
    Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $h["admin/$($_.Name)"] = 'medlem' }
    $h
}

$Insamlare['konto/'] = {
    $h = @{}
    Get-LocalUser | ForEach-Object { $h["konto/$($_.Name)"] = $(if ($_.Enabled) { 'aktivt' } else { 'inaktivt' }) }
    $h
}

$Insamlare['port/'] = {
    $h = @{}
    $namn = @{}
    Get-NetTCPConnection -State Listen |
        Where-Object { $_.LocalAddress -notlike '127.*' -and $_.LocalAddress -ne '::1' } |
        ForEach-Object {
            $procId = $_.OwningProcess
            if (-not $namn.ContainsKey($procId)) {
                $pr = Get-Process -Id $procId -ErrorAction SilentlyContinue
                $namn[$procId] = $(if ($pr) { $pr.ProcessName } else { "pid$procId" })
            }
            # Portar i det dynamiska intervallet byts vid varje start, så där räknas bara programmet.
            if ($_.LocalPort -ge 49152) { $h["port/dynamisk/$($namn[$procId])"] = 'lyssnar' }
            else { $h["port/$($_.LocalPort)/$($namn[$procId])"] = 'lyssnar' }
        }
    $h
}

$StadareEfterUppdatering = @(
    '^"C:\\Program Files \(x86\)\\Microsoft\\Edge\\Application\\\d+(\.\d+){3}\\Installer\\setup\.exe" --msedge --channel=stable --delete-old-versions --system-level( --verbose-logging)? --on-logon$'
    '^C:\\WINDOWS\\system32\\cmd\.exe /q /c del /q "C:\\Program Files\\Microsoft OneDrive\\(StandaloneUpdater|Update)\\OneDriveSetup\.exe"$'
    '^C:\\WINDOWS\\system32\\cmd\.exe /q /c del /q "C:\\Users\\[^\\"]+\\AppData\\Local\\Microsoft\\OneDrive\\(StandaloneUpdater|Update)\\OneDriveSetup\.exe"$'
)

$Insamlare['autostart/'] = {
    $h = @{}
    $nycklar = @(
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    )
    foreach ($k in $nycklar) {
        if (-not (Test-Path $k)) { continue }
        $kort = $k -replace '^(HK..):\\SOFTWARE\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\', '$1-$2' -replace '\\', ''
        (Get-Item $k).GetValueNames() | Where-Object { $_ } | ForEach-Object {
            $v = "$((Get-Item $k).GetValue($_, $null, 'DoNotExpandEnvironmentNames'))"
            # Edge och OneDrive lägger en engångsstädare här efter varje uppdatering. Den hoppas över,
            # men bara när hela raden är exakt den väntade och pekar på programmens riktiga mappar.
            if ($kort -like '*RunOnce') {
                foreach ($m in $StadareEfterUppdatering) { if ($v -match $m) { return } }
            }
            $h["autostart/$kort/$_"] = $v
        }
    }
    foreach ($mapp in 'Startup', 'CommonStartup') {
        $sokvag = [Environment]::GetFolderPath($mapp)
        if ($sokvag -and (Test-Path $sokvag)) {
            Get-ChildItem $sokvag -File -Force | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
                $h["autostart/$mapp/$($_.Name)"] = "$($_.Length) byte, $($_.LastWriteTime.ToString('s'))"
            }
        }
    }
    $h
}

# Windows tips och förslag ("SoftLanding") skapar och tar bort egna uppgifter flera gånger per dag, med nya
# slumpnamn varje gång. De hoppas över, men bara när uppgiften kör en av Windows tre egna funktioner för just
# detta. En uppgift i samma mapp som startar ett program eller en annan funktion larmar som vanligt.
$SoftLandingFunktioner = @(
    '{AF28889E-B0FD-494C-9FB0-D3B058A96B34}'
    '{F47D8C53-0B74-4A66-959D-367710AB1F84}'
    '{F576B2F9-7850-4226-ADB0-E5993FED4F02}'
)

$Insamlare['schemalagt/'] = {
    $h = @{}
    Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.TaskName -notlike "$EgenTask*" } | ForEach-Object {
        if ($_.TaskPath -match '^\\SoftLanding\\S-1-5-21-[\d-]+\\$') {
            $atg = @($_.Actions)
            $okanda = @($atg | Where-Object { $_.Execute -or $SoftLandingFunktioner -notcontains "$($_.ClassId)".ToUpper() })
            if ($atg.Count -gt 0 -and $okanda.Count -eq 0) { return }
        }
        $gor = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | '
        if ($_.State -eq 'Disabled') { $gor = "(avstängd) $gor" }
        $h["schemalagt/$($_.TaskPath)$($_.TaskName)"] = $gor
    }
    $h
}

$Insamlare['tjänst/'] = {
    $h = @{}
    Get-CimInstance Win32_Service -Filter "StartMode='Auto'" |
        Where-Object { $_.PathName -and $_.PathName -notmatch '^"?[A-Za-z]:\\Windows\\' } |
        ForEach-Object {
            # Defender byter mapp vid varje plattformsuppdatering. Versionsnumret byts ut så att det inte larmar varje månad.
            $h["tjänst/$($_.Name)"] = $_.PathName -replace '\\Platform\\[\d.\-]+\\', '\Platform\*\'
        }
    $h
}

$Insamlare['hosts/'] = {
    $fil = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    # Tailscale skriver sina egna enheter i hosts-filen och ändrar dem när en enhet läggs till eller tas bort.
    # Den delen räknas inte här (enheterna bevakas under tailscale/), bara resten av filen.
    $text = [IO.File]::ReadAllText($fil)
    $text = [regex]::Replace($text, '(?s)# TailscaleHostsSectionStart.*?# TailscaleHostsSectionEnd\r?\n?', '')
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)))) -replace '-', ''
    @{ 'hosts/sha256' = $hash }
}

$Insamlare['hot/'] = {
    $h = @{}
    Get-MpThreatDetection | ForEach-Object {
        $vad = (@($_.Resources) -join ', ')
        if ($vad.Length -gt 200) { $vad = $vad.Substring(0, 200) + '...' }
        $h["hot/$($_.DetectionID)"] = "$($_.InitialDetectionTime.ToString('s')) $vad"
    }
    $h
}

$Insamlare['proxy/'] = {
    $h = @{}
    $r = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $h['proxy/Påslagen'] = "$($r.ProxyEnable -eq 1)"
    if ($r.ProxyServer)   { $h['proxy/Server'] = "$($r.ProxyServer)" }
    if ($r.AutoConfigURL) { $h['proxy/Autokonfiguration'] = "$($r.AutoConfigURL)" }
    $h
}

# Bara DNS-servrar som ställts in för hand räknas. De som nätverket delar ut byts med varje wifi.
$Insamlare['dns/'] = {
    $h = @{}
    $kort = @{}
    Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $kort["$($_.InterfaceGuid)".ToUpper()] = $_.Name }
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' | ForEach-Object {
        $ns = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).NameServer
        if ($ns) {
            $g = $_.PSChildName.ToUpper()
            $n = if ($kort.ContainsKey($g)) { $kort[$g] -replace '/', '-' } else { $g }
            $h["dns/$n"] = "$ns"
        }
    }
    $h
}

$Insamlare['rotcert/'] = {
    $h = @{}
    $dator = @{}
    Get-ChildItem Cert:\LocalMachine\Root | ForEach-Object {
        $dator[$_.Thumbprint] = $true
        $h["rotcert/dator/$($_.Thumbprint)"] = "$($_.Subject)"
    }
    # Användarens lista visar även datorns certifikat, så bara de som är unika för användaren tas med.
    Get-ChildItem Cert:\CurrentUser\Root | Where-Object { -not $dator.ContainsKey($_.Thumbprint) } | ForEach-Object {
        $h["rotcert/användare/$($_.Thumbprint)"] = "$($_.Subject)"
    }
    $h
}

$Insamlare['tillägg/'] = {
    $h = @{}
    $krom = [ordered]@{
        Chrome  = "$env:LOCALAPPDATA\Google\Chrome\User Data"
        Edge    = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
        Brave   = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"
        Vivaldi = "$env:LOCALAPPDATA\Vivaldi\User Data"
    }
    foreach ($b in $krom.Keys) {
        if (-not (Test-Path $krom[$b])) { continue }
        $profiler = Get-ChildItem $krom[$b] -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' }
        foreach ($pr in $profiler) {
            $ext = Join-Path $pr.FullName 'Extensions'
            if (-not (Test-Path $ext)) { continue }
            foreach ($mapp in (Get-ChildItem $ext -Directory -ErrorAction SilentlyContinue)) {
                $id = $mapp.Name
                if ($id -eq 'Temp') { continue }
                $nyckel = "tillägg/$b/$id"
                # Går namnet inte att läsa (filen skrivs just nu) behålls det gamla, så att det inte ser ut som en ändring.
                $namn = if ($bas.ContainsKey($nyckel)) { $bas[$nyckel] } else { $id }
                try {
                    $ver = Get-ChildItem $mapp.FullName -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
                    $m = Get-Content (Join-Path $ver.FullName 'manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
                    $n = "$($m.name)"
                    if ($n -match '^__MSG_(.+)__$') {
                        $msg = $Matches[1]
                        $sprak = if ($m.default_locale) { $m.default_locale } else { 'en' }
                        $ms = Get-Content (Join-Path $ver.FullName "_locales\$sprak\messages.json") -Raw -Encoding UTF8 | ConvertFrom-Json
                        $traff = $ms.PSObject.Properties | Where-Object { $_.Name -ieq $msg } | Select-Object -First 1
                        $n = if ($traff) { "$($traff.Value.message)" } else { '' }
                    }
                    if ($n) { $namn = $n }
                }
                catch { }
                $h[$nyckel] = $namn
            }
        }
    }
    $rav = [ordered]@{ Firefox = "$env:APPDATA\Mozilla\Firefox\Profiles"; Zen = "$env:APPDATA\zen\Profiles" }
    foreach ($b in $rav.Keys) {
        if (-not (Test-Path $rav[$b])) { continue }
        foreach ($pr in (Get-ChildItem $rav[$b] -Directory -ErrorAction SilentlyContinue)) {
            $fil = Join-Path $pr.FullName 'extensions.json'
            if (-not (Test-Path $fil)) { continue }
            $j = Get-Content $fil -Raw -Encoding UTF8 | ConvertFrom-Json
            # Firefox egna delar (t.ex. sidan Ny flik) uppdateras ibland in i profilen. De är dolda och har Mozillas
            # systemsignatur (signedState 3), som inget tillägg utifrån kan få, och räknas därför inte.
            $j.addons | Where-Object { $_.type -eq 'extension' -and $_.location -eq 'app-profile' -and -not ($_.hidden -and $_.signedState -eq 3) } | ForEach-Object {
                $n = "$($_.defaultLocale.name)"
                $h["tillägg/$b/$($_.id)"] = $(if ($n) { $n } else { "$($_.id)" })
            }
        }
    }
    $h
}

$Insamlare['tailscale/'] = {
    $exe = (Get-Command tailscale -ErrorAction SilentlyContinue).Source
    if (-not $exe) { $exe = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe' }
    if (-not (Test-Path $exe)) { return @{} }   # Tailscale finns inte på den här datorn
    # Startas i ett eget dolt fönster, så att avläsningen fungerar även om vaktens fönster har försvunnit.
    # Tailscale skriver UTF-8. Utan att det sägs här tolkas å/ä/ö fel, vilket ger falsklarm.
    $info = New-Object Diagnostics.ProcessStartInfo $exe, 'status --json'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($info)
    try {
        $lasning = $process.StandardOutput.ReadToEndAsync()
        if (-not $process.WaitForExit(20000)) { $process.Kill(); throw 'Tailscale svarade inte' }
        $ut = $lasning.Result
        if ($process.ExitCode -ne 0 -or -not $ut) { throw 'Tailscale svarade inte' }
    } finally { $process.Dispose() }
    $j = $ut | ConvertFrom-Json
    if ($j.BackendState -ne 'Running') { throw "Tailscale är inte igång ($($j.BackendState))" }
    $h = @{}
    if ($j.Peer) {
        foreach ($p in $j.Peer.PSObject.Properties) {
            $e = $p.Value
            $agare = ($j.User.PSObject.Properties | Where-Object { $_.Name -eq "$($e.UserID)" } | Select-Object -First 1).Value.LoginName
            # Namnet i Tailscale-nätet är unikt. Datornamnet är det inte (två telefoner kan heta "localhost").
            $unikt = "$($e.DNSName)".Split('.')[0]
            if (-not $unikt) { $unikt = "$($e.HostName)" }
            $h["tailscale/$($unikt -replace '/', '-')"] = "$($e.HostName), $($e.OS), $agare"
        }
    }
    $h
}

# Regler som släpper in trafik utifrån. Läses ur registret eftersom Get-NetFirewallRule tar för lång tid.
$Insamlare['brandregel/'] = {
    $h = @{}
    $nyckel = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
    foreach ($vn in $nyckel.GetValueNames()) {
        $d = @{}
        foreach ($x in "$($nyckel.GetValue($vn))".Split('|')) {
            $i = $x.IndexOf('=')
            if ($i -gt 0) { $d[$x.Substring(0, $i)] = $x.Substring($i + 1) }
        }
        if ($d['Action'] -ne 'Allow' -or $d['Active'] -ne 'TRUE' -or $d['Dir'] -ne 'In') { continue }
        # Regler för appar från Microsoft Store byter namn vid varje uppdatering och hoppas över.
        if ($d.ContainsKey('PFN') -or $d.ContainsKey('LUOwn') -or $d.ContainsKey('LUAuth')) { continue }
        if ($d['App']) {
            # Versionsnummer i sökvägen byts ut, så att en uppdatering av samma program inte larmar.
            $app = $d['App'].ToLower() -replace '\\app-[\d.]+\\', '\app-*\' -replace '\\version-[0-9a-f]+\\', '\version-*\' `
                -replace '_[\d.]+_(x64|x86|arm64|neutral)__', '_*_$1__' -replace '\\\d+(\.\d+){2,}\\', '\*\'
            $h["brandregel/$($app -replace '/', '-')"] = 'tillåten'
        }
        else { $h["brandregel/regel: $($d['Name'] -replace '/', '-')"] = 'tillåten' }
    }
    $h
}

# ---------- Hjälpfunktioner ----------

# En fil går inte att skriva till medan ett annat program läser den. Därför görs flera försök under ungefär en sekund.
# Returnerar $true om det gick. Kastar aldrig fel, så att en upptagen fil inte kan stoppa ett larm.
function Invoke-Skrivning([scriptblock]$Skrivning) {
    for ($forsokNr = 1; $forsokNr -le 10; $forsokNr++) {
        try { & $Skrivning | Out-Null; return $true }
        catch { if ($forsokNr -lt 10) { Start-Sleep -Milliseconds 100 } }
    }
    $false
}

function Write-Logg([string]$Rad) {
    $markning = if ($Simulera) { '[TEST] ' } else { '' }
    $helRad = "$(Get-Date -Format 'yyyy-MM-dd HH:mm')  $markning$Rad"
    if (-not (Invoke-Skrivning { Add-Content -Path $LoggFil -Value $helRad -Encoding UTF8 })) {
        Write-Fel "Raden kunde inte skrivas i larm.log: $markning$Rad"
    }
}

# Tekniska fel hamnar i en egen fil, så att larmloggen bara innehåller händelser.
function Write-Fel([string]$Rad) {
    $helRad = "$(Get-Date -Format 'yyyy-MM-dd HH:mm')  $Rad"
    [void](Invoke-Skrivning { Add-Content -Path $FelFil -Value $helRad -Encoding UTF8 })
}

function Read-Baslinje {
    $h = @{}
    if (Test-Path $BaslinjeFil) {
        $o = Get-Content $BaslinjeFil -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = "$($p.Value)" }
    }
    $h
}

function Save-Baslinje([hashtable]$H) {
    $o = [ordered]@{}
    foreach ($k in ($H.Keys | Sort-Object)) { $o[$k] = $H[$k] }
    # Skriv till tillfällig fil först så att en avbruten körning inte lämnar ett trasigt utgångsläge.
    $tmp = "$BaslinjeFil.tmp"
    $o | ConvertTo-Json -Depth 3 | Set-Content -Path $tmp -Encoding UTF8
    Move-Item -Path $tmp -Destination $BaslinjeFil -Force
}

# Håller reda på när larmet senast körde och hur många larm som gått i dag (används av livstecknet).
function Update-Status([int]$NyaLarm) {
    $idag = (Get-Date).ToString('yyyy-MM-dd')
    $antal = 0
    if (Test-Path $StatusFil) {
        try {
            $s = Get-Content $StatusFil -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($s.Datum -eq $idag) { $antal = [int]$s.Larm }
        }
        catch { }
    }
    $antal += $NyaLarm
    $statusJson = @{ Datum = $idag; Larm = $antal; SenasteKontroll = (Get-Date).ToString('s') } | ConvertTo-Json
    if (-not (Invoke-Skrivning { Set-Content -Path $StatusFil -Value $statusJson -Encoding UTF8 })) { Write-Fel 'status.json kunde inte skrivas, filen var upptagen' }
    $antal
}

# Ändringar som gjorts och ställts tillbaka mellan två körningar syns inte när läget jämförs.
# De står kvar i Defenders händelselogg, så den läses från förra körningen och framåt.
# Bara sådant som redan är återställt tas med här. Det som fortfarande är ändrat larmar jämförelsen om.
function Get-Flyktiga([hashtable]$Bas, [hashtable]$Nu) {
    $ut = New-Object System.Collections.Generic.List[string]
    $fran = (Get-Date).AddMinutes(-20)
    try {
        if (Test-Path $HandelseFil) { $fran = [datetime]((Get-Content $HandelseFil -Raw -Encoding UTF8 | ConvertFrom-Json).Till) }
    } catch { }
    if (((Get-Date) - $fran).TotalDays -gt 7) { $fran = (Get-Date).AddDays(-7) }
    try {
        $h = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5001, 5007, 5010, 5012, 5013; StartTime = $fran } -ErrorAction SilentlyContinue |
            Sort-Object TimeCreated)
    }
    catch {
        Write-Fel "Defenders händelselogg gick inte att läsa: $($_.Exception.Message)"
        return $ut
    }
    $kl = { param($t) if ($t.Date -eq (Get-Date).Date) { $t.ToString('HH:mm') } else { $t.ToString('yyyy-MM-dd HH:mm') } }
    $paHelaTiden = { param($k) $Bas[$k] -eq 'True' -and $Nu[$k] -eq 'True' }

    $e = @($h | Where-Object { $_.Id -eq 5001 })
    if ($e.Count -gt 0 -and (& $paHelaTiden 'defender/RealTimeProtectionEnabled')) {
        $ut.Add("Defenders realtidsskydd stängdes av kl $(& $kl $e[0].TimeCreated) och slogs på igen innan vakten hann se det")
    }
    $e = @($h | Where-Object { $_.Id -in 5010, 5012 })
    if ($e.Count -gt 0 -and (& $paHelaTiden 'defender/AntivirusEnabled')) {
        $ut.Add("Defenders genomsökning stängdes av kl $(& $kl $e[0].TimeCreated) och slogs på igen innan vakten hann se det")
    }
    $e = @($h | Where-Object { $_.Id -eq 5013 })
    if ($e.Count -gt 0) {
        $ut.Add("Något försökte ändra Defenders inställningar kl $(& $kl $e[0].TimeCreated) men stoppades av manipulationsskyddet$(if ($e.Count -gt 1) { " ($($e.Count) försök)" })")
    }
    $typer = @{ Paths = 'ExclusionPath'; Processes = 'ExclusionProcess'; Extensions = 'ExclusionExtension' }
    $sedda = @{}
    foreach ($x in @($h | Where-Object { $_.Id -eq 5007 })) {
        # Det nya värdet ser ut som: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\mapp = 0x0
        $nytt = if ($x.Properties.Count -ge 4) { "$($x.Properties[3].Value)" } else { '' }
        if ($nytt -notmatch '\\Exclusions\\(Paths|Processes|Extensions)\\(.+?)\s*=\s*0x[0-9a-fA-F]+\s*$') { continue }
        $k = "defender/undantag/$($typer[$Matches[1]])/$($Matches[2])"
        if ($Nu.ContainsKey($k) -or $Bas.ContainsKey($k) -or $sedda.ContainsKey($k)) { continue }
        $sedda[$k] = $true
        $ut.Add("Ett undantag lades till i Defender kl $(& $kl $x.TimeCreated) och togs bort igen: $(Q $Matches[2])")
    }
    , $ut
}

# Schemaläggaren tar inte alltid igen en genomsökning som missats för att datorn var avstängd.
# Vakten går var 15:e minut, så den startar sökningen själv när den senaste är för gammal.
# Ett försök per sökning var sjätte timme, så att en sökning som inte går att köra inte startas om i ett.
function Start-MissadSokning {
    try {
        $s = Get-MpComputerStatus
        $fil = Join-Path $StateDir 'sokning-forsok.json'
        $forsok = @{}
        if (Test-Path $fil) {
            try {
                $o = Get-Content $fil -Raw -Encoding UTF8 | ConvertFrom-Json
                foreach ($p in $o.PSObject.Properties) { $forsok[$p.Name] = "$($p.Value)" }
            } catch { }
        }
        foreach ($x in @(@{ Namn = 'fullsökning'; Alder = $s.FullScanAge; Max = 7 }, @{ Namn = 'snabbsökning'; Alder = $s.QuickScanAge; Max = 1 })) {
            if ([double]$x.Alder -le $x.Max) { continue }
            $t = Get-ScheduledTask -TaskName "$EgenTask $($x.Namn)" -ErrorAction SilentlyContinue
            if (-not $t) { continue }
            if ("$($t.State)" -ne 'Ready') { break }   # en sökning pågår redan eller uppgiften är avstängd
            if ($forsok.ContainsKey($x.Namn) -and ((Get-Date) - [datetime]$forsok[$x.Namn]).TotalHours -lt 6) { continue }
            Start-ScheduledTask -TaskName "$EgenTask $($x.Namn)"
            $forsok[$x.Namn] = (Get-Date).ToString('s')
            $forsok | ConvertTo-Json | Set-Content -Path $fil -Encoding UTF8
            $dagar = if ([double]$x.Alder -gt 10000) { 'aldrig körts' } else { "inte körts på $($x.Alder) dagar" }
            Write-Logg "Defenders $($x.Namn) hade $dagar och startades av vakten"
            break   # en sökning i taget
        }
    }
    catch { Write-Fel "Kunde inte kontrollera Defenders genomsökningar: $($_.Exception.Message)" }
}

function Show-Larm([string]$Titel, [string[]]$Rader) {
    [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    $esc = { param($s) [System.Security.SecurityElement]::Escape($s) }
    $visa = @($Rader | Select-Object -First 4)
    if ($Rader.Count -gt 4) { $visa += "+ $($Rader.Count - 4) till, se loggen" }
    $text = ($visa | ForEach-Object { "<text>$(& $esc $_)</text>" }) -join ''
    $logg = & $esc ([System.Uri]$LoggFil).AbsoluteUri
    $xml = "<toast scenario='reminder' activationType='protocol' launch='$logg'><visual><binding template='ToastGeneric'>" +
           "<text>$(& $esc $Titel)</text>$text</binding></visual>" +
           "<actions><action content='Visa logg' activationType='protocol' arguments='$logg'/><action content='Stäng' activationType='system' arguments='dismiss'/></actions></toast>"
    $doc = New-Object Windows.Data.Xml.Dom.XmlDocument
    $doc.LoadXml($xml)
    $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show(
        [Windows.UI.Notifications.ToastNotification]::new($doc))
}

# Skickar till mobilen om state\mobil.json finns, till exempel { "Url": "https://ntfy.sh/<ämne>" }.
# Bara vad som ändrats skickas, inte värdena (sökvägar och kommandon stannar på datorn).
# Returnerar $true om meddelandet gick iväg.
function Send-Mobil([string[]]$Rader, [string]$Prioritet = 'high', [string]$Tagg = 'rotating_light') {
    $fil = Join-Path $StateDir 'mobil.json'
    if (-not (Test-Path $fil)) { return $false }
    try {
        $cfg = Get-Content $fil -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $cfg.Url) { return $false }
        $visa = @($Rader | Select-Object -First 8)
        if ($Rader.Count -gt 8) { $visa += "+ $($Rader.Count - 8) till" }
        # Kopierar man meddelandet i appen följer rubriken inte med. Därför står dator och tid även i texten.
        $visa += "Dator: $env:COMPUTERNAME, $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $kropp = [Text.Encoding]::UTF8.GetBytes(($visa -join "`n"))
        Invoke-RestMethod -Uri $cfg.Url -Method Post -Body $kropp -ContentType 'text/plain; charset=utf-8' `
            -Headers @{ Title = "Datorvakt $env:COMPUTERNAME"; Priority = $Prioritet; Tags = $Tagg } -TimeoutSec 15 | Out-Null
        return $true
    }
    catch {
        Write-Fel "Mobilnotisen kunde inte skickas: $($_.Exception.Message)"
        return $false
    }
}

# ---------- Körning ----------

if ($Lockbete -or $Stold) {
    # Stöldvakten: ta reda på vad det är för fil, och släpp igenom de program som får läsa den.
    $vad = ''
    $tillatna = @()
    if ($Stold) {
        $stoldFil = Join-Path $StateDir 'stoldvakt.json'
        if (Test-Path $stoldFil) {
            try {
                $sc = Get-Content $stoldFil -Raw -Encoding UTF8 | ConvertFrom-Json
                $tillatna = @($sc.Tillatna | Where-Object { $_ })
                foreach ($f in @($sc.Filer)) { if ($f.Sokvag -and $LockFil -eq $f.Sokvag) { $vad = "$($f.Vad)" } }
                foreach ($m in @($sc.Mappar)) {
                    if ($m.Sokvag -and $LockFil.StartsWith("$($m.Sokvag)\", [StringComparison]::OrdinalIgnoreCase)) { $vad = "$($m.Vad)" }
                }
            }
            catch { Write-Fel "Stöldvaktens inställningar gick inte att läsa: $($_.Exception.Message)" }
        }
        if (-not $vad) {
            # Händelsen gällde en fil som stöldvakten inte bevakar.
            if (-not $Simulera) { return }
            $vad = 'sparade inloggningar i webbläsaren'
        }
        foreach ($m in $tillatna) { if ($LockProgram -like $m) { return } }
    }

    # Program som läser alla filer som en del av sitt vanliga arbete. Hela sökvägen jämförs,
    # så att ett annat program inte slipper undan genom att heta likadant.
    $tysta = @(
        "$env:SystemRoot\explorer.exe"
        "$env:SystemRoot\System32\SearchProtocolHost.exe"
        "$env:SystemRoot\System32\SearchIndexer.exe"
        "$env:SystemRoot\System32\SearchFilterHost.exe"
        "$env:ProgramFiles\Windows Defender\MsMpEng.exe"
        "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MsMpEng.exe"
        "$env:ProgramFiles\Microsoft OneDrive\OneDrive.exe"
        "$env:ProgramFiles\Microsoft OneDrive\*\FileCoAuth.exe"
        "$env:LOCALAPPDATA\Microsoft\OneDrive\OneDrive.exe"
    )
    foreach ($m in $tysta) { if ($LockProgram -like $m) { return } }

    # Ett program som läser en fil ger flera händelser i rad. Samma fil och program larmar högst var tionde minut.
    $senastFil = Join-Path $StateDir 'lockbete-senast.json'
    $senast = @{}
    if (Test-Path $senastFil) {
        try {
            $o = Get-Content $senastFil -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($p in $o.PSObject.Properties) { $senast[$p.Name] = "$($p.Value)" }
        }
        catch { }
    }
    $nyckel = "$LockProgram|$LockFil".ToLower()
    if (-not $Simulera -and $senast.ContainsKey($nyckel) -and ((Get-Date) - [datetime]$senast[$nyckel]).TotalMinutes -lt 10) { return }
    $senast[$nyckel] = (Get-Date).ToString('s')
    # Gamla poster rensas, så att filen inte växer.
    foreach ($k in @($senast.Keys)) { if (((Get-Date) - [datetime]$senast[$k]).TotalDays -gt 1) { $senast.Remove($k) } }
    $senastJson = $senast | ConvertTo-Json
    if (-not (Invoke-Skrivning { Set-Content -Path $senastFil -Value $senastJson -Encoding UTF8 })) { Write-Fel 'lockbete-senast.json kunde inte skrivas, filen var upptagen' }

    $filnamn  = if ($LockFil) { Split-Path $LockFil -Leaf } else { 'okänd fil' }
    $progNamn = if ($LockProgram) { Split-Path $LockProgram -Leaf } else { 'okänt program' }
    $test = if ($Simulera) { @('TEST, inget har hänt på riktigt.') } else { @() }
    if ($Stold) {
        $rad = "STÖLDVARNING: programmet $progNamn läste $vad"
        Write-Logg "$rad ($LockProgram läste $LockFil)"
        $titel = if ($Simulera) { 'Datorvakt TEST: stöldvarning' } else { 'Datorvakt: stöldvarning' }
        Show-Larm $titel ($test + @($rad, 'Bara webbläsaren själv ska läsa den filen. Känner du inte igen programmet kan det vara ett stöldprogram.'))
        [void](Send-Mobil ($test + @($rad, 'Känner du inte igen programmet: koppla bort datorn från nätet och logga ut alla enheter i kontona från mobilen.')) 'urgent' 'rotating_light')
        if (-not $Simulera) { [void](Update-Status 1) }
        return
    }
    $rad = "LOCKBETE: filen $filnamn lästes av programmet $progNamn"
    # Kända falsklarm på just den här datorn står i state\lockbete-kanda.json: { "Kanda": [ { "Program": "...", "Fil": "..." } ] }.
    # Hela sökvägen till både program och fil måste stämma. De loggas men ger ingen notis.
    # Går filen inte att läsa larmar allt som vanligt.
    $kandaFil = Join-Path $StateDir 'lockbete-kanda.json'
    if (Test-Path $kandaFil) {
        try {
            $kanda = @((Get-Content $kandaFil -Raw -Encoding UTF8 | ConvertFrom-Json).Kanda)
            foreach ($x in $kanda) {
                if ($x.Program -and $x.Fil -and $LockProgram -eq $x.Program -and $LockFil -eq $x.Fil) {
                    Write-Logg "$rad, känt och utan notis ($LockProgram läste $LockFil)"
                    return
                }
            }
        }
        catch { Write-Fel "Listan över kända falsklarm gick inte att läsa: $($_.Exception.Message)" }
    }
    Write-Logg "$rad ($LockProgram läste $LockFil)"
    $titel = if ($Simulera) { 'Datorvakt TEST: lockbetet rördes' } else { 'Datorvakt: lockbetet rördes' }
    Show-Larm $titel ($test + @($rad, 'Öppnade du inte filen själv kan någon vara inne på datorn.'))
    [void](Send-Mobil ($test + @($rad, 'Var det inte du: koppla bort datorn från nätet och byt lösenord från en annan enhet.')) 'urgent' 'rotating_light')
    if (-not $Simulera) { [void](Update-Status 1) }
    return
}

if ($TestaLarm) {
    Show-Larm 'Datorvakt: provlarm' @('Så här ser ett larm ut.', 'Klicka för att öppna loggen.')
    $mobil = Send-Mobil @('Provlarm: så här ser ett larm ut.')
    Write-Logg "Provlarm skickat$(if ($mobil) { ' (även till mobilen)' })"
    "Provlarm skickat. Mobilen: $(if ($mobil) { 'skickat' } else { 'inte skickat (inte inställd eller fel, se state\fel.log)' })"
    return
}

$korStart = Get-Date
$bas = Read-Baslinje
$forsta = ($bas.Count -eq 0)
$nu = @{}
$nyaDelar = @{}   # bevakningar som inte fanns i utgångsläget: tas in tyst första gången
foreach ($prefix in $Insamlare.Keys) {
    $fanns = [bool]($bas.Keys | Where-Object { $_.StartsWith($prefix) } | Select-Object -First 1)
    try {
        $del = & $Insamlare[$prefix]
        foreach ($k in $del.Keys) { $nu[$k] = "$($del[$k])" }
        if (-not $fanns -and -not $forsta -and $del.Count -gt 0) { $nyaDelar[$prefix] = $del.Count }
    }
    catch {
        # Kan en del inte läsas behålls det gamla läget för den delen, så att felet inte ger falsklarm.
        Write-Fel "Kunde inte läsa av $($DelNamn[$prefix]): $($_.Exception.Message)"
        foreach ($k in $bas.Keys) { if ($k.StartsWith($prefix)) { $nu[$k] = $bas[$k] } }
    }
}

if ($Simulera) {
    # Övning: lägg påhittade ändringar ovanpå det riktiga nuläget. De liknar intrånget på laptopen 2026-12-04.
    $falsk = Join-Path $env:LOCALAPPDATA 'Samsung\SSD Health Monitor'
    $nu['defender/RealTimeProtectionEnabled'] = 'False'
    $nu["defender/undantag/ExclusionPath/$falsk"] = 'finns'
    $nu['skriptvärd/Avstängd'] = 'False'
    $nu['autostart/HKCU-Run/SSD Health Monitor'] = "wscript.exe `"$falsk\FinancialReporting.wsf`""
    $nu['schemalagt/\Samsung SSD Health Check'] = "wscript.exe `"$falsk\FinancialReporting.wsf`""
    $nu["admin/$env:COMPUTERNAME\support"] = 'medlem'
    $nu['konto/support'] = 'aktivt'
    $nu['port/4444/wscript'] = 'lyssnar'
    $nu['hot/{TEST}'] = "$((Get-Date).ToString('s')) file:_$falsk\FinancialReporting.wsf"
    $nu['proxy/Påslagen'] = 'True'
    $nu['proxy/Server'] = '185.0.2.10:8080'
    $nu['rotcert/användare/0000000000000000000000000000000000000000'] = 'CN=Samsung Trust Services'
    $nu['tillägg/Chrome/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'] = 'SSD Health Helper'
    $nyaDelar = @{}
    $Init = $false
}

if ($Init -or $forsta) {
    Save-Baslinje $nu
    @{ Till = $korStart.ToString('s') } | ConvertTo-Json | Set-Content -Path $HandelseFil -Encoding UTF8
    Write-Logg "Utgångsläge sparat ($($nu.Count) punkter bevakas)"
    [void](Update-Status 0)
    "Utgångsläge sparat: $($nu.Count) punkter."
    return
}

foreach ($prefix in $nyaDelar.Keys) {
    Write-Logg "Ny bevakning: $($DelNamn[$prefix]) ($($nyaDelar[$prefix]) punkter). Det som redan finns räknas som utgångsläge."
}

$larm = New-Object System.Collections.Generic.List[string]
$kort = New-Object System.Collections.Generic.List[string]   # samma larm utan detaljer, för mobilen
$andrade = @{}

foreach ($k in ($nu.Keys | Sort-Object)) {
    if (-not $bas.ContainsKey($k)) {
        if ($nyaDelar.Keys | Where-Object { $k.StartsWith($_) }) { continue }
        $h = Format-Handelse 'Nytt' $k $null $nu[$k]
    }
    elseif ($bas[$k] -ne $nu[$k]) { $h = Format-Handelse 'Ändrat' $k $bas[$k] $nu[$k] }
    else { continue }
    $andrade[$k] = $true
    $larm.Add($h.Text)
    $kort.Add($h.Kort)
    Write-Logg $h.Text
}

foreach ($k in @($bas.Keys)) {
    if ($nu.ContainsKey($k)) { continue }
    if ($Klibbiga | Where-Object { $k.StartsWith($_) }) { $nu[$k] = $bas[$k] }
    else { Write-Logg (Format-Handelse 'Borta' $k $bas[$k] $null).Text }   # loggas men larmar inte
}

if (-not $Simulera) {
    foreach ($rad in (Get-Flyktiga $bas $nu)) {
        $larm.Add($rad)
        $kort.Add($rad)
        Write-Logg $rad
    }
}

# Kritiska lägen: larmar vid varje körning tills de är åtgärdade.
$kritiskaNu = New-Object System.Collections.Generic.List[string]
foreach ($k in $Kritiska.Keys) {
    if ($nu.ContainsKey($k) -and $nu[$k] -ne $Kritiska[$k]) { $kritiskaNu.Add($k) }
}
if (Test-Path $HardadFil) {
    foreach ($k in $KritiskaEfterHardning.Keys) {
        if ($nu.ContainsKey($k) -and $nu[$k] -ne $KritiskaEfterHardning[$k]) { $kritiskaNu.Add($k) }
    }
    foreach ($id in $RegelNamn.Keys) {
        $k = "defender/regel/$id"
        if (-not $nu.ContainsKey($k) -or $nu[$k] -eq '0') { $kritiskaNu.Add($k) }
    }
}
$kritiskaNu.Reverse()
foreach ($k in $kritiskaNu) {
    $rad = Get-KritiskText $k
    # Ändringen är redan loggad första gången; därefter loggas påminnelsen vid varje körning.
    if (-not $andrade.ContainsKey($k)) { Write-Logg $rad }
    $larm.Insert(0, $rad)
    $kort.Insert(0, $rad)
}

if ($Simulera) {
    # Övningen sparar inget, så nästa riktiga körning jämför mot det riktiga utgångsläget.
    Show-Larm "Datorvakt TEST: $($larm.Count) ändringar" $larm.ToArray()
    [void](Send-Mobil (@('TEST, inget har hänt på riktigt.') + $kort.ToArray()))
    Write-Logg 'Övningen är slut. Inget av ovanstående har hänt på riktigt.'
    $larm
    return
}

# Går utgångsläget inte att spara visas larmet ändå. Samma ändring larmar då igen vid nästa körning.
if (-not (Invoke-Skrivning { Save-Baslinje $nu })) { Write-Fel 'Utgångsläget kunde inte sparas. Samma ändringar larmar igen nästa gång' }
$handelseJson = @{ Till = $korStart.ToString('s') } | ConvertTo-Json
if (-not (Invoke-Skrivning { Set-Content -Path $HandelseFil -Value $handelseJson -Encoding UTF8 })) { Write-Fel 'handelser.json kunde inte skrivas, filen var upptagen' }
$idag =Update-Status $larm.Count
Start-MissadSokning

if ($larm.Count -gt 0) {
    Show-Larm "Datorvakt: $($larm.Count) ändring$(if ($larm.Count -ne 1) { 'ar' })" $larm.ToArray()
    [void](Send-Mobil $kort.ToArray())
    $larm
}
else {
    'Inga ändringar.'
}

if ($Livstecken) {
    # Dagligt livstecken: uteblir det en dag datorn varit på har larmet slutat gå.
    $rad = "Larmet går. $($nu.Count) punkter bevakas. Larm i dag: $idag."
    [void](Send-Mobil @($rad) 'low' 'white_check_mark')
}
