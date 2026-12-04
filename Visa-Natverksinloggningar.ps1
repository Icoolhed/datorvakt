#Requires -Version 5.1
# Visar inloggningar som kommit in över nätverket (typ 3) eller fjärrskrivbord (typ 10) de senaste 14 dagarna.
# Måste köras som administratör, eftersom säkerhetsloggen annars inte går att läsa.
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { 'Inte administratör: säkerhetsloggen går inte att läsa. Starta om som administratör.'; return }

$alla = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = (Get-Date).AddDays(-14) } -ErrorAction SilentlyContinue |
    Where-Object { $_.Properties[8].Value -in 3, 10 } |
    ForEach-Object {
        [pscustomobject]@{
            Tid   = $_.TimeCreated
            Typ   = $_.Properties[8].Value
            Konto = "$($_.Properties[6].Value)\$($_.Properties[5].Value)"
            Dator = $_.Properties[11].Value
            Fran  = $_.Properties[18].Value
        }
    }

"Nätverksinloggningar totalt de senaste 14 dagarna: $(@($alla).Count)"

# Inloggningar från den egna datorn och anonyma systemanrop är normalt brus.
$utifran = $alla | Where-Object {
    $_.Fran -notin '-', '', '::1', '127.0.0.1' -and $_.Fran -notlike 'fe80:*' -and $_.Konto -notlike '*ANONYMOUS LOGON'
}

''
if (@($utifran).Count -eq 0) {
    'Inga inloggningar från andra datorer.'
}
else {
    "Inloggningar från andra adresser: $(@($utifran).Count)"
    $utifran | Group-Object Fran, Konto | Sort-Object Count -Descending |
        Select-Object Count, @{ n = 'Från / konto'; e = { $_.Name } },
            @{ n = 'Första'; e = { ($_.Group.Tid | Measure-Object -Minimum).Minimum } },
            @{ n = 'Senaste'; e = { ($_.Group.Tid | Measure-Object -Maximum).Maximum } } |
        Format-Table -AutoSize
}
''
'Laptopen hade Tailscale-adressen 100.125.204.94. Markera och kopiera texten ovan om du vill att Claude tittar på den.'
