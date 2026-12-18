# Datorvakt

> **In English:** Datorvakt ("computer guard") is an alarm for Windows, written in PowerShell. Every 15 minutes it
> compares the machine's security state (Defender, firewall, UAC, accounts, listening ports, autostart, scheduled
> tasks, services, hosts file, DNS, root certificates, browser extensions and more) with a saved baseline and sends
> a push notification through [ntfy](https://ntfy.sh) when something changes. It also sets out decoy password files
> and alarms when a program other than the browser reads the browser's cookies or saved passwords. The scripts,
> their output and the rest of this README are in Swedish.

Ett larm för Windows som säger till på datorn och i mobilen när datorns säkerhetsläge ändras.
Skrivet i PowerShell, kräver inget annat än Windows och appen ntfy i mobilen.

## Vad det gör

- **Vakten** (`Vakt.ps1`) kontrollerar var 15:e minut: Defender, brandvägg, UAC, fjärrskrivbord, konton och
  administratörer, lyssnande portar, autostart, schemalagda uppgifter, tjänster, hosts-filen, proxy, DNS,
  rotcertifikat, webbläsartillägg, Tailscale-enheter och inkommande brandväggsregler. Varje ändring larmar en gång.
  Vakten startas också direkt när Windows loggar en ändring i Defender eller brandväggen eller en ny tjänst.
  Den läser dessutom Defenders händelselogg, så att ett skydd som stängts av och slagits på igen mellan två
  körningar ändå larmar.
- **Livstecken** varje dag 20:00, så att det märks om larmet slutat gå.
- **Lockbete** (`Lockbete.ps1`): falska lösenordsfiler. Larmar direkt när någon läser dem.
- **Stöldvakt** (`Stoldvakt.ps1`): larmar när ett annat program än webbläsaren läser webbläsarens kakor och
  sparade lösenord, eller Discords inloggning.
- **Härdning** (`Harda.ps1`): stänger av Windows Script Host och slår på Defenders skyddsregler.

## Installera på en ny eller ominstallerad dator

1. Hämta hit koden (kräver Git):

   ```powershell
   git clone https://github.com/Icoolhed/datorvakt C:\datorvakt
   ```

2. Ställ in mobilen. Har mobilen redan en prenumeration som heter `datorvakt-...` i ntfy-appen, använd samma adress,
   så hamnar alla datorer i samma lista:

   ```powershell
   C:\datorvakt\Mobil.ps1 -Adress 'https://ntfy.sh/datorvakt-...'
   ```

   Utan `-Adress` skapas en ny adress som du lägger in i appen.

3. Dubbelklicka på `Kom-igang.cmd`. Den härdar datorn (frågar efter administratör), schemalägger vakten,
   sparar utgångsläget och skickar ett provlarm.

4. Lägg ut lockbetet (vanlig PowerShell):

   ```powershell
   powershell -ExecutionPolicy RemoteSigned -File C:\datorvakt\Lockbete.ps1
   ```

   På en dator där Windows inte tillåter skript måste alla kommandon i tabellen nedan köras på samma sätt,
   med `powershell -ExecutionPolicy RemoteSigned -File` framför.

5. Slå på bevakningen av lockbetet och stöldvakten. Öppna PowerShell **som administratör** och kör:

   ```powershell
   powershell -ExecutionPolicy RemoteSigned -File C:\datorvakt\Lockbete-Bevakning.ps1
   ```

   ```powershell
   powershell -ExecutionPolicy RemoteSigned -File C:\datorvakt\Stoldvakt.ps1
   ```

6. Prova: öppna `passwords.txt` på skrivbordet. Larmet ska komma inom några sekunder.

## Bra att kunna

| Kommando | Vad det gör |
| --- | --- |
| `.\Vakt.ps1 -TestaLarm` | Skickar ett provlarm |
| `.\Vakt.ps1 -Simulera` | Övning: larmar som vid ett intrång, märkt TEST |
| `.\Vakt.ps1 -Init` | Sparar nuläget som nytt utgångsläge |
| `.\Lockbete.ps1 -Visa` | Visar var lockbetena ligger |
| `.\Lockbete.ps1 -BytLank 'länk'` | Byter länken i lockbetena, t.ex. till en från canarytokens.org |
| `.\Stoldvakt.ps1 -Visa` | Visar vad stöldvakten bevakar |
| `.\Stoldvakt.ps1 -Tillat 'C:\...\program.exe'` | Låter ett ofarligt program läsa utan larm |
| `.\Avinstallera.ps1` | Tar bort de schemalagda uppgifterna |

Loggen ligger i `state\larm.log`. Tekniska fel hamnar i `state\fel.log`.

## Det som inte ligger här

Mappen `state\` laddas aldrig upp. Där ligger mobiladressen (som fungerar som ett lösenord), utgångsläget och
loggarna. Efter en ominstallation skapas den på nytt av stegen ovan.

## För den som ändrar i koden

- `.ps1`-filerna måste sparas som UTF-8 med BOM, annars läser Windows PowerShell 5.1 å, ä och ö fel.
- Filer som kopierats från en annan dator kan vara spärrade. `Installera.ps1` tar bort spärren, annars
  hjälper `Get-ChildItem C:\datorvakt -File | Unblock-File`.
- Ändras hur ett värde räknas ut måste `state\baslinje.json` uppdateras i samma steg, annars larmar det en gång.
