@echo off
rem Datorvakt: kom igang pa en ny dator. Dubbelklicka pa den har filen.
cd /d "%~dp0"
echo.
echo [1/4] Tillater skripten i den har mappen...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%~dp0' -Recurse -File | Unblock-File"
echo.
echo [2/4] Hardar Windows. Svara Ja pa fragan om administratorsratt.
echo       Ett nytt fonster oppnas. Las resultatet och STANG fonstret, sa fortsatter det har.
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoExit','-NoProfile','-ExecutionPolicy','RemoteSigned','-File','\"%~dp0Harda.ps1\"'"
echo.
echo [3/4] Schemalagger larmet och genomsokningarna...
powershell -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0Installera.ps1"
echo.
echo [4/4] Sparar utgangslaget och skickar ett provlarm...
powershell -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0Vakt.ps1" -Init
powershell -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0Vakt.ps1" -TestaLarm
echo.
echo Klart. Du ska ha fatt en notis pa datorn och en pa mobilen.
pause