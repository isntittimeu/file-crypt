@echo off
setlocal
title File Crypt - Send To setup
rem ------------------------------------------------------------------
rem  file_crypt_sendto.bat - adds/removes "File Crypt" in the
rem  right-click "Send to" menu for the current Windows user.
rem
rem  - Keep this file in the same folder as file_crypt.bat / .py
rem  - No admin rights needed (writes to your own SendTo folder only)
rem  - If you move the Scripts folder, run this again to re-point it
rem ------------------------------------------------------------------

set "LAUNCHER=%~dp0file_crypt.bat"
set "LINKNAME=File Crypt.lnk"

if not exist "%LAUNCHER%" (
    echo Cannot find file_crypt.bat next to this file:
    echo   %LAUNCHER%
    pause
    exit /b 1
)

:menu
cls
echo ==========================================
echo        FILE CRYPT - SEND TO SETUP
echo ==========================================
echo   1. Add "File Crypt" to the Send to menu
echo   2. Remove it
echo   3. Exit
echo.
set "CHOICE="
set /p "CHOICE=Choose 1-3: "
if "%CHOICE%"=="1" goto install
if "%CHOICE%"=="2" goto uninstall
if "%CHOICE%"=="3" exit /b 0
goto menu

:install
powershell -NoProfile -Command "$p = Join-Path ([Environment]::GetFolderPath('SendTo')) '%LINKNAME%'; $s = (New-Object -ComObject WScript.Shell).CreateShortcut($p); $s.TargetPath = '%LAUNCHER%'; $s.WorkingDirectory = '%~dp0'; $s.IconLocation = \"$env:SystemRoot\System32\shell32.dll,47\"; $s.Description = 'Encrypt or decrypt with file_crypt'; $s.Save(); Write-Host ('Created: ' + $p)"
if errorlevel 1 goto failed
echo.
echo Done. Right-click any file or folder ^> Send to ^> File Crypt
echo   - .enc files are decrypted, everything else is encrypted
echo   - Send to never deletes originals (use the launcher menu for that)
echo.
pause
exit /b 0

:uninstall
powershell -NoProfile -Command "$p = Join-Path ([Environment]::GetFolderPath('SendTo')) '%LINKNAME%'; if (Test-Path $p) { Remove-Item $p; Write-Host 'Removed.' } else { Write-Host 'Not installed - nothing to remove.' }"
if errorlevel 1 goto failed
echo.
pause
exit /b 0

:failed
echo.
echo Something went wrong. Manual fallback:
echo   1. Press Win+R, type  shell:sendto  and press Enter
echo   2. Right-click file_crypt.bat ^> Show more options ^> Create shortcut
echo   3. Move the shortcut into the SendTo window and rename it "File Crypt"
echo.
pause
exit /b 1
