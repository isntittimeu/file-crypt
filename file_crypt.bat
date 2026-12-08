@echo off
setlocal
title File Crypt
rem ------------------------------------------------------------------
rem  file_crypt.bat - launcher for file_crypt.py
rem
rem  - Double-click: menu asks Encrypt / Encrypt+delete / Decrypt / Self-test
rem  - Drag and drop files/folders onto this .bat:
rem      .enc files are decrypted, everything else is encrypted
rem      (drag-and-drop never deletes originals)
rem  - Keep this .bat in the same folder as file_crypt.py
rem ------------------------------------------------------------------

set "SCRIPT=%~dp0file_crypt.py"

if not exist "%SCRIPT%" (
    echo Cannot find file_crypt.py next to this launcher:
    echo   %SCRIPT%
    pause
    exit /b 1
)

where python >nul 2>&1
if errorlevel 1 (
    echo Python was not found on PATH. Install Python 3 and try again.
    pause
    exit /b 1
)

python -c "import cryptography" >nul 2>&1
if errorlevel 1 (
    echo The cryptography library is missing - installing it now...
    python -m pip install --user cryptography
    if errorlevel 1 (
        echo Install failed. Try running:  pip install cryptography
        pause
        exit /b 1
    )
)

rem ---------- Drag-and-drop mode ----------
if not "%~1"=="" goto dragdrop

rem ---------- Menu mode ----------
:menu
cls
echo ==========================================
echo              FILE CRYPT
echo ==========================================
echo   1. Encrypt a file or folder (keep original)
echo   2. Encrypt and DELETE the original
echo   3. Decrypt a .enc file
echo   4. Self-test (check this PC is set up)
echo   5. Exit
echo.
set "CHOICE="
set "EXTRA="
set /p "CHOICE=Choose 1-5: "
if "%CHOICE%"=="1" set "MODE=encrypt" & goto askpath
if "%CHOICE%"=="2" set "MODE=encrypt" & set "EXTRA=--delete-original" & goto askpath
if "%CHOICE%"=="3" set "MODE=decrypt" & goto askpath
if "%CHOICE%"=="4" goto selftest
if "%CHOICE%"=="5" exit /b 0
goto menu

:selftest
echo.
python "%SCRIPT%" selftest
echo.
pause
goto menu

:askpath
echo.
set "TARGET="
set /p "TARGET=Drag the file/folder into this window (or paste the path), then press Enter: "
if not defined TARGET goto menu
set "TARGET=%TARGET:"=%"
echo.
python "%SCRIPT%" %MODE% "%TARGET%" %EXTRA%
echo.
pause
goto menu

:dragdrop
if "%~1"=="" goto done
set "MODE=encrypt"
if /i "%~x1"==".enc" set "MODE=decrypt"
echo.
echo === %MODE%: %~nx1
python "%SCRIPT%" %MODE% "%~1"
shift
goto dragdrop

:done
echo.
pause
exit /b 0
