@echo off
setlocal
cd /d "%~dp0"
title Fabrication de SentinelleOS.exe

call :findpython
if not defined PY (
    echo Python est introuvable. Installation automatique avec winget...
    winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
    rem Windows ne voit le nouveau Python qu'apres une nouvelle fenetre.
    call :findpython
    if not defined PY (
        echo.
        echo Python vient peut-etre d'etre installe : FERME cette fenetre puis
        echo double-clique de nouveau sur build_windows.bat.
        echo Sinon installe Python depuis python.org en cochant "Add python.exe to PATH".
        goto :fail
    )
)

echo [1/2] Installation de PyInstaller...
%PY% -m pip install --upgrade pyinstaller
if errorlevel 1 goto :fail

echo [2/2] Fabrication de SentinelleOS.exe...
%PY% -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name SentinelleOS ^
    --add-data "signatures.json;." ^
    --add-data "rules.json;." ^
    --collect-submodules sos ^
    --collect-submodules sectools ^
    --hidden-import notify_policy ^
    --hidden-import app ^
    sentinelle_os.py
if errorlevel 1 goto :fail

echo.
echo Termine : dist\SentinelleOS.exe
echo Pour toutes les fonctions : clic droit sur SentinelleOS.exe, Executer en tant qu'administrateur.
explorer dist
pause
exit /b 0

:findpython
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY python -c "import sys" >nul 2>nul && set "PY=python"
exit /b 0

:fail
echo.
echo La fabrication a echoue. Lis le message ci-dessus.
pause
exit /b 1
