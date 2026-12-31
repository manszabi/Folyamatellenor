@echo off
setlocal
rem A helyét még a mappaváltás előtt jegyzi meg
set "ITT=%~dp0"
set "FE_BAT=%~f0"
set "FE_ARG=/emelt %*"
set "ARGOK=%*"
if defined ARGOK set "ARGOK=%ARGOK:/emelt=%"

rem Nem a Letöltésekből keresi a parancsokat, így egy ott lévő hamis python.exe nem indul el
cd /d "%SystemRoot%\System32"
chcp 65001 >nul
title Folyamat-ellenőr

rem Rendszergazdai jogot kér, mert anélkül nem minden folyamat adata látszik
fltmc >nul 2>&1 && goto indul
if "%~1"=="/emelt" goto indul
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "try { Start-Process -FilePath $env:FE_BAT -ArgumentList $env:FE_ARG -Verb RunAs -ErrorAction Stop } catch { exit 1 }" && exit /b
echo Rendszergazdai jog nélkül folytatom, így néhány folyamat adatai nem látszanak.

:indul
set "PY=py -3"
%PY% -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1 && goto python
set "PY=python"
%PY% -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1 && goto python
echo Nem találok legalább 3.11-es Pythont a gépen. Innen telepítsd: https://www.python.org/downloads/
echo A telepítő első ablakában pipáld be az "Add python.exe to PATH" sort, aztán indítsd újra ezt.
pause
exit /b 1

:python
rem Az -E miatt a Python nem veszi figyelembe a PYTHONPATH változót, amelyet bármelyik program átírhat
%PY% -E -c "import psutil, yaml" >nul 2>&1 && goto futtat
%PY% -E -c "import os, sys; sys.exit('--nincs-telepites' not in os.environ.get('ARGOK', ''))" && goto futtat
%PY% -E -m pip --isolated install psutil pyyaml

:futtat
%PY% -E "%ITT%folyamat_ellenor.py" %ARGOK%
echo.
pause
