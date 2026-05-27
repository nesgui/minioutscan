@echo off
REM Lanceur compatible cmd.exe uniquement : double-clic sur ce fichier.
REM Pas d accents ni caracteres speciaux dans ce script (evite erreurs selon encodage du fichier).

setlocal EnableExtensions
pushd "%~dp0"

set "EXE="
if exist "MiniOutscanAgent.exe" set "EXE=MiniOutscanAgent.exe"
if not defined EXE if exist "dist\MiniOutscanAgent.exe" set "EXE=dist\MiniOutscanAgent.exe"

if not defined EXE (
  echo ERREUR: MiniOutscanAgent.exe introuvable dans:
  echo   "%CD%"
  echo ni dans sous-dossier dist\
  echo Lancez build-agent-exe.bat ici puis reessayez ou copiez dist\MiniOutscanAgent.exe ici.
  goto DONE
)

if not exist "MiniOutscanAgent.ini" (
  echo ATTENTION: MiniOutscanAgent.ini absent dans agent\
  echo Copier MiniOutscanAgent.ini.example vers MiniOutscanAgent.ini dans ce dossier.
  echo Puis relancer build-agent-exe.bat si votre exe date d avant cette prise en charge.
  echo.
)

echo Lancement: %EXE%
call "%EXE%"
if errorlevel 1 echo Code retour: %ERRORLEVEL%

:DONE
pause
popd
endlocal
