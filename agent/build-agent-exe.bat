@echo off
REM Compilation PyInstaller depuis le dossier agent\ (demarrer en double-clic ou: cmd /c build-agent-exe.bat)

setlocal EnableExtensions
pushd "%~dp0"

python -m pip install -q pyinstaller httpx
if errorlevel 1 goto FAIL

pyinstaller --onefile --console --name MiniOutscanAgent --clean --noconfirm endpoint_agent.py
if errorlevel 1 goto FAIL

echo.
echo OK - Executable: "%CD%\dist\MiniOutscanAgent.exe"
echo Copiez dist\MiniOutscanAgent.exe + MiniOutscanAgent.ini (voir .example)
echo Ou double-cliquez Lancer-MiniOutscan-Agent.bat (cherche aussi dist\)
goto OKEND

:FAIL
echo Echec de la compilation. Verifier que Python est installe dans le PATH.

:OKEND
pause
popd
endlocal
