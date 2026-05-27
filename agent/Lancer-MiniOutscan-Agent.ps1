# Lanceur PowerShell (alternative au .bat)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$candidates = @(
  (Join-Path $PSScriptRoot 'MiniOutscanAgent.exe'),
  (Join-Path $PSScriptRoot 'dist\MiniOutscanAgent.exe')
)
$exe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

if (-not $exe) {
  Write-Host "ERREUR: MiniOutscanAgent.exe absent (dossier agent ou dist\)."
  pause
  exit 1
}

$iniHere = Test-Path -LiteralPath (Join-Path $PSScriptRoot 'MiniOutscanAgent.ini')
$iniNextToExe = Test-Path -LiteralPath (Join-Path (Split-Path -Parent $exe) 'MiniOutscanAgent.ini')
if (-not $iniHere -and -not $iniNextToExe) {
  Write-Host 'ATTENTION: MiniOutscanAgent.ini introuvable.'
  Write-Host 'Copiez MiniOutscanAgent.ini.example puis renommez ou enregistrez sous:'
  Write-Host ('  "' + (Join-Path $PSScriptRoot 'MiniOutscanAgent.ini') + '"')
  Write-Host '(meme dossier que ce script, au meme niveau que dist\)'
}

Write-Host "Lancement: $exe"
& $exe
if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {
  Write-Host "Code retour: $LASTEXITCODE"
}
pause
