#Requires -Version 5.1
# Forward CLI arguments without activating the virtual environment.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-path.ps1')
$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $venvPython)) { throw 'Run .\install.ps1 first.' }
& $venvPython (Join-Path $PSScriptRoot 'pkiviz.py') @args
exit $LASTEXITCODE
