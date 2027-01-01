#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$InstallDependencies,
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
if ($InstallDependencies -and $CheckOnly) { throw 'Choose either -InstallDependencies or -CheckOnly.' }
Push-Location $PSScriptRoot
try {
    if ($InstallDependencies) {
        if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
            throw 'Windows Package Manager (winget) is required for -InstallDependencies. Install App Installer or install the prerequisites manually.'
        }
        foreach ($package in @('Python.Python.3.12', 'Graphviz.Graphviz', 'ShiningLight.OpenSSL.Light')) {
            # Keep package and source agreement prompts visible to the operator.
            & winget list --exact --id $package --source winget
            if ($LASTEXITCODE -ne 0) {
                & winget install --exact --id $package --source winget
                if ($LASTEXITCODE -ne 0) { throw "winget failed for $package. Install manually or re-run after resolving the error." }
            }
        }
    }
    . (Join-Path $PSScriptRoot 'windows-path.ps1')
    $python = $null
    $pythonArgs = @()
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.12 -c 'import sys; print(sys.version)' 2>$null
        if ($LASTEXITCODE -eq 0) { $python = 'py'; $pythonArgs = @('-3.12') }
    }
    if (-not $python -and (Get-Command python -ErrorAction SilentlyContinue)) { $python = 'python' }
    if (-not $python) { throw 'Python 3.12+ not found. Open a new PowerShell window after installation.' }
    & $python @pythonArgs -c 'import sys; sys.exit(0 if sys.version_info >= (3,12) else "Python 3.12 or later is required.")'
    if ($LASTEXITCODE -ne 0) { throw 'Python version check failed.' }
    if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) { throw 'OpenSSL executable not found; install OpenSSL 3+ and reopen PowerShell.' }
    if (-not (Get-Command dot -ErrorAction SilentlyContinue)) { throw 'Graphviz dot not found; install Graphviz and reopen PowerShell.' }
    $ssl = & openssl version
    if ($LASTEXITCODE -ne 0 -or $ssl -notmatch '^OpenSSL [3-9]\.') { throw 'OpenSSL 3 or later is required.' }
    Write-Host $ssl
    & dot -V
    if ($LASTEXITCODE -ne 0) { throw 'Graphviz version check failed.' }
    if ($CheckOnly) {
        & $python @pythonArgs -m unittest discover -s tests -v
        if ($LASTEXITCODE -ne 0) { throw 'Regression tests failed.' }
        & $python @pythonArgs pkiviz.py --version
        if ($LASTEXITCODE -ne 0) { throw 'PKIViz version check failed.' }
    } else {
        & $python @pythonArgs -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
        $venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
        & $venvPython -m pip install -r requirements.txt
        if ($LASTEXITCODE -ne 0) { throw 'Python dependency installation failed.' }
        & $venvPython -m unittest discover -s tests -v
        if ($LASTEXITCODE -ne 0) { throw 'Regression tests failed.' }
        & $venvPython pkiviz.py --version
        if ($LASTEXITCODE -ne 0) { throw 'PKIViz version check failed.' }
        Write-Host 'Installation complete. Run: .\pkiviz.ps1 --help'
    }
} finally { Pop-Location }
