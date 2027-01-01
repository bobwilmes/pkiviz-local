# Shared, process-only path discovery for install.ps1 and pkiviz.ps1.
# Does not change persistent user or system PATH.
$userPath = [Environment]::GetEnvironmentVariable('Path','User')
$machinePath = [Environment]::GetEnvironmentVariable('Path','Machine')
$extraPaths = @()
foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
    if ($base) {
        foreach ($relative in @('Graphviz\bin','OpenSSL-Win64\bin','OpenSSL-Win32\bin','OpenSSL\bin','Git\usr\bin','Programs\Python\Python312','Programs\Python\Launcher')) {
            $candidate = Join-Path $base $relative
            if (Test-Path -LiteralPath $candidate -PathType Container) { $extraPaths += $candidate }
        }
    }
}
$env:Path = [Environment]::ExpandEnvironmentVariables((@($extraPaths) + @($env:Path,$userPath,$machinePath) | Where-Object { $_ }) -join ';')
