# Cross-platform installation

PKIViz runs from source; there is no compiled executable, daemon, installer
service, or system-trust modification. The scripts use Python 3.12+,
OpenSSL 3+ (not LibreSSL) and Graphviz. OpenSSL 3.x is the tested baseline;
newer major versions, including any OpenSSL 4 version installed by winget,
must pass the bundled tests before use. Installation requires network access
to package repositories and the Python package index unless dependencies
are provided through an approved local mirror.

Download the repository ZIP or clone it, and enter the repository
directory. Review the scripts before running them.

## Windows 10/11 — PowerShell 5.1 or PowerShell 7

```powershell
.\install.ps1 -InstallDependencies
.\pkiviz.ps1 --help
```

Omit `-InstallDependencies` if Python, OpenSSL and Graphviz are installed.
With the flag, the script uses winget only for missing package IDs:
`Python.Python.3.12`, `Graphviz.Graphviz`,
`ShiningLight.OpenSSL.Light`. Review vendor agreement and elevation prompts.
These packages are maintained outside PKIViz. If winget isn't available,
install Python from [python.org](https://www.python.org/downloads/), Graphviz
from [graphviz.org](https://graphviz.org/download/), and an appropriate OpenSSL
build from a trusted provider (the winget OpenSSL package uses
[Shining Light Productions](https://slproweb.com/products/Win32OpenSSL.html)).
Package IDs are documented in Microsoft's
[winget manifest repository](https://github.com/microsoft/winget-pkgs).
Open a new PowerShell session if an installer changes PATH.

The scripts honor the existing PowerShell execution policy. If your policy
blocks unsigned scripts, follow your organization's approved method for
reviewing and allowing local scripts. No policy bypass is performed.

Run the synthetic example in Windows:

```powershell
.\pkiviz.ps1 --leaf examples/demo-input/leaf.pem --chain examples/demo-input/issuing.pem --trust examples/demo-input/root.pem --crl examples/demo-input/crls.pem --hostname example.test --profile chrome --at 2027-01-01 --out review-before
Invoke-Item .\review-before\chain.svg
```

## macOS (Intel or Apple Silicon)

Install Homebrew from [brew.sh](https://brew.sh/) if desired. Then:

```bash
bash install.sh --install-deps
bash pkiviz.sh --help
```

The flag uses Homebrew formulas `python@3.12`, `openssl@3`, `graphviz`.
The installer and launcher discover Homebrew in the normal Intel and Apple
Silicon locations and prepend its OpenSSL 3 bin path for the current process.
This avoids accidentally invoking system LibreSSL. Alternatively install the
dependencies manually, put them on PATH and omit the flag.

## Ubuntu 24.04 / WSL2

```bash
bash install.sh --install-deps
bash pkiviz.sh --help
```

The flag uses apt to install `python3`, `python3-venv`, `openssl`, and
`graphviz` (with sudo when necessary). Automatic dependency installation
is intended for Ubuntu 24.04 and compatible apt-based distributions.
A distribution with Python older than 3.12 needs an appropriate, separately
installed Python version.

## Self-test, upgrades and removal

- Bash: `bash install.sh --check-only`
- PowerShell: `.\install.ps1 -CheckOnly`

Check-only runs the tests using an existing Python environment with the
dependencies already installed. It performs no installations. Full
installation creates/updates a `.venv` in this repository and runs the
same tests. It does not alter global Python packages or persistent PATH.
Re-run the installer after updating the source; if a virtual environment
must be rebuilt, remove only the project's `.venv` after verifying the
path. Native packages are intentionally not removed automatically.

The scripts do not fetch certificates or install any root certificates.
See the [user guide](user-guide.md) for using certificate chains and
CRLs. Production reports and keys must never be committed.

## Verification status

The Bash syntax checks and check-only mode ran successfully in a
Debian-based Linux development environment with Python 3.12, OpenSSL 3.5,
Graphviz and 21 offline regression tests. An Ubuntu/macOS/Windows hosted
GitHub Actions matrix is provided for native-platform regression testing.
A clean virtual-environment install could not complete in the restricted development network because pip had no available cryptography distribution; the check-only tests used the preinstalled dependency. A platform is not claimed to be fully validated until its hosted/native installer and test steps succeed.
