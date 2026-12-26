$ErrorActionPreference = "Stop"

$Root = $PSScriptRoot
$VenvDir = Join-Path $Root ".venv"
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
$ReqFile = Join-Path $Root "requirements.txt"
$StampFile = Join-Path $VenvDir ".deps_installed"

if (-not (Test-Path $VenvPy)) {
    Write-Host "[netprobe] Creating isolated virtual environment in .venv..."
    & python -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$ReqHash = (Get-FileHash -Path $ReqFile -Algorithm SHA256).Hash
$SavedHash = if (Test-Path $StampFile) { (Get-Content -Path $StampFile -Raw).Trim() } else { "" }

& $VenvPy -c "import textual, rich" 2>$null
$ImportsOk = ($LASTEXITCODE -eq 0)

if (-not $ImportsOk -or ($SavedHash -ne $ReqHash)) {
    & $VenvPy -m pip --version 2>$null
    if ($LASTEXITCODE -ne 0) {
        & $VenvPy -m ensurepip --upgrade
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    Write-Host "[netprobe] Installing dependencies from requirements.txt..."
    & $VenvPy -m pip install -r $ReqFile
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Set-Content -Path $StampFile -Value $ReqHash -NoNewline
}

& $VenvPy -m netprobe @args
exit $LASTEXITCODE
