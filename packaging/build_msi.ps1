param(
    [string]$PythonMinor = "3.13"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    # Resolve project version from pyproject.toml
    $toml = Get-Content -Raw (Join-Path $Root "pyproject.toml")
    if ($toml -match '(?m)^version\s*=\s*"([^"]+)"') {
        $Version = $matches[1]
    } else {
        throw "Could not determine project version from pyproject.toml"
    }

    Write-Host "=== 1. Clean temporary build/dist/staging/releases/__pycache__ folders ==="
    foreach ($tmp in @("build", "dist", "staging", "releases")) {
        $p = Join-Path $Root $tmp
        if (Test-Path $p) { Remove-Item -Recurse -Force $p }
    }
    Get-ChildItem -Path (Join-Path $Root "netprobe") -Recurse -Directory -Filter "__pycache__" |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

    $Staging = Join-Path $Root "dist\staging"
    $RuntimeDir = Join-Path $Staging "runtime"
    $SitePackages = Join-Path $Staging "site-packages"
    $BinDir = Join-Path $Staging "bin"
    $ReleasesDir = Join-Path $Root "releases"
    New-Item -ItemType Directory -Force -Path $RuntimeDir, $SitePackages, $BinDir, $ReleasesDir | Out-Null

    Write-Host "=== 2. Download official unmodified Python $PythonMinor.x embeddable ==="
    $index = (Invoke-WebRequest -Uri "https://www.python.org/ftp/python/" -UseBasicParsing).Content
    $pattern = [regex]::Escape($PythonMinor) + '\.(\d+)/'
    $patches = [regex]::Matches($index, $pattern) | ForEach-Object { [int]$_.Groups[1].Value } | Sort-Object -Descending -Unique
    $selectedUrl = $null; $selectedVer = $null
    foreach ($patch in $patches) {
        $candVer = "$PythonMinor.$patch"
        $candUrl = "https://www.python.org/ftp/python/$candVer/python-$candVer-embed-amd64.zip"
        try {
            $head = Invoke-WebRequest -Uri $candUrl -Method Head -UseBasicParsing -ErrorAction Stop
            if ($head.StatusCode -eq 200) { $selectedVer = $candVer; $selectedUrl = $candUrl; break }
        } catch { continue }
    }
    if (-not $selectedUrl) { throw "No official embeddable package found for Python $PythonMinor.x" }
    $PyZip = Join-Path $Root "dist\python-$selectedVer-embed-amd64.zip"
    Invoke-WebRequest -Uri $selectedUrl -OutFile $PyZip -UseBasicParsing
    Expand-Archive -Path $PyZip -DestinationPath $RuntimeDir -Force
    $sig = Get-AuthenticodeSignature -FilePath (Join-Path $RuntimeDir "python.exe")
    if ($sig.Status -ne "Valid") { throw "Embedded python.exe Authenticode signature invalid: $($sig.Status)" }
    Write-Host "Python $selectedVer Authenticode: $($sig.Status)"

    Write-Host "=== 3. Install exact dependencies from uv.lock ==="
    $ReqLock = Join-Path $Root "dist\requirements-lock.txt"
    uv export --frozen --no-dev --no-emit-project -o $ReqLock
    uv pip install --python-version $PythonMinor --python-platform x86_64-pc-windows-msvc --target $SitePackages -r $ReqLock --no-compile

    Write-Host "=== 4. Stage source, launcher & metadata ==="
    Copy-Item -Recurse -Force (Join-Path $Root "netprobe") (Join-Path $Staging "netprobe")
    Get-ChildItem -Path (Join-Path $Staging "netprobe") -Recurse -Directory -Filter "__pycache__" |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Copy-Item -Force (Join-Path $Root "packaging\netprobe.cmd") (Join-Path $BinDir "netprobe.cmd")
    foreach ($doc in @("LICENSE", "NOTICE", "README.md")) {
        $dp = Join-Path $Root $doc
        if (Test-Path $dp) { Copy-Item -Force $dp (Join-Path $Staging $doc) }
    }

    Write-Host "=== 5. Compile Netprobe-Setup.msi & portable ZIP ==="
    if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
        if (Test-Path "$env:LOCALAPPDATA\Programs\dotnet") {
            $env:DOTNET_ROOT = "$env:LOCALAPPDATA\Programs\dotnet"
            $env:PATH = "$env:LOCALAPPDATA\Programs\dotnet;$env:PATH"
        }
    }
    $wixCmd = Get-Command wix -ErrorAction SilentlyContinue
    if ($wixCmd) {
        $wixExe = $wixCmd.Source
        $uiExt = "WixToolset.UI.wixext"
        $utilExt = "WixToolset.Util.wixext"
    } else {
        $wixExe = "$env:LOCALAPPDATA\Programs\wix\pkg\tools\net8.0\any\wix.exe"
        $uiExt = "$env:LOCALAPPDATA\Programs\wix\uiext\wixext7\WixToolset.UI.wixext.dll"
        $utilExt = "$env:LOCALAPPDATA\Programs\wix\utilext\wixext7\WixToolset.Util.wixext.dll"
    }

    $DistMsi = Join-Path $Root "dist\Netprobe-Setup.msi"
    & $wixExe build (Join-Path $Root "packaging\netprobe.wxs") `
        -b (Join-Path $Root "packaging") `
        -ext $uiExt `
        -ext $utilExt `
        -d "StagingDir=$Staging" `
        -d "AppVersion=$Version" `
        -o $DistMsi
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $MsiHash = (Get-FileHash -Algorithm SHA256 $DistMsi).Hash.ToLowerInvariant()
    "$MsiHash  Netprobe-Setup.msi" | Out-File -Encoding ascii "$DistMsi.sha256" -NoNewline

    $DistZip = Join-Path $Root "dist\Netprobe-v$Version-win64-portable.zip"
    Compress-Archive -Path "$Staging\*" -DestinationPath $DistZip -Force
    $ZipHash = (Get-FileHash -Algorithm SHA256 $DistZip).Hash.ToLowerInvariant()
    "$ZipHash  Netprobe-v$Version-win64-portable.zip" | Out-File -Encoding ascii "$DistZip.sha256" -NoNewline

    # Move final artifacts to releases/ and purge temporary dist/staging files
    $ReleaseMsi = Join-Path $ReleasesDir "Netprobe-Setup.msi"
    Copy-Item -Force $DistMsi $ReleaseMsi
    Copy-Item -Force "$DistMsi.sha256" "$ReleaseMsi.sha256"

    Write-Host "=== 6. Output summary ==="
    Get-Item $ReleaseMsi | Select-Object FullName, Length, LastWriteTime
    Write-Host "MSI_SHA256=$MsiHash"
    Write-Host "ZIP_SHA256=$ZipHash"
} finally {
    foreach ($tmp in @("build", "dist", "staging")) {
        $p = Join-Path $Root $tmp
        if (Test-Path $p) { Remove-Item -Recurse -Force $p -ErrorAction SilentlyContinue }
    }
    Pop-Location
}
