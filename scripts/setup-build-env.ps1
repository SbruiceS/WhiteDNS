$ErrorActionPreference = "Stop"

function Find-VisualStudioInstallPaths {
    $paths = @()
    $vswhereCandidates = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\Installer\vswhere.exe"
    )
    foreach ($vswhere in $vswhereCandidates) {
        if ($vswhere -and (Test-Path $vswhere)) {
            $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
            if ($LASTEXITCODE -eq 0 -and $found) {
                $paths += ($found | Where-Object { $_ -and (Test-Path $_) })
            }
            $all = & $vswhere -all -products * -sort -property installationPath 2>$null
            if ($LASTEXITCODE -eq 0 -and $all) {
                $paths += ($all | Where-Object { $_ -and (Test-Path $_) -and ($paths -notcontains $_) })
            }
        }
    }
    return $paths
}

function Find-NewestMsvcBinPath {
    param([string]$InstallPath)
    $msvcRoot = Join-Path $InstallPath "VC\Tools\MSVC"
    if (-not (Test-Path $msvcRoot)) {
        return $null
    }
    $toolsets = Get-ChildItem -Path $msvcRoot -Directory -ErrorAction SilentlyContinue |
        Sort-Object -Descending -Property {
            $parsed = [version]"0.0.0"
            if ([version]::TryParse($_.Name, [ref]$parsed)) { $parsed } else { [version]"0.0.0" }
        }, Name
    foreach ($toolset in $toolsets) {
        $binDir = Join-Path $toolset.FullName "bin\Hostx64\x64"
        if (Test-Path $binDir) {
            return $binDir
        }
    }
    return $null
}

$vsInstalls = @(Find-VisualStudioInstallPaths)

$cmakeCandidates = @()
$ninjaCandidates = @()
$msvcCandidates = @()

foreach ($install in $vsInstalls) {
    $cmakeCandidates += (Join-Path $install "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin")
    $ninjaCandidates += (Join-Path $install "Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja")
    $msvcBin = Find-NewestMsvcBinPath -InstallPath $install
    if ($msvcBin) {
        $msvcCandidates += $msvcBin
    }
}

# Final hardcoded fallbacks if vswhere.exe is absent or returned no matching installation
$cmakeCandidates += @(
    "C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin",
    "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin",
    "C:\Program Files\CMake\bin"
)

$ninjaCandidates += @(
    "C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja",
    "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja"
)

$msvcCandidates += @(
    "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC\14.51.36231\bin\Hostx64\x64",
    "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.51.36231\bin\Hostx64\x64"
)

$gppCandidates = @(
    "C:\msys64\ucrt64\bin",
    "C:\msys64\mingw64\bin",
    "C:\mingw64\bin",
    "C:\MinGW\bin"
)

$existing = @()
foreach ($path in $cmakeCandidates + $ninjaCandidates + $msvcCandidates + $gppCandidates) {
    if ($path -and (Test-Path $path) -and ($existing -notcontains $path)) {
        $existing += $path
    }
}

$env:PATH = ($existing + ($env:PATH -split ';' | Where-Object { $_ })) -join ';'

Write-Host "WhiteDNS build PATH updated for this PowerShell session."
Write-Host "cmake: $((Get-Command cmake -ErrorAction SilentlyContinue).Source)"
Write-Host "ninja: $((Get-Command ninja -ErrorAction SilentlyContinue).Source)"
Write-Host "cl:    $((Get-Command cl -ErrorAction SilentlyContinue).Source)"
Write-Host "g++:   $((Get-Command g++ -ErrorAction SilentlyContinue).Source)"
