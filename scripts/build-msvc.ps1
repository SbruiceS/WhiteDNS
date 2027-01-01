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

$vsInstalls = @(Find-VisualStudioInstallPaths)

$vsDevCmdCandidates = @()
$cmakeCandidates = @()
$ninjaCandidates = @()

foreach ($install in $vsInstalls) {
    $vsDevCmdCandidates += (Join-Path $install "Common7\Tools\VsDevCmd.bat")
    $cmakeCandidates += (Join-Path $install "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe")
    $ninjaCandidates += (Join-Path $install "Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe")
}

# Fallback to PATH tools if bundled VS tools are unavailable
$pathCmake = (Get-Command cmake -ErrorAction SilentlyContinue).Source
if ($pathCmake) { $cmakeCandidates += $pathCmake }
$pathNinja = (Get-Command ninja -ErrorAction SilentlyContinue).Source
if ($pathNinja) { $ninjaCandidates += $pathNinja }

# Final hardcoded fallbacks if vswhere.exe is absent or returned no matching installation
$vsDevCmdCandidates += @(
    "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\Tools\VsDevCmd.bat",
    "C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\Tools\VsDevCmd.bat"
)
$cmakeCandidates += @(
    "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe",
    "C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe",
    "C:\Program Files\CMake\bin\cmake.exe"
)
$ninjaCandidates += @(
    "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe",
    "C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
)

$vsDevCmd = $vsDevCmdCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
$cmake = $cmakeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
$ninja = $ninjaCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

$buildDir = "build-msvc"
$repo = (Resolve-Path ".").Path
$buildPath = Join-Path $repo $buildDir

if (-not $vsDevCmd) {
    throw "VsDevCmd.bat not found. Checked vswhere.exe and fallback paths."
}

if (-not $cmake) {
    throw "cmake.exe not found. Checked vswhere.exe, PATH, and fallback paths."
}

if (-not $ninja) {
    throw "ninja.exe not found. Checked vswhere.exe, PATH, and fallback paths."
}

$command = "call `"$vsDevCmd`" -arch=x64 -host_arch=x64 && `"$cmake`" -S `"$repo`" -B `"$buildPath`" -G Ninja -DCMAKE_MAKE_PROGRAM=`"$ninja`" && `"$cmake`" --build `"$buildPath`""

cmd.exe /d /s /c $command
if ($LASTEXITCODE -ne 0) {
    throw "MSVC build failed with exit code $LASTEXITCODE"
}

Write-Host "WhiteDNS built successfully: $buildPath\whitedns.exe"
