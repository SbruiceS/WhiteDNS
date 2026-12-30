<#
.SYNOPSIS
  Auto-downloads Containerlab and Nokia SR Linux for WhiteDNS (isolated from Nexyora).

.EXAMPLE
  .\labs\bootstrap.ps1            # pull images + start isolated Compose stack
  .\labs\bootstrap.ps1 pull       # pull images only
  .\labs\bootstrap.ps1 clab       # deploy isolated Containerlab topology (wdlab)
  .\labs\bootstrap.ps1 down       # stop WhiteDNS Compose stack only
#>
param(
    [ValidateSet("up", "pull", "clab", "down")]
    [string]$Mode = "up",
    [string]$ClabImage = $(if ($env:CLAB_IMAGE) { $env:CLAB_IMAGE } else { "ghcr.io/srl-labs/clab:latest" }),
    [string]$SrlinuxImage = $(if ($env:SRLINUX_IMAGE) { $env:SRLINUX_IMAGE } else { "ghcr.io/nokia/srlinux:25.3.3" })
)

$ErrorActionPreference = "Stop"
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$env:CLAB_IMAGE = $ClabImage
$env:SRLINUX_IMAGE = $SrlinuxImage

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "Docker not found on Windows PATH — delegating to WSL2 Ubuntu..."
    $wslRoot = (& wsl -d Ubuntu -- wslpath -a "$RootDir").Trim()
    & wsl -d Ubuntu -- bash "$wslRoot/labs/bootstrap.sh" $Mode
    exit $LASTEXITCODE
}

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker daemon is not running. Start Docker Desktop or WSL Docker, then retry."
}

New-Item -ItemType Directory -Force -Path (Join-Path $RootDir "labs\artifacts") | Out-Null

function Ensure-Image([string]$Image) {
    docker image inspect $Image *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[whitedns-lab] Pulling $Image ..."
        docker pull $Image
        if ($LASTEXITCODE -ne 0) { throw "Failed to pull $Image" }
    } else {
        Write-Host "[whitedns-lab] Already cached locally: $Image"
    }
}

$ComposeFile = Join-Path $RootDir "docker-compose.yml"

switch ($Mode) {
    "pull" {
        Ensure-Image $ClabImage
        Ensure-Image $SrlinuxImage
        docker compose -f $ComposeFile pull
    }
    "up" {
        Ensure-Image $ClabImage
        Ensure-Image $SrlinuxImage
        docker compose -f $ComposeFile up -d
        Write-Host ""
        Write-Host "[whitedns-lab] Isolated lab is up (zero overlap with Nexyora)."
        Write-Host "  Auth DNS     : 127.0.0.1:15353 (whitedns.lab -> 198.51.100.10)"
        Write-Host "  Resolver DNS : 127.0.0.1:15354 (Unbound -> auth-dns)"
        Write-Host "  Rogue DNS    : 127.0.0.1:15355 (whitedns.lab -> 203.0.113.66)"
        Write-Host "  SR Linux API : http://127.0.0.1:18080 | gNMI 127.0.0.1:15740"
        Write-Host "  Try: docker exec wd-cli whitedns resolve whitedns.lab -S 172.31.251.20,172.31.251.30,172.31.251.40"
    }
    "clab" {
        Ensure-Image $ClabImage
        Ensure-Image $SrlinuxImage
        $wslRoot = (& wsl -d Ubuntu -- wslpath -a "$RootDir").Trim()
        & wsl -d Ubuntu -- bash "$wslRoot/labs/bootstrap.sh" clab
    }
    "down" {
        docker compose -f $ComposeFile down
    }
}
