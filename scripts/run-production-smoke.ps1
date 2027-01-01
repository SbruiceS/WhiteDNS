param(
    [string]$Binary = ".\build\whitedns",
    [string]$DomainFile = ".\tests\production_domains.txt",
    [string]$Server = "8.8.8.8",
    [string]$OutputDir = ".\test-results"
)

$ErrorActionPreference = "Stop"
$DomainRegex = '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'

if (-not (Test-Path $Binary)) {
    throw "WhiteDNS binary not found: $Binary"
}
if (-not (Test-Path $DomainFile)) {
    throw "Domain file not found: $DomainFile"
}

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$ResolvedOut = (Resolve-Path $OutputDir).Path

Get-Content $DomainFile | Where-Object { $_ -and -not $_.TrimStart().StartsWith("#") } | ForEach-Object {
    $domain = $_.Trim().TrimEnd(".")
    if (-not $domain) { return }
    if ($domain.Length -gt 253 -or $domain -notmatch $DomainRegex) {
        throw "Refusing invalid domain entry (possible path traversal or injection): $domain"
    }
    Write-Host "== WhiteDNS smoke: $domain =="
    $output = & $Binary -j -s $Server -r -n -w -x -t A,AAAA,NS,MX,TXT -- $domain
    if ($LASTEXITCODE -ne 0) {
        throw "WhiteDNS failed for $domain with exit code $LASTEXITCODE"
    }
    $artifact = [System.IO.Path]::GetFullPath((Join-Path $ResolvedOut "$domain.json"))
    if (-not $artifact.StartsWith($ResolvedOut, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing artifact path outside output directory: $artifact"
    }
    $output | Set-Content -Path $artifact -Encoding UTF8
    $report = $output | ConvertFrom-Json
    $queryErrors = @($report.queries | Where-Object { $_.error }).Count
    $warnings = @($report.checks | Where-Object { $_.status -eq "warning" -or $_.status -eq "critical" }).Count
    Write-Host "queries=$(@($report.queries).Count) checks=$(@($report.checks).Count) query_errors=$queryErrors warnings=$warnings artifact=$artifact"
}
