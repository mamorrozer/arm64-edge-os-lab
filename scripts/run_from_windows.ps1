param(
    [switch]$HostOnly
)

$ErrorActionPreference = "Stop"
$RepoWin = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Drive = $RepoWin.Substring(0, 1).ToLower()
$Rest = $RepoWin.Substring(2) -replace '\\', '/'
$RepoWsl = "/mnt/$Drive$Rest"

if ($HostOnly) {
    wsl -e bash -lc "cd '$RepoWsl' && bash scripts/run_all.sh --host-only"
} else {
    wsl -e bash -lc "cd '$RepoWsl' && bash scripts/run_all.sh"
}
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
