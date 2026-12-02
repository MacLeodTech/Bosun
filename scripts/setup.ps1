<#
.SYNOPSIS
  Check what building Bosun needs on Windows, say what is missing, and, only if you agree, install it and build.
.DESCRIPTION
  Needs: Git, Rust (rustup), Node 20 or newer, and the Visual Studio C++ Build Tools (the MSVC linker).
  Missing pieces are installed with winget, one at a time, each after you say yes. Nothing else on the machine is
  changed. If you would rather not build, use scripts\install.ps1 to get a signed release binary instead.
  -Check   only report; install and build nothing.
  -Yes     do not ask.
  Run from a PowerShell prompt:  powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
#>
param([switch]$Check, [switch]$Yes)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

function Ask([string]$q) {
  if ($Yes) { return $true }
  $a = Read-Host "$q [y/N]"
  return $a -match '^(y|yes)$'
}
function Have([string]$c) { [bool](Get-Command $c -ErrorAction SilentlyContinue) }
function Refresh-Path {
  $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
}
function Has-BuildTools {
  $vw = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (-not (Test-Path $vw)) { return $false }
  $p = & $vw -products * -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  return [bool]$p
}

$items = @(
  @{ Name = 'Git';                         Ok = { Have git };   Id = 'Git.Git';                 Extra = @() },
  @{ Name = 'Rust (rustup)';               Ok = { (Have rustup) -and (Have cargo) }; Id = 'Rustlang.Rustup'; Extra = @() },
  @{ Name = 'Node 20 or newer, and npm';   Ok = { (Have node) -and (Have npm) -and ([int](node --version).TrimStart('v').Split('.')[0] -ge 20) }; Id = 'OpenJS.NodeJS.LTS'; Extra = @() },
  @{ Name = 'Visual Studio C++ Build Tools'; Ok = { Has-BuildTools }; Id = 'Microsoft.VisualStudio.2022.BuildTools';
     Extra = @('--override', '--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended') }
)

Write-Host 'Checking what building Bosun needs:'
$missing = @()
foreach ($i in $items) {
  if (& $i.Ok) { Write-Host ('  {0,-34} found' -f $i.Name) }
  else { Write-Host ('  {0,-34} MISSING' -f $i.Name); $missing += $i }
}
if ($missing.Count -gt 0) {
  if ($Check) { Write-Host '(-Check: nothing installed.)'; exit 1 }
  if (-not (Have winget)) {
    Write-Host 'winget is not available. Install the missing items by hand: Git (git-scm.com), Rust (rustup.rs), Node (nodejs.org), Build Tools for Visual Studio (C++ workload).'
    exit 1
  }
  foreach ($i in $missing) {
    Write-Host ''
    Write-Host ("I would run:  winget install --id {0} -e {1}" -f $i.Id, ($i.Extra -join ' '))
    if (-not (Ask "Install $($i.Name)?")) { Write-Host 'Nothing more installed.'; exit 1 }
    winget install --id $i.Id -e --accept-package-agreements --accept-source-agreements @($i.Extra)
    if ($LASTEXITCODE -ne 0) { Write-Host "Installing $($i.Name) failed."; exit 1 }
    Refresh-Path
  }
} else {
  Write-Host 'Everything is there.'
  if ($Check) { exit 0 }
}

Write-Host ''
if (-not (Ask 'Build Bosun now (web UI, then the engine in release mode)? This takes several minutes.')) {
  Write-Host 'Done. Later: cd web; npm ci; npm run build; cd ..; cargo build --release -p bosun'
  exit 0
}
Push-Location web; npm ci --no-audit --no-fund; if ($LASTEXITCODE) { exit 1 }; npm run build; if ($LASTEXITCODE) { exit 1 }; Pop-Location
cargo build --release -p bosun
if ($LASTEXITCODE) { exit 1 }
Write-Host 'Built: target\release\bosun.exe'
