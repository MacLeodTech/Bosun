<#
.SYNOPSIS
  Install a released Bosun binary on Windows: download it, check it, and put it on your PATH. Nothing is built.
.DESCRIPTION
  After asking you, it
    1. downloads SHA256SUMS and the .zip for this machine from the GitHub release (the latest unless -Version),
    2. refuses to go on unless the zip's SHA-256 matches SHA256SUMS,
    3. if `cosign` is installed, also checks the release signature (docs\releases-verify.md),
    4. copies bosun.exe to the install folder (default %LOCALAPPDATA%\Programs\Bosun), and, if you agree, adds that
       folder to your user PATH.
  It needs no administrator rights. Read it before you run it.
  A checksum from the same place as the file guards against a damaged download, not a hijacked release: the cosign
  check is the one that proves the file came from this repository's release workflow.
  -Version vX.Y.Z   a specific release        -Dir PATH   another install folder        -Yes   do not ask
#>
param([string]$Version = 'latest', [string]$Dir = (Join-Path $env:LOCALAPPDATA 'Programs\Bosun'), [switch]$Yes)
$ErrorActionPreference = 'Stop'
$repo = if ($env:BOSUN_REPO) { $env:BOSUN_REPO } else { 'MacLeodTech/Bosun' }
$base = if ($env:BOSUN_RELEASE_BASE) { $env:BOSUN_RELEASE_BASE } else { "https://github.com/$repo/releases" }
function Ask([string]$q) { if ($Yes) { return $true }; (Read-Host "$q [y/N]") -match '^(y|yes)$' }

$target = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'x86_64-pc-windows-msvc' }
  'ARM64' { 'aarch64-pc-windows-msvc' }
  default { throw "no release binary for $($env:PROCESSOR_ARCHITECTURE). Build from source: scripts\setup.ps1" }
}
$url = if ($Version -eq 'latest') { "$base/latest/download" } else { "$base/download/$Version" }
$work = Join-Path ([IO.Path]::GetTempPath()) ("bosun-" + [Guid]::NewGuid())
New-Item -ItemType Directory $work | Out-Null
try {
  try { Invoke-WebRequest "$url/SHA256SUMS" -OutFile "$work\SHA256SUMS" -UseBasicParsing }
  catch { throw "could not download $url/SHA256SUMS (is there a release yet?)" }
  $line = Get-Content "$work\SHA256SUMS" | Where-Object { $_ -match "\s\*?bosun-\S*-$([regex]::Escape($target))\.zip$" } | Select-Object -First 1
  if (-not $line) { throw "SHA256SUMS lists no archive for $target" }
  $want = ($line -split '\s+')[0].ToLower(); $file = (($line -split '\s+')[-1]).TrimStart('*')
  $cosign = Get-Command cosign -ErrorAction SilentlyContinue

  Write-Host 'Bosun installer'
  Write-Host "  release:   $Version ($file)"
  Write-Host "  from:      $url"
  Write-Host ("  checks:    SHA-256 against SHA256SUMS" + $(if ($cosign) { ', and the cosign signature' } else { ' (cosign is not installed, so the signature is not checked)' }))
  Write-Host "  installs:  $Dir\bosun.exe   (no administrator rights; the PATH is changed only if you agree)"
  if (-not (Ask 'Go ahead?')) { Write-Host 'Nothing was done.'; exit 1 }

  Invoke-WebRequest "$url/$file" -OutFile "$work\$file" -UseBasicParsing
  $got = (Get-FileHash "$work\$file" -Algorithm SHA256).Hash.ToLower()
  if ($got -ne $want) { throw "checksum mismatch for ${file}: expected $want, got $got. Nothing was installed." }
  Write-Host "checksum ok: $got"

  if ($cosign) {
    Invoke-WebRequest "$url/SHA256SUMS.sigstore.json" -OutFile "$work\SHA256SUMS.sigstore.json" -UseBasicParsing
    & cosign verify-blob --certificate-identity-regexp "https://github.com/$repo/\.github/workflows/release\.yml@refs/tags/v.*" `
      --certificate-oidc-issuer https://token.actions.githubusercontent.com --bundle "$work\SHA256SUMS.sigstore.json" "$work\SHA256SUMS" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'the signature on SHA256SUMS did not verify. Nothing was installed.' }
    Write-Host "signature ok (signed by this repository's release workflow)"
  }

  Expand-Archive "$work\$file" -DestinationPath "$work\x"
  $exe = Get-ChildItem "$work\x" -Recurse -Filter bosun.exe | Select-Object -First 1
  if (-not $exe) { throw 'the archive holds no bosun.exe' }
  New-Item -ItemType Directory -Force $Dir | Out-Null
  Copy-Item $exe.FullName "$Dir\bosun.exe" -Force
  & "$Dir\bosun.exe" --version

  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (($userPath -split ';') -notcontains $Dir) {
    if (Ask "Add $Dir to your user PATH?") {
      [Environment]::SetEnvironmentVariable('Path', ($userPath.TrimEnd(';') + ";$Dir"), 'User')
      Write-Host 'Added. Open a new terminal to use `bosun`.'
    } else { Write-Host "Not added. Run it as $Dir\bosun.exe" }
  }
  Write-Host 'Installed. Next: bosun doctor'
} finally { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
