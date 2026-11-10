# Project: Safe Massage
# Author:  AMISEF
# Company: AMISEF STUDIO
# License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
#
# Windows twin of scripts/build.sh.
#
#   .\scripts\build.ps1                 # server for this machine
#   .\scripts\build.ps1 linux/amd64     # cross-compile for a Linux server
param([string]$Target = "")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$version = $env:SAFEMASSAGE_VERSION
if (-not $version) { $version = (git describe --tags --always --dirty 2>$null); if (-not $version) { $version = "dev" } }
$commit = (git rev-parse --short HEAD 2>$null); if (-not $commit) { $commit = "none" }
$date = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$pkg = "github.com/AMISEF/safe-massage/internal/buildinfo"
$ldflags = "-s -w -X $pkg.Version=$version -X $pkg.Commit=$commit -X $pkg.Date=$date"
if (-not $env:GOFLAGS) { $env:GOFLAGS = "-mod=vendor" }

Write-Host "[*] WebAssembly core ($version)"
New-Item -ItemType Directory -Force webapp\static\wasm | Out-Null
$env:GOOS = "js"; $env:GOARCH = "wasm"
go build -trimpath -ldflags $ldflags -o webapp\static\wasm\messenger.wasm .\cmd\messenger-wasm
if ($LASTEXITCODE -ne 0) { exit 1 }
Remove-Item Env:GOOS, Env:GOARCH

$goroot = (go env GOROOT)
$exec = @("$goroot\lib\wasm\wasm_exec.js", "$goroot\misc\wasm\wasm_exec.js") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exec) { throw "wasm_exec.js not found under $goroot" }
Copy-Item $exec webapp\static\wasm\wasm_exec.js -Force

$out = "dist\safemassage-server"
if ($Target) {
  $parts = $Target.Split("/")
  $env:GOOS = $parts[0]; $env:GOARCH = $parts[1]
  $out = "dist\safemassage-server-$($parts[0])-$($parts[1])"
}
if ((go env GOOS) -eq "windows") { $out = "$out.exe" }

Write-Host "[*] Server -> $out"
New-Item -ItemType Directory -Force dist | Out-Null
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags $ldflags -o $out .\cmd\safemassage-server
if ($LASTEXITCODE -ne 0) { exit 1 }
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
Write-Host "[+] Done."
