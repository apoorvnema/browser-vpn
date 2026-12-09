# Builds the helper into dist\browser-vpn-host.exe.
# Needs Go (winget install GoLang.Go).
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
Push-Location (Join-Path $root 'host')
try {
    $env:CGO_ENABLED = '0'
    # The proxy that runs inside the OpenVPN container (Linux), embedded in the helper.
    foreach ($arch in 'amd64', 'arm64') {
        $env:GOOS = 'linux'; $env:GOARCH = $arch
        go build -trimpath -ldflags '-s -w' -o "docker/socksd-$arch" ./cmd/socksd
        if ($LASTEXITCODE) { throw "socksd ($arch) build failed" }
    }
    $env:GOOS = 'windows'; $env:GOARCH = 'amd64'
    New-Item -ItemType Directory -Force (Join-Path $root 'dist') | Out-Null
    go build -trimpath -ldflags '-s -w' -o (Join-Path $root 'dist\browser-vpn-host.exe') .
    if ($LASTEXITCODE) { throw 'helper build failed' }
    Write-Host "Built dist\browser-vpn-host.exe"
}
finally {
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}
