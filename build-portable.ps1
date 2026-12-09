param(
    [string]$NpcapInstaller,
    [string]$RuijieClient,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'dist/FuckNet Windows x64'),
    [string]$TargetDirectory = (Join-Path $PSScriptRoot 'target')
)

$ErrorActionPreference = 'Stop'
$manifest = Join-Path $PSScriptRoot 'Cargo.toml'
$target = [System.IO.Path]::GetFullPath($TargetDirectory)
$release = Join-Path $target 'x86_64-pc-windows-msvc/release'
$output = $OutputDirectory

Push-Location -LiteralPath $PSScriptRoot
try {
    cargo build --locked --release --target x86_64-pc-windows-msvc --target-dir $target --manifest-path $manifest --features config-ui
    if ($LASTEXITCODE -ne 0) { throw 'Rust release build failed' }
} finally {
    Pop-Location
}

New-Item -ItemType Directory -Force $output | Out-Null
Copy-Item -LiteralPath (Join-Path $release 'core.exe') -Destination $output
Copy-Item -LiteralPath (Join-Path $release 'fucknet.exe') -Destination (Join-Path $output 'FuckNet.exe')

if ($RuijieClient) {
    Copy-Item -LiteralPath $RuijieClient -Destination (Join-Path $output '8021x.exe')
}

if ($NpcapInstaller) {
    $package = Get-Item -LiteralPath $NpcapInstaller
    $signature = Get-AuthenticodeSignature -LiteralPath $package.FullName
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Nmap') {
        throw 'The supplied Npcap installer does not have a valid Nmap signature.'
    }
    Copy-Item -LiteralPath $package.FullName -Destination (Join-Path $output 'npcap.exe')
}

Write-Output $output
