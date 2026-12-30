# Build Polygate from source (Windows) - layout like the shipped portable zip.
# Produces .\out\ with polygate-desktop + polygate-backend exes, ui\,
# psiphon\, agent\2.7.0\ (OpenCode), aether\windows-x86_64\ (+pt\).
# Output exes are self-signed by default (CN=Polygate, like shipped
# builds; not CA-trusted, SmartScreen still warns). -NoSign skips,
# -Sign is explicit default. Optional NSIS:  .\build.ps1 -Installer
# Prerequisites: Rust MSVC (rustup.rs), VS Build Tools "Desktop
# development with C++" + Windows SDK, WebView2 Runtime, Bun or Node LTS.
# For -Installer also: cargo install tauri-cli --version ^2
param([switch]$Installer, [switch]$Sign, [switch]$NoSign)
if ($Sign -and $NoSign) { throw "Use only one of -Sign / -NoSign" }
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$V = "0.8.0-beta.3"
function Step($Name, $Block) { Write-Host "==> $Name"; & $Block; if ($LASTEXITCODE -ne 0) { throw "$Name failed (exit $LASTEXITCODE)" } }
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw "cargo not found. Install Rust (MSVC) from https://rustup.rs and reopen terminal." }
if (-not (Get-Command rustup -ErrorAction SilentlyContinue)) { throw "rustup not found. Install Rust via https://rustup.rs (rustup is required so this script can auto-install the host target) and reopen terminal." }
$hostTarget = ((rustc -vV) | Where-Object { $_ -match '^host: ' }) -replace '^host: ', ''
if (-not $hostTarget) { throw "Could not determine host target from 'rustc -vV'. Install a toolchain first: rustup toolchain install stable" }
Step "rustup target add $hostTarget" { rustup target add $hostTarget }

# Sidecars: Psiphon + Aether ship in source; verify hashes.
function Check-Hash($File, $Expected) {
    if (-not (Test-Path $File)) { throw "Missing sidecar: $File (source archive incomplete? re-download)" }
    $h = (Get-FileHash $File -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $Expected) { throw "Sidecar hash mismatch: $File`n  got $h`n  pin $Expected" }
}
Check-Hash resources\psiphon\psiphon-tunnel-core-windows-i686.exe 1e211bdd7a584faa9f9bad345595ed57249e6b867d17bb5da4c70a6f0e041db4
Check-Hash resources\aether\windows-x86_64\aether.exe 53b05e7e1e0ea115cede0da114a12556179b37747feaab6ed2c26fda60772692
Check-Hash resources\aether\windows-x86_64\pt\psiphon-tunnel-core.exe b59a0adf45ff697178ead62b82986d8d958dd75dff9df0680686dc05116e47a1
Check-Hash resources\aether\windows-x86_64\pt\lyrebird.exe a829d460bdfa9c21e124f093a7ed7e8baaabfb96c153b478a9428ef409ee5c41

# OpenCode 2.7.0 binary is NOT in source (274 MB); fetch pinned npm pkg.
$oc = "resources\opencode\2.7.0\opencode.exe"
if (-not (Test-Path $oc)) {
    Write-Host "==> downloading OpenCode 2.7.0 (pinned npm package)"
    $tgz = Join-Path $env:TEMP "cli-windows-x64-2.7.0.tgz"
    Invoke-WebRequest "https://registry.npmjs.org/@opencode/cli-windows-x64/-/cli-windows-x64-2.7.0.tgz" -OutFile $tgz
    $tmp = Join-Path $env:TEMP "opencode-2.7.0-extract"
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    New-Item -ItemType Directory -Force $tmp | Out-Null
    tar -xzf $tgz -C $tmp
    Copy-Item "$tmp\package\bin\opencode.exe" $oc -Force
}
Check-Hash $oc c5b30f63511b44e04f3d1c4a5474ee03133e2549047032f932d9e7cb4f121522

# Wasm modules ship in source; only regenerate if missing.
foreach ($w in @("desktop-tauri\frontend\src\api-wasm\api_rs_bg.wasm","desktop-tauri\frontend\src\agent-logic-wasm\agent_logic_rs_bg.wasm")) {
    if (-not (Test-Path $w)) { throw "Missing $w - install wasm-bindgen-cli 0.2.130 + wasm32 target and regenerate (see README-BUILD.md), or re-download source." }
}

# Frontend -> desktop-tauri\frontend\dist (embedded in desktop exe, copied to out\ui)
Push-Location desktop-tauri\frontend
try {
    if (Get-Command bun -ErrorAction SilentlyContinue) {
        Step "frontend install (bun)" { bun install }
        Step "frontend build (bun)" { bun run build }
    } elseif (Get-Command npm -ErrorAction SilentlyContinue) {
        Step "frontend install (npm)" { npm install }
        Step "frontend build (npm)" { npm run build }
    } else { throw "Neither bun nor npm found. Install Bun (https://bun.sh) or Node LTS." }
} finally { Pop-Location }
if (-not (Test-Path desktop-tauri\frontend\dist\index.html)) { throw "frontend build produced no dist\index.html" }

Step "backend (cargo release)" { cargo build --release --locked --manifest-path backend-rs\Cargo.toml }
if ($Installer) {
    if (-not (Get-Command cargo-tauri -ErrorAction SilentlyContinue)) { throw "cargo-tauri not found: cargo install tauri-cli --version ^2" }
    Push-Location desktop-tauri
    try { Step "desktop + NSIS (cargo tauri)" { cargo tauri build --bundles nsis } } finally { Pop-Location }
} else {
    Step "desktop (cargo release)" { cargo build --release --locked --manifest-path desktop-tauri\src-tauri\Cargo.toml }
}

# Collect out\ like shipped zip root
$out = "out"
foreach ($d in @("$out\psiphon","$out\agent\2.7.0","$out\aether\windows-x86_64\pt","$out\aether\LICENSES\windows-x86_64")) { New-Item -ItemType Directory -Force $d | Out-Null }
Copy-Item backend-rs\target\release\backend-rs.exe "$out\polygate-backend-$V-windows-x86_64.exe" -Force
Copy-Item desktop-tauri\src-tauri\target\release\polygate-desktop.exe "$out\polygate-desktop-$V-windows-x86_64.exe" -Force
if (Test-Path desktop-tauri\src-tauri\target\release\WebView2Loader.dll) { Copy-Item desktop-tauri\src-tauri\target\release\WebView2Loader.dll $out\ -Force }
if (Test-Path $out\ui) { Remove-Item $out\ui -Recurse -Force }
Copy-Item desktop-tauri\frontend\dist $out\ui -Recurse -Force
Copy-Item resources\psiphon\psiphon-tunnel-core-windows-i686.exe,resources\psiphon\psiphon.json,resources\psiphon\server-list.dat,resources\psiphon\LICENSE,resources\psiphon\README.md,resources\psiphon\sha256.txt $out\psiphon\ -Force
Copy-Item resources\opencode\2.7.0\opencode.exe,resources\opencode\2.7.0\manifest.json,resources\opencode\2.7.0\package.json $out\agent\2.7.0\ -Force
Copy-Item resources\opencode\LICENSE,resources\opencode\README.md,resources\opencode\sha256.txt $out\agent\ -Force
Copy-Item resources\aether\windows-x86_64\aether.exe,resources\psiphon\psiphon.json,resources\psiphon\server-list.dat $out\aether\windows-x86_64\ -Force
Copy-Item resources\aether\windows-x86_64\pt\psiphon-tunnel-core.exe,resources\aether\windows-x86_64\pt\lyrebird.exe $out\aether\windows-x86_64\pt\ -Force
Copy-Item resources\aether\LICENSE,resources\aether\README.md,resources\aether\sha256.txt $out\aether\ -Force
Copy-Item resources\aether\LICENSES\windows-x86_64\* $out\aether\LICENSES\windows-x86_64\ -Force
if ($Installer) {
    $setup = Get-ChildItem desktop-tauri\src-tauri\target\release\bundle\nsis\*-setup.exe | Select-Object -First 1
    if ($setup) { Copy-Item $setup.FullName $out\ -Force }
}

# --- Self-signing (default on; -NoSign to skip, -Sign explicit) ---
# Creates/reuses a self-signed CodeSigningCert in Cert:\CurrentUser\My,
# signs the given exes (DigiCert RFC3161 timestamp if reachable),
# verifies each signature and exports the .cer beside them.
# NOTE: self-signed is NOT CA-trusted - SmartScreen will still warn
# unless the exported .cer is imported into Trusted Root/Publisher.
function Sign-Outputs($Files, $CertName, $CerPath) {
    $cert = Get-ChildItem Cert:\CurrentUser\My |
        Where-Object { $_.Subject -eq "CN=$CertName" -and $_.HasPrivateKey -and
            $_.NotAfter -gt (Get-Date) -and
            ($_.EnhancedKeyUsageList.ObjectId -contains "1.3.6.1.5.5.7.3.3") } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) {
        Write-Host "==> creating self-signed code-signing certificate CN=$CertName"
        $cert = New-SelfSignedCertificate -Type CodeSigningCert `
            -Subject "CN=$CertName" -CertStoreLocation Cert:\CurrentUser\My `
            -NotAfter (Get-Date).AddYears(5)
    } else {
        Write-Host "==> reusing code-signing certificate CN=$CertName ($($cert.Thumbprint))"
    }
    Export-Certificate -Cert $cert -FilePath $CerPath -Force | Out-Null
    foreach ($f in $Files) {
        $sig = $null
        try {
            $sig = Set-AuthenticodeSignature -FilePath $f -Certificate $cert `
                -HashAlgorithm SHA256 `
                -TimestampServer "http://timestamp.digicert.com" -ErrorAction Stop
        } catch {
            Write-Warning "timestamp server unreachable for $f - signing without timestamp"
            $sig = Set-AuthenticodeSignature -FilePath $f -Certificate $cert `
                -HashAlgorithm SHA256
        }
        $check = Get-AuthenticodeSignature -FilePath $f
        if (-not $check.SignerCertificate -or
            $check.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or
            $check.Status -in @("NotSigned","HashMismatch")) {
            throw "Signing verification failed for $f (status: $($check.Status))"
        }
        # Status NotTrusted/UnknownError is expected for a self-signed
        # cert not imported into Trusted Root - signature itself is valid.
        Write-Host "    signed $f (status: $($check.Status), signer CN=$CertName)"
    }
    Write-Host "    certificate exported: $CerPath"
    Write-Host "    NOTE: self-signed, not CA-trusted - SmartScreen warns unless the .cer is imported (Trusted Root + Trusted Publisher)."
}

if (-not $NoSign) {
    $toSign = Get-ChildItem "$out\*.exe" | ForEach-Object { $_.FullName }
    Sign-Outputs $toSign "Polygate" "$out\Polygate-self-signed-codesign.cer"
    Write-Host "`nDone (self-signed). Run: .\out\polygate-desktop-$V-windows-x86_64.exe"
} else {
    Write-Host "`nDone (unsigned, -NoSign). Run: .\out\polygate-desktop-$V-windows-x86_64.exe"
}
Get-ChildItem $out | ForEach-Object { "  $($_.Name)" }
