# Builds and runs the vault_store HOST SIMULATION tests (Milestone 4A / 4A.1).
# Not a hardware test. Also verifies that no physical RRAM driver symbol or
# header is referenced. Exits with the test exit code
# (2 build, 3 safety scan failed or could not run).
#
# vault_store.c is #included by the test file (white-box access to its static
# bounds checks), so it is scanned here but not compiled as a separate unit.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$exe = "tests/vault_store_host/test_vault_store.exe"
$scanOnly = @("examples/vaultos_usb/vault_store.c")
$srcs = @(
    "examples/vaultos_usb/vault_record.c",
    "examples/vaultos_usb/vault_keys.c",
    "src/bao1x/hardware_sha/hkdf.c",
    "tests/hkdf_host/hmac_sha256_reference.c",
    "tests/vault_record_host/aes_reference.c",
    "tests/vault_record_host/trng_reference.c",
    "tests/vault_store_host/sim_rram.c",
    "tests/vault_store_host/test_vault_store_host.c")
$gccArgs = @("-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g",
    "-Itests/vault_record_host/include",
    "-Isrc/bao1x/hardware_aes/include", "-Isrc/bao1x/hardware_sha/include",
    "-Isrc/bao1x/hardware_trng/include",
    "-Iexamples/vaultos_usb", "-Itests/hkdf_host",
    "-Itests/vault_record_host", "-Itests/vault_store_host") + $srcs + @("-o", $exe)
& gcc @gccArgs
if ($LASTEXITCODE -ne 0) { Write-Host "build failed"; exit 2 }

# Safety scan 1: no source in this milestone includes the RRAM driver header
# or calls a physical RRAM function.
$hits = Select-String -Path ($srcs + $scanOnly + @("tests/vault_store_host/sim_rram.h", "examples/vaultos_usb/vault_store.h", "examples/vaultos_usb/vault_layout.h")) `
    -Pattern '#\s*include\s*[<"]hardware/rram\.h|(?<![A-Za-z0-9_])rram_(read|write|write_page|erase_page)\s*\('
if ($hits) { $hits | ForEach-Object { Write-Host "RRAM reference: $($_.Path):$($_.LineNumber)" }; exit 3 }

# Safety scan 2: no physical RRAM driver symbol in the linked binary. This
# FAILS CLOSED: if nm is missing, errors, or produces no recognisable symbol
# listing, the run is aborted instead of passing silently.
if (-not (Get-Command nm -ErrorAction SilentlyContinue)) {
    Write-Host "safety scan FAILED: nm not found, cannot inspect the binary"; exit 3
}
$nmOut = & nm $exe 2>&1
$nmRc = $LASTEXITCODE
if ($nmRc -ne 0 -or -not $nmOut) {
    Write-Host "safety scan FAILED: nm returned $nmRc or no output"; exit 3
}
# Sanity: the listing must contain symbols we know are in the binary.
if (-not ($nmOut | Select-String -Pattern 'sim_rram_write_page') -or
    -not ($nmOut | Select-String -Pattern 'vault_store_put')) {
    Write-Host "safety scan FAILED: nm output does not look like the test binary"; exit 3
}
$syms = $nmOut | Select-String -Pattern '\b_?rram_(read|write|write_page|erase_page)\b'
if ($syms) { Write-Host "RRAM driver symbol linked:"; $syms; exit 3 }
Write-Host "safety scan: no physical RRAM driver reference in sources or binary"

& "./$exe"
$code = $LASTEXITCODE
Write-Host "exit code: $code"
exit $code
