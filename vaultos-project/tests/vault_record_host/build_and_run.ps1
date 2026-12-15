# Builds and runs the vault_record HOST SIMULATION tests (software AES/HMAC/TRNG).
# Not a hardware test. Run from anywhere; exits with the test exit code.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$exe = "tests/vault_record_host/test_vault_record.exe"
$args = @(
    "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g",
    "-Itests/vault_record_host/include",
    "-Isrc/bao1x/hardware_aes/include",
    "-Isrc/bao1x/hardware_sha/include",
    "-Isrc/bao1x/hardware_trng/include",
    "-Iexamples/vaultos_usb", "-Itests/hkdf_host", "-Itests/vault_record_host",
    "examples/vaultos_usb/vault_record.c",
    "examples/vaultos_usb/vault_keys.c",
    "src/bao1x/hardware_sha/hkdf.c",
    "tests/hkdf_host/hmac_sha256_reference.c",
    "tests/vault_record_host/aes_reference.c",
    "tests/vault_record_host/trng_reference.c",
    "tests/vault_record_host/test_vault_record_host.c",
    "-o", $exe)
& gcc @args
if ($LASTEXITCODE -ne 0) { Write-Host "build failed"; exit 2 }
& "./$exe"
$code = $LASTEXITCODE
Write-Host "exit code: $code"
exit $code
