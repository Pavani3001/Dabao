# Builds and runs the vault_keys binding HOST test (Batch 1 R2). Not hardware.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$exe = "tests/vault_keys_host/test_vault_keys_binding.exe"
& gcc -std=c11 -Wall -Wextra -Werror -O1 -g -Itests/vault_record_host/include -Isrc/bao1x/hardware_sha/include -Iexamples/vaultos_usb -Itests/hkdf_host `
    tests/vault_keys_host/test_vault_keys_binding_host.c examples/vaultos_usb/vault_keys.c tests/hkdf_host/hmac_sha256_reference.c src/bao1x/hardware_sha/hkdf.c -o $exe
if ($LASTEXITCODE -ne 0) { Write-Host "build failed"; exit 2 }
& "./$exe"
$code = $LASTEXITCODE
Write-Host "exit code: $code"
exit $code