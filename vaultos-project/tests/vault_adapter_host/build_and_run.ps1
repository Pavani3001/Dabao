# Builds and runs the vault_rram_adapter HOST tests (Milestone 4B).
# The SDK RRAM driver (rram.c) is NOT compiled or linked; the driver entry
# points are recording stubs inside the test. No hardware is touched.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$exe = "tests/vault_adapter_host/test_vault_adapter.exe"
$gccArgs = @("-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g",
    "-Itests/vault_record_host/include",
    "-Isrc/bao1x/hardware_rram/include",
    "-Iexamples/vaultos_usb",
    "examples/vaultos_usb/vault_rram_adapter.c",
    "tests/vault_adapter_host/test_vault_adapter_host.c",
    "-o", $exe)
& gcc @gccArgs
if ($LASTEXITCODE -ne 0) { Write-Host "build failed"; exit 2 }
& "./$exe"
$code = $LASTEXITCODE
Write-Host "exit code: $code"
exit $code
