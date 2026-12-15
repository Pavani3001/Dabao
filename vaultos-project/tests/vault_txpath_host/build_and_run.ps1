# Builds and runs the Batch 3D Stage 2 HOST tests for the USB TX path: the
# real firmware wiring (vault_app.c and the approved modules) against a
# three-stage fake CDC device (app ring -> 512-byte FIFO -> in-flight
# endpoint -> host) and simulated RRAM, with FIRMWARE presence rules.
# Known F1 failures are reported as XFAIL; an XPASS fails the run.
# Not a USB, TinyUSB or hardware test.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$exe = "tests/vault_txpath_host/test_vault_txpath.exe"
$mods = @("examples/vaultos_usb/vault_app.c", "examples/vaultos_usb/vault_cdc_transport.c",
    "examples/vaultos_usb/vault_proto.c", "examples/vaultos_usb/vault_proto2.c",
    "examples/vaultos_usb/vault_session.c", "examples/vaultos_usb/vault_store.c",
    "examples/vaultos_usb/vault_meta.c", "examples/vaultos_usb/vault_format.c",
    "examples/vaultos_usb/vault_presence.c", "examples/vaultos_usb/vault_repair.c")
$srcs = $mods + @(
    "examples/vaultos_usb/vault_record.c", "examples/vaultos_usb/vault_keys.c",
    "src/bao1x/hardware_sha/hkdf.c", "tests/hkdf_host/hmac_sha256_reference.c",
    "tests/vault_record_host/aes_reference.c", "tests/vault_record_host/trng_reference.c",
    "tests/vault_store_host/sim_rram.c", "tests/vault_repair_host/sha256_stream_reference.c",
    "tests/vault_txpath_host/test_vault_txpath_host.c")
$gccArgs = @("-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g", "-DVAULTOS_HOST_TEST",
    "-Itests/vault_record_host/include",
    "-Isrc/bao1x/hardware_aes/include", "-Isrc/bao1x/hardware_sha/include",
    "-Isrc/bao1x/hardware_trng/include", "-Iexamples/vaultos_usb", "-Itests/hkdf_host",
    "-Itests/vault_record_host", "-Itests/vault_store_host") + $srcs + @("-o", $exe)
& gcc @gccArgs
if ($LASTEXITCODE -ne 0) { Write-Host "build failed"; exit 2 }
if (-not (Get-Command nm -ErrorAction SilentlyContinue)) { Write-Host "safety scan FAILED: nm not found"; exit 3 }
$nmOut = & nm $exe 2>&1
if ($LASTEXITCODE -ne 0 -or -not ($nmOut | Select-String 'vault_app_init')) { Write-Host "safety scan FAILED: nm output unusable"; exit 3 }
if ($nmOut | Select-String -Pattern '\b_?rram_(read|write|write_page|erase_page)\b') { Write-Host "RRAM driver symbol linked"; exit 3 }
if ($nmOut | Select-String -Pattern '\b_?tud_|\b_?dcd_|\b_?tu_fifo') { Write-Host "TinyUSB symbol linked"; exit 3 }
Write-Host "safety scan: no physical RRAM driver or TinyUSB symbol in the host binary"
& "./$exe"
$code = $LASTEXITCODE
Write-Host "exit code: $code"
exit $code
