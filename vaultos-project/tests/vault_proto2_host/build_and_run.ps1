# Builds and runs the vault_meta / vault_format HOST SIMULATION tests (Batch 1 R2).
# Not a hardware test. Fails closed if a physical RRAM symbol is referenced.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$exe = "tests/vault_proto2_host/test_vault_proto2.exe"
$mods = @("examples/vaultos_usb/vault_store.c", "examples/vaultos_usb/vault_meta.c", "examples/vaultos_usb/vault_format.c", "examples/vaultos_usb/vault_session.c", "examples/vaultos_usb/vault_presence.c", "examples/vaultos_usb/vault_repair.c", "examples/vaultos_usb/vault_proto2.c", "examples/vaultos_usb/vault_cdc_transport.c", "examples/vaultos_usb/vault_proto.c")
$srcs = $mods + @(
    "examples/vaultos_usb/vault_record.c",
    "examples/vaultos_usb/vault_keys.c",
    "src/bao1x/hardware_sha/hkdf.c",
    "tests/hkdf_host/hmac_sha256_reference.c",
    "tests/vault_record_host/aes_reference.c",
    "tests/vault_record_host/trng_reference.c",
    "tests/vault_store_host/sim_rram.c",
    "tests/vault_repair_host/sha256_stream_reference.c",
    "tests/vault_proto2_host/test_vault_proto2_host.c")
$gccArgs = @("-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g", "-DVAULTOS_HOST_TEST", "-DVAULTOS_SIM_ERASED_FF",
    "-Itests/vault_record_host/include",
    "-Isrc/bao1x/hardware_aes/include", "-Isrc/bao1x/hardware_sha/include",
    "-Isrc/bao1x/hardware_trng/include",
    "-Iexamples/vaultos_usb", "-Itests/hkdf_host",
    "-Itests/vault_record_host", "-Itests/vault_store_host") + $srcs + @("-o", $exe)
& gcc @gccArgs
if ($LASTEXITCODE -ne 0) { Write-Host "build failed"; exit 2 }
$hits = Select-String -Path ($srcs + @("examples/vaultos_usb/vault_meta.h", "examples/vaultos_usb/vault_format.h", "examples/vaultos_usb/vault_session.h", "examples/vaultos_usb/vault_proto2.h", "examples/vaultos_usb/vault_layout.h")) `
    -Pattern '#\s*include\s*[<"]hardware/rram\.h|(?<![A-Za-z0-9_])rram_(read|write|write_page|erase_page)\s*\('
if ($hits) { $hits | ForEach-Object { Write-Host "RRAM reference: $($_.Path):$($_.LineNumber)" }; exit 3 }
if (-not (Get-Command nm -ErrorAction SilentlyContinue)) { Write-Host "safety scan FAILED: nm not found"; exit 3 }
$nmOut = & nm $exe 2>&1
if ($LASTEXITCODE -ne 0 -or -not $nmOut -or -not ($nmOut | Select-String 'vosp2_feed')) { Write-Host "safety scan FAILED: nm output unusable"; exit 3 }
if ($nmOut | Select-String -Pattern '\b_?rram_(read|write|write_page|erase_page)\b') { Write-Host "RRAM driver symbol linked"; exit 3 }
Write-Host "safety scan: no physical RRAM driver reference in sources or binary"
& "./$exe"
$code = $LASTEXITCODE
Write-Host "exit code: $code"
exit $code