# Builds and runs the TRNG driver HOST SIMULATION tests (kept from earlier
# milestones, extended in 4G). trng.c is compiled into the test with mocked
# registers and FIFO; vault_record runs over it with the host AES and HMAC
# references. No hardware is touched and none of this validates real entropy.
# Exit codes: test result, 2 build failure.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$t = Join-Path $env:TEMP "trng_host_4g"
New-Item -ItemType Directory -Force $t | Out-Null
$strict = @("-std=gnu11", "-Wall", "-Wextra", "-O1", "-g")

# the test TU includes trng.c and the real headers (trng.h, sha.h, vault_*.h)
$testInc = @("-Isrc/bao1x/hardware_trng", "-Isrc/bao1x/hardware_trng/include",
    "-Isrc/bao1x/hardware_sha/include", "-Isrc/common/bao_base/include",
    "-Isrc/common/bao_stdlib/include", "-Isrc/bao1x/hardware_regs/include",
    "-Isrc/bao1x/hardware_aes/include", "-Isrc/sevs",
    "-Iexamples/vaultos_usb", "-Itests/hkdf_host", "-Itests/vault_record_host")
# the other units use the host platform stub, like the vault_record suite
$stubInc = @("-Itests/vault_record_host/include", "-Isrc/bao1x/hardware_aes/include",
    "-Isrc/bao1x/hardware_sha/include", "-Isrc/bao1x/hardware_trng/include",
    "-Iexamples/vaultos_usb", "-Itests/hkdf_host", "-Itests/vault_record_host")

$objs = @()
foreach ($src in @("examples/vaultos_usb/vault_record.c", "examples/vaultos_usb/vault_keys.c",
                   "src/bao1x/hardware_sha/hkdf.c", "tests/hkdf_host/hmac_sha256_reference.c",
                   "tests/vault_record_host/aes_reference.c")) {
    $o = Join-Path $t (([IO.Path]::GetFileNameWithoutExtension($src)) + ".o")
    & gcc @strict -Werror @stubInc -c $src -o $o
    if ($LASTEXITCODE -ne 0) { Write-Host "build failed: $src"; exit 2 }
    $objs += $o
}
& gcc @strict @testInc tests/trng_host/test_trng_host.c @objs -o "$t/trng_t.exe"
if ($LASTEXITCODE -ne 0) { Write-Host "build failed: test"; exit 2 }
& "$t/trng_t.exe"
$code = $LASTEXITCODE
Write-Host "exit code: $code"
Remove-Item -Recurse -Force $t
exit $code
