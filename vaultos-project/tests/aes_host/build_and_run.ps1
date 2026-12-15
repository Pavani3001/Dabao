# Builds and runs the AES driver HOST SIMULATION tests (Milestone 4F).
# The real aes.c is compiled against a register stub; no hardware is touched.
# Exit codes: test result, 2 build, 4 success-path digest differs from the
# original (HEAD) driver.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$t = Join-Path $env:TEMP "aes_host_4f"
New-Item -ItemType Directory -Force $t | Out-Null
$inc = @("-Itests/aes_host/include", "-Isrc/bao1x/hardware_aes/include", "-Isrc/bao1x/hardware_sha/include",
         "-Isrc/bao1x/hardware_trng/include", "-Iexamples/vaultos_usb", "-Itests/hkdf_host",
         "-Itests/vault_record_host", "-Itests/aes_host")
$strict = @("-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g")

# 1. driver tests (new aes.c)
& gcc @strict @inc src/bao1x/hardware_aes/aes.c tests/aes_host/aes_sim.c tests/aes_host/test_aes_timeout_host.c -o "$t/aes_t.exe"
if ($LASTEXITCODE -ne 0) { Write-Host "build failed (driver tests)"; exit 2 }
& "$t/aes_t.exe"
$code1 = $LASTEXITCODE
Write-Host "driver tests exit code: $code1"

# 2. caller propagation: vault_record over the real driver
& gcc @strict @inc src/bao1x/hardware_aes/aes.c tests/aes_host/aes_sim.c tests/aes_host/test_aes_caller_host.c `
    examples/vaultos_usb/vault_record.c examples/vaultos_usb/vault_keys.c src/bao1x/hardware_sha/hkdf.c `
    tests/hkdf_host/hmac_sha256_reference.c tests/vault_record_host/trng_reference.c -o "$t/caller_t.exe"
if ($LASTEXITCODE -ne 0) { Write-Host "build failed (caller test)"; exit 2 }
& "$t/caller_t.exe"
$code2 = $LASTEXITCODE
Write-Host "caller tests exit code: $code2"

# 3. success path must be byte-for-byte unchanged versus the original driver
git show HEAD:src/bao1x/hardware_aes/aes.c | Set-Content -Encoding ascii "$t/aes_orig.c"
$dig = @("-std=c11", "-O1", "-DDIGEST_ONLY", "-Wno-unused-function")
& gcc @dig @inc "$t/aes_orig.c" tests/aes_host/aes_sim.c tests/aes_host/test_aes_timeout_host.c -o "$t/dig_orig.exe"
if ($LASTEXITCODE -ne 0) { Write-Host "build failed (original driver digest)"; exit 2 }
& gcc @dig @inc src/bao1x/hardware_aes/aes.c tests/aes_host/aes_sim.c tests/aes_host/test_aes_timeout_host.c -o "$t/dig_new.exe"
if ($LASTEXITCODE -ne 0) { Write-Host "build failed (new driver digest)"; exit 2 }
$d1 = & "$t/dig_orig.exe"
$d2 = & "$t/dig_new.exe"
Write-Host "original driver: $d1"
Write-Host "new driver     : $d2"
if ($d1 -ne $d2 -or -not $d1) { Write-Host "SUCCESS-PATH DIGEST MISMATCH"; exit 4 }
Write-Host "success-path digest identical"

Remove-Item -Recurse -Force $t
if ($code1 -ne 0 -or $code2 -ne 0) { exit 1 }
exit 0
