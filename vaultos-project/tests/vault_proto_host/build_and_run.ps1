# Builds and runs the VOSP/1 protocol HOST tests (Milestone 4C).
# Fake transport only; no hardware. Fails closed if the isolation scan cannot
# run. Exit codes: test result, 2 build, 3 isolation scan failed.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$exe = "tests/vault_proto_host/test_vault_proto.exe"
$obj = "tests/vault_proto_host/vault_proto.o"
$flags = @("-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g", "-Iexamples/vaultos_usb")

& gcc @flags -c examples/vaultos_usb/vault_proto.c -o $obj
if ($LASTEXITCODE -ne 0) { Write-Host "build failed (module)"; exit 2 }
& gcc @flags tests/vault_proto_host/test_vault_proto_host.c $obj -o $exe
if ($LASTEXITCODE -ne 0) { Write-Host "build failed (test)"; exit 2 }

# Isolation 1: the module source includes no vault/crypto/hardware header.
$inc = Select-String -Path "examples/vaultos_usb/vault_proto.c", "examples/vaultos_usb/vault_proto.h" `
    -Pattern '#\s*include\s*[<"](vault_(keys|record|store|rram_adapter)|hardware/|bao)'
if ($inc) { $inc | ForEach-Object { Write-Host "forbidden include: $($_.Path):$($_.LineNumber)" }; exit 3 }

# Isolation 2: the compiled module has no undefined reference to any vault,
# storage, crypto, TRNG or RRAM symbol. Fails closed if nm cannot inspect it.
if (-not (Get-Command nm -ErrorAction SilentlyContinue)) { Write-Host "isolation scan FAILED: nm not found"; exit 3 }
$defined = & nm $obj 2>&1
if ($LASTEXITCODE -ne 0 -or -not ($defined | Select-String 'vosp_feed')) {
    Write-Host "isolation scan FAILED: nm could not read the module"; exit 3
}
$undef = & nm -u $obj 2>&1
if ($LASTEXITCODE -ne 0) { Write-Host "isolation scan FAILED: nm -u error"; exit 3 }
$bad = $undef | Select-String -Pattern 'vault_|rram|aes_|hmac|sha|trng|hkdf|hardware|usb|tud_|tusb'
if ($bad) { Write-Host "module references forbidden symbols:"; $bad; exit 3 }
Write-Host ("isolation scan: undefined symbols of vault_proto.o = [" + (($undef | ForEach-Object { $_.ToString().Trim() }) -join ", ") + "]")

& "./$exe"
$code = $LASTEXITCODE
Write-Host "exit code: $code"
exit $code
