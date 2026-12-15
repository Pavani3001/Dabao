# Builds and runs the VOSP/1 CDC transport HOST tests (Milestone 4D).
# Fake CDC device only; no USB, no board. Fails closed if the isolation scan
# cannot run. Exit codes: test result, 2 build, 3 isolation scan failed.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$exe = "tests/vault_cdc_host/test_vault_cdc.exe"
$objs = @("tests/vault_cdc_host/vault_proto.o", "tests/vault_cdc_host/vault_cdc_transport.o")
$flags = @("-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g", "-Iexamples/vaultos_usb")

& gcc @flags -c examples/vaultos_usb/vault_proto.c -o $objs[0]
if ($LASTEXITCODE -ne 0) { Write-Host "build failed (proto)"; exit 2 }
& gcc @flags -c examples/vaultos_usb/vault_cdc_transport.c -o $objs[1]
if ($LASTEXITCODE -ne 0) { Write-Host "build failed (transport)"; exit 2 }
& gcc @flags tests/vault_cdc_host/test_vault_cdc_host.c $objs -o $exe
if ($LASTEXITCODE -ne 0) { Write-Host "build failed (test)"; exit 2 }

# Isolation 1: the transport sources include no vault, crypto or hardware header.
$inc = Select-String -Path "examples/vaultos_usb/vault_cdc_transport.c", "examples/vaultos_usb/vault_cdc_transport.h" `
    -Pattern '#\s*include\s*[<"](vault_(keys|record|store|rram_adapter)|hardware/|bao|tusb)'
if ($inc) { $inc | ForEach-Object { Write-Host "forbidden include: $($_.Path):$($_.LineNumber)" }; exit 3 }

# Isolation 2: fail-closed symbol scan. The transport may reference only the
# parser entry points (and the compiler's own memcpy/memset).
if (-not (Get-Command nm -ErrorAction SilentlyContinue)) { Write-Host "isolation scan FAILED: nm not found"; exit 3 }
foreach ($o in $objs) {
    $defined = & nm $o 2>&1
    if ($LASTEXITCODE -ne 0 -or -not ($defined | Select-String 'vosp_')) {
        Write-Host "isolation scan FAILED: nm could not read $o"; exit 3
    }
}
$undef = & nm -u $objs[1] 2>&1
if ($LASTEXITCODE -ne 0) { Write-Host "isolation scan FAILED: nm -u error"; exit 3 }
$names = @($undef | ForEach-Object { ($_.ToString().Trim() -split '\s+')[-1] -replace '^_', '' })
$allowed = @('vosp_feed', 'vosp_init', 'memcpy', 'memset')
$unexpected = @($names | Where-Object { $_ -and ($allowed -notcontains $_) })
if ($unexpected.Count -gt 0) { Write-Host "transport references unexpected symbols: $($unexpected -join ', ')"; exit 3 }
$undefProto = & nm -u $objs[0] 2>&1
if ($LASTEXITCODE -ne 0 -or $undefProto) { Write-Host "parser has undefined symbols: $undefProto"; exit 3 }
Write-Host ("isolation scan: transport undefined symbols = [" + ($names -join ", ") + "], parser undefined = []")

& "./$exe"
$code = $LASTEXITCODE
Write-Host "exit code: $code"
exit $code
