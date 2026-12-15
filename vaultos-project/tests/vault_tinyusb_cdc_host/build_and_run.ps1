# Builds and runs the Batch 3D Stage 7B HOST tests that compile the real
# TinyUSB CDC class driver and FIFO (third_party/tinyusb) with a fake
# usbd/DCD layer and the real VaultOS transport. Built twice: the VaultOS
# scrub setting (CFG_TUD_CDC_SCRUB=1, CFG_TUD_CDC_SCRUB_EPIN=1) and the
# upstream default (0/0). Not a USB, controller or hardware test.
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$t = "tests/vault_tinyusb_cdc_host"
$srcs = @("$t/test_tinyusb_cdc_host.c", "$t/cb_hooks.c", "third_party/tinyusb/src/common/tusb_fifo.c",
    "examples/vaultos_usb/vault_cdc_transport.c", "examples/vaultos_usb/vault_proto.c")
$rc = 0
foreach ($v in @(@{n = "scrub"; s = 1; e = 1 }, @{n = "upstream"; s = 0; e = 0 })) {
    $exe = "$t/test_tinyusb_cdc_$($v.n).exe"
    $gccArgs = @("-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-O1", "-g",
        "-DCFG_TUD_CDC_SCRUB=$($v.s)", "-DCFG_TUD_CDC_SCRUB_EPIN=$($v.e)",
        "-I$t", "-Ithird_party/tinyusb/src", "-Iexamples/vaultos_usb") + $srcs + @("-o", $exe)
    & gcc @gccArgs
    if ($LASTEXITCODE -ne 0) { Write-Host "build failed ($($v.n))"; exit 2 }
    $nmOut = & nm $exe 2>&1
    if ($nmOut | Select-String -Pattern '\b_?(rram_|dcd_edpt_xfer|dcd_int_handler|serial)') { Write-Host "unexpected driver symbol linked"; exit 3 }
    & "./$exe"
    if ($LASTEXITCODE -ne 0) { $rc = 1 }
}
Write-Host "exit code: $rc"
exit $rc
