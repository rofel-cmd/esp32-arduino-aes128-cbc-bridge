# Runs the host-side checks: evidence recomputation, Python protocol/emulator/
# security tests, and the C++ firmware-logic tests (built with g++ under WSL).
# It does not upload firmware or open serial ports.
param([string]$Root = (Split-Path -Parent $PSScriptRoot))
$ErrorActionPreference = 'Stop'
$rootPath = [System.IO.Path]::GetFullPath($Root)
$pwsh = (Get-Process -Id $PID).Path

function Assert-Exit([string]$Step) { if ($LASTEXITCODE -ne 0) { Write-Error "$Step failed (exit $LASTEXITCODE)"; exit $LASTEXITCODE } }

python (Join-Path $rootPath 'tests\evidence\verify_results.py'); Assert-Exit 'evidence results'

$saved = @{}
foreach ($name in 'CAPSTONE_TEST_OUTPUT_DIR','UV_PROJECT_ENVIRONMENT','PYTHONUTF8','PYTHONDONTWRITEBYTECODE') { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
try {
    $env:UV_PROJECT_ENVIRONMENT = Join-Path ([System.IO.Path]::GetTempPath()) 'esp32-aes-bridge-venv'
    $env:PYTHONUTF8 = '1'
    $env:PYTHONDONTWRITEBYTECODE = '1'
    foreach ($item in @(
        @('loopback', 'tests\host\loopback\loopback_test.py', @()),
        @('protocol', 'tests\host\protocol\fuzz_protocol.py', @()),
        @('emulator', 'tests\host\arduino_emulator\arduino_emulator.py', @('--test')),
        @('security', 'tests\host\security\security_analysis.py', @())
    )) {
        $env:CAPSTONE_TEST_OUTPUT_DIR = Join-Path ([System.IO.Path]::GetTempPath()) ('esp32-aes-bridge-' + $item[0])
        $extra = $item[2]
        uv run --project $rootPath --frozen python (Join-Path $rootPath $item[1]) @extra; Assert-Exit $item[0]
    }
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
}

foreach ($runner in 'tests\host\control_callback\run.ps1', 'tests\host\receiver_safety\run.ps1', 'tests\host\test_output_isolation.ps1') {
    & $pwsh -NoProfile -File (Join-Path $rootPath $runner); Assert-Exit $runner
}

Write-Output 'ALL HOST TESTS OK'
