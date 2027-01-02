$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$pythonPath = Join-Path $repoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $pythonPath)) {
    throw "Virtual environment Python not found at $pythonPath."
}

Set-Location -LiteralPath $repoRoot
& $pythonPath -m src.update_security_group *> $null
exit $LASTEXITCODE
