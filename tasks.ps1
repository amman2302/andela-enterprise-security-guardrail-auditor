<#
.SYNOPSIS
  PowerShell equivalent of the Makefile (make is not installed on Windows by default).
.EXAMPLE
  ./tasks.ps1 install
  ./tasks.ps1 demo
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet("install", "test", "coverage", "lint", "security", "check", "arch",
                 "init-db", "seed", "run-api", "run-dashboard", "demo",
                 "docker-build", "docker-up", "docker-seed", "docker-down", "clean")]
    [string]$Target = "test"
)
$ErrorActionPreference = "Stop"
# Prefer the project virtualenv when it exists.
$py = if (Test-Path "$PSScriptRoot/.venv/Scripts/python.exe") { "$PSScriptRoot/.venv/Scripts/python.exe" } else { "python" }
Set-Location $PSScriptRoot

function Invoke-Step([scriptblock]$Block) {
    & $Block
    if ($LASTEXITCODE -ne 0) { throw "Step failed with exit code $LASTEXITCODE" }
}

switch ($Target) {
    "install"       { Invoke-Step { & $py -m pip install -e ".[dev,dashboard,docs]" } }
    "test"          { Invoke-Step { & $py -m pytest -q } }
    "coverage"      { Invoke-Step { & $py -m pytest -q --cov --cov-report=term --cov-report=html } }
    "lint"          {
        Invoke-Step { & $py -m ruff format --check . }
        Invoke-Step { & $py -m ruff check . }
        Invoke-Step { & $py -m mypy }
        Invoke-Step { & "$PSScriptRoot/.venv/Scripts/lint-imports.exe" }
    }
    "security"      {
        Invoke-Step { & $py -m bandit -q -c pyproject.toml -r auditor dashboard }
        Invoke-Step { & $py -m pip_audit --skip-editable }
    }
    "check"         { & $PSCommandPath lint; & $PSCommandPath security; & $PSCommandPath coverage }
    "arch"          { Invoke-Step { & $py -m pytest -m architecture } }
    "init-db"       { Invoke-Step { & $py scripts/init_db.py } }
    "seed"          { Invoke-Step { & $py scripts/seed.py } }
    "run-api"       { & $py -m uvicorn auditor.bootstrap.asgi:create_app --factory --host 127.0.0.1 --port 8000 --reload }
    "run-dashboard" { & $py -m streamlit run dashboard/app.py --server.address 127.0.0.1 --browser.gatherUsageStats false }
    "demo"          {
        Invoke-Step { & $py scripts/init_db.py }
        Invoke-Step { & $py scripts/seed.py }
        & $py -m auditor.bootstrap.cli_entry scan samples/terraform/insecure.tf   # exit 1 = gate failed (expected)
        Invoke-Step { & $py -m auditor.bootstrap.cli_entry scan samples/terraform/secure.tf }
        $api = Start-Process -FilePath $py -PassThru -NoNewWindow -ArgumentList @(
            "-m", "uvicorn", "auditor.bootstrap.asgi:create_app", "--factory", "--host", "127.0.0.1", "--port", "8000")
        Write-Host "API: http://127.0.0.1:8000/docs   Dashboard: http://127.0.0.1:8501   (Ctrl+C stops both)"
        try { & $py -m streamlit run dashboard/app.py --server.address 127.0.0.1 --browser.gatherUsageStats false }
        finally { Stop-Process -Id $api.Id -ErrorAction SilentlyContinue }
    }
    "docker-build"  { Invoke-Step { docker compose build } }
    "docker-up"     { Invoke-Step { docker compose up --build -d --wait } }
    "docker-seed"   { Invoke-Step { docker compose exec api python scripts/seed.py } }
    "docker-down"   { Invoke-Step { docker compose down } }
    "clean"         {
        Get-ChildItem -Recurse -Directory -Filter __pycache__ | Where-Object { $_.FullName -notmatch '\\.venv\\' } | Remove-Item -Recurse -Force
        Remove-Item -Recurse -Force .pytest_cache, .ruff_cache, .mypy_cache, htmlcov -ErrorAction SilentlyContinue
    }
}
