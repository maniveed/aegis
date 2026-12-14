"""Unit tests validating the Windows PowerShell convenience launcher `start-all.ps1`."""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT_PATH = _REPO_ROOT / "start-all.ps1"


def _find_powershell() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell")


def test_start_all_ps1_contract_and_no_secrets() -> None:
    """`start-all.ps1` declares expected CLI parameters, endpoints, and zero embedded secrets."""
    assert _SCRIPT_PATH.is_file()
    raw = _SCRIPT_PATH.read_text(encoding="utf-8")

    for required_token in (
        "[ValidateSet('full', 'core', 'obs', 'idp')]",
        "[string]$Profile = 'full'",
        "[switch]$SkipSeed",
        "[switch]$Walkthrough",
        "[switch]$NoBuild",
        "[switch]$Logs",
        "[switch]$Stop",
        "[switch]$NoAutoStartDocker",
        "[switch]$Share",
        r"Programs\DockerDesktop\resources\bin",
        "Docker Desktop.exe",
        "cloudflared",
        "tunnel --url http://127.0.0.1:8000",
        "ops/compose/compose.yaml",
        "tools.seed.demo",
        "tools.seed.demo_walkthrough",
        "http://localhost:8000/v1/readyz",
        "http://localhost:3000/api/health",
        "http://localhost:9090/-/ready",
        "http://localhost:9093/-/ready",
        "http://localhost:3200/ready",
        "http://localhost:3100/ready",
    ):
        assert required_token in raw, f"Missing expected token in start-all.ps1: {required_token}"

    assert not re.search(r"ae_(?:api|canary)_[A-Za-z0-9_-]{8,}", raw)
    assert "NoNewline" not in raw


def test_start_all_ps1_ast_syntax_and_missing_docker_fail_fast(tmp_path: Path) -> None:
    """PowerShell AST parser reports zero syntax errors and missing docker fails clearly."""
    ps_bin = _find_powershell()
    if ps_bin is None:
        pytest.skip("PowerShell executable not installed on this runner.")

    escaped_path = str(_SCRIPT_PATH).replace("'", "''")
    ast_cmd = (
        "$errors = $null; $tokens = $null; "
        f"[void][System.Management.Automation.Language.Parser]::ParseFile('{escaped_path}', "
        "[ref]$tokens, [ref]$errors); "
        "if ($errors -and $errors.Count -gt 0) { "
        "$errors | ForEach-Object { Write-Error $_.Message }; exit 1 }"
    )
    proc = subprocess.run(  # noqa: S603  # nosec B603
        [ps_bin, "-NoProfile", "-NonInteractive", "-Command", ast_cmd],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"PowerShell syntax errors: {proc.stderr}\n{proc.stdout}"

    # Verify fail-fast error behavior when `docker` is unavailable on an isolated PATH.
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    excluded_vars = {"PATH", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "USERPROFILE"}
    clean_env = {k: v for k, v in os.environ.items() if k.upper() not in excluded_vars}
    clean_env["PATH"] = str(empty_bin)
    fail_proc = subprocess.run(  # noqa: S603  # nosec B603
        [ps_bin, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(_SCRIPT_PATH)],
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode != 0
    combined = f"{fail_proc.stdout}\n{fail_proc.stderr}"
    assert "Required tool 'docker' was not found on PATH" in combined
