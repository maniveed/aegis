"""Unit tests for centralized Settings and os.environ isolation."""

import ast
from pathlib import Path

from aegis.core.config import Settings, get_settings


def test_settings_defaults_and_env_override(monkeypatch: object) -> None:
    """Verify Settings parses AEGIS_ env overrides without reading os.environ directly."""
    import pytest

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    monkeypatch.setenv("AEGIS_API_PORT", "9090")
    monkeypatch.setenv("AEGIS_LOG_LEVEL", "DEBUG")

    settings = Settings()
    assert settings.api_port == 9090
    assert settings.log_level == "DEBUG"

    get_settings.cache_clear()
    cached = get_settings()
    assert cached.api_port == 9090
    get_settings.cache_clear()


def test_no_module_reads_os_environ_directly() -> None:
    """Ensure every Python module under apps/ reads configuration only via Settings."""
    repo_root = Path(__file__).resolve().parents[2]
    apps_dir = repo_root / "apps"
    offenders: list[str] = []

    for py_file in sorted(apps_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "os"
                and node.attr in {"environ", "getenv"}
            ):
                offenders.append(f"{py_file.relative_to(repo_root)}:{node.lineno}")
            if (
                isinstance(node, ast.ImportFrom)
                and node.module == "os"
                and any(alias.name in {"environ", "getenv"} for alias in node.names)
            ):
                offenders.append(f"{py_file.relative_to(repo_root)}:{node.lineno}")

    assert offenders == [], f"Direct os.environ/getenv usage found: {offenders}"
