"""Export and drift-check the FastAPI OpenAPI 3.1 contract against docs/api/openapi.json."""

from __future__ import annotations

import argparse
import difflib
import json
from pathlib import Path
from typing import Any

from aegis.core.config import Settings
from aegis.main import create_app

DEFAULT_OPENAPI_PATH = Path("docs/api/openapi.json")


def build_openapi_schema() -> dict[str, Any]:
    """Build the canonical OpenAPI schema from the FastAPI application factory."""
    app = create_app(Settings(env="ci"))
    schema: dict[str, Any] = app.openapi()
    return schema


def serialize_openapi_schema(schema: dict[str, Any]) -> str:
    """Serialize an OpenAPI schema deterministically with sorted keys and trailing newline."""
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"


def check_openapi_file(path: Path) -> tuple[bool, str]:
    """Compare checked-in OpenAPI JSON on disk with the live FastAPI schema."""
    expected = serialize_openapi_schema(build_openapi_schema())
    if not path.exists():
        return False, f"OpenAPI spec file does not exist: {path}"
    actual = path.read_text(encoding="utf-8")
    if actual == expected:
        return True, f"OpenAPI spec matches {path}"
    diff = "".join(
        difflib.unified_diff(
            actual.splitlines(keepends=True),
            expected.splitlines(keepends=True),
            fromfile=str(path),
            tofile="generated-openapi.json",
            n=3,
        )
    )
    return False, f"OpenAPI drift detected in {path}:\n{diff}"


def main(argv: list[str] | None = None) -> int:
    """Export docs/api/openapi.json or fail cleanly when --check detects drift."""
    parser = argparse.ArgumentParser(description="Export or verify AEGIS OpenAPI 3.1 schema.")
    parser.add_argument("--out", default=str(DEFAULT_OPENAPI_PATH))
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify the target file matches the live schema instead of overwriting it.",
    )
    args = parser.parse_args(argv)
    target = Path(args.out)

    if args.check:
        ok, message = check_openapi_file(target)
        print(message)
        return 0 if ok else 1

    rendered = serialize_openapi_schema(build_openapi_schema())
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8")
    print(f"Wrote canonical OpenAPI schema to {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
