"""License compliance audit ensuring no restrictive copyleft Python packages ship."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import re
from dataclasses import dataclass

_DENIED_LICENSE_RE = re.compile(r"\b(?:AGPL|GPL|SSPL|WTFPL)\b", re.IGNORECASE)
_EXEMPT_DISTRIBUTIONS = frozenset({"aegis"})


@dataclass(frozen=True, slots=True)
class LicenseAuditResult:
    """Summary of third-party Python package license checks."""

    packages_audited: int
    denied_packages: tuple[tuple[str, str], ...]
    unknown_packages: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.denied_packages and not self.unknown_packages


def _resolve_license_label(dist: importlib_metadata.Distribution) -> str:
    expression = dist.metadata.get("License-Expression")
    if expression and expression.strip():
        return expression.strip()

    license_field = dist.metadata.get("License")
    classifiers = [
        item.removeprefix("License :: ").strip()
        for item in dist.metadata.get_all("Classifier", [])
        if item.startswith("License ::")
    ]
    if license_field and license_field.strip() not in {"", "UNKNOWN", "Dual License"}:
        first_line = license_field.splitlines()[0].strip()
        if first_line:
            return first_line
    if classifiers:
        return "; ".join(classifiers)
    if license_field and license_field.strip():
        return license_field.strip()
    return "UNKNOWN"


def audit_installed_licenses() -> LicenseAuditResult:
    """Inspect all installed non-project packages and flag copyleft or unknown licenses."""
    denied: list[tuple[str, str]] = []
    unknown: list[str] = []
    audited = 0

    for dist in sorted(
        importlib_metadata.distributions(),
        key=lambda item: (item.name or "").lower(),
    ):
        pkg_name = (dist.name or "").lower()
        if not pkg_name or pkg_name in _EXEMPT_DISTRIBUTIONS:
            continue
        audited += 1
        label = _resolve_license_label(dist)
        if label == "UNKNOWN":
            unknown.append(dist.name)
            continue
        if _DENIED_LICENSE_RE.search(label):
            denied.append((dist.name, label))

    return LicenseAuditResult(
        packages_audited=audited,
        denied_packages=tuple(denied),
        unknown_packages=tuple(unknown),
    )


def main() -> int:
    """Run license audit and fail on any copyleft or unresolvable distribution license."""
    result = audit_installed_licenses()
    if not result.ok:
        for pkg, label in result.denied_packages:
            print(f"DENIED LICENSE: {pkg} -> {label}")
        for pkg in result.unknown_packages:
            print(f"UNKNOWN LICENSE: {pkg}")
        return 1
    print(f"License audit passed: {result.packages_audited} packages audited, 0 denied.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
