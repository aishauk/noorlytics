"""Read-only, project-scoped adapters for Noorlytics scanners."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

try:
    import tomllib
except ImportError:
    import tomli as tomllib

from .analyze_dependencies import analyze_dependencies_file, transform_analysis_to_findings
from .audit_security import scan_audit_security
from .findings import ConfidenceLevel, Evidence, FindingType, FindingsCollection, RemediationEffort, VerifiedFinding
from .scan_standards import scan_standards

STANDARDS = frozenset({"hipaa", "pci-dss", "soc2", "iso27001", "fedramp"})
MAX_FILE_BYTES = 400_000
_NPM_NAME = re.compile(r"(?:@[a-zA-Z0-9._~-]+/)?[a-zA-Z0-9._~-]+")


class AssessmentTools:
    """Run existing scanners against files inside one authorized project."""

    def __init__(self, project_root: Path, *, allow_network: bool = False):
        self.root = project_root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("Project root must be a directory")
        self.allow_network = allow_network

    def _file(self, filename: str) -> Path:
        candidate = Path(filename)
        path = (candidate if candidate.is_absolute() else self.root / candidate).resolve(strict=True)
        if not path.is_relative_to(self.root):
            raise ValueError("File must be inside the authorized project root")
        if not path.is_file():
            raise ValueError("Expected a regular file")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds {MAX_FILE_BYTES} bytes")
        return path

    def _check_related_file(self, path: Path) -> None:
        if path.exists() or path.is_symlink():
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(self.root):
                raise ValueError(f"Related file is outside the authorized project root: {path.name}")

    def _pattern_findings(self, path: Path, records: list[dict[str, Any]], *, compliance: bool) -> dict[str, Any]:
        findings = FindingsCollection(manifest_path=str(path))
        for item in records:
            source = "scan_standards" if compliance else "audit_security"
            tags = ["compliance", item["standard"]] if compliance else ["security", item["check_type"]]
            findings.add(VerifiedFinding(
                finding_type=FindingType.COMPLIANCE_PATTERN if compliance else FindingType.SECURITY_PATTERN,
                title=item["message"],
                severity=item["severity"],
                confidence=ConfidenceLevel.HEURISTIC,
                affected_artifacts=[str(path)],
                evidence=Evidence(source=source, raw=item),
                remediation=item.get("remediation", "Review the finding and its evidence."),
                remediation_effort=RemediationEffort.MEDIUM,
                business_tags=tags,
                manifest_path=str(path),
            ))
        return findings.to_dict()

    def scan_security(self, filename: str) -> dict[str, Any]:
        path = self._file(filename)
        return self._pattern_findings(path, scan_audit_security(path.read_text(encoding="utf-8"), str(path)), compliance=False)

    def scan_compliance(self, filename: str, standards: list[str] | None = None) -> dict[str, Any]:
        if standards is not None and (not standards or set(standards) - STANDARDS):
            raise ValueError(f"Standards must be a non-empty selection from: {', '.join(sorted(STANDARDS))}")
        path = self._file(filename)
        records = scan_standards(path.read_text(encoding="utf-8"), str(path), standards)
        return self._pattern_findings(path, records, compliance=True)

    def analyze_dependencies(self, filename: str) -> dict[str, Any]:
        path = self._file(filename)
        name = path.name.lower()
        text = path.read_text(encoding="utf-8")
        if name == "package.json":
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError("package.json must contain an object")
            for group in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                deps = data.get(group, {})
                if not isinstance(deps, dict):
                    raise ValueError(f"{group} must be an object")
                for package in deps:
                    if not _NPM_NAME.fullmatch(package) or ".." in package:
                        raise ValueError(f"Invalid npm package name: {package}")
                    self._check_related_file(path.parent / "node_modules" / package / "package.json")
            self._check_related_file(path.parent / "package-lock.json")
        elif name == "pyproject.toml":
            tomllib.loads(text)
        elif name == "packages.config":
            ET.fromstring(text)
        elif not (name.endswith("requirements.txt") or name.endswith(".txt")):
            raise ValueError("Unsupported manifest; use requirements.txt, pyproject.toml, package.json, or packages.config")
        for lock in ("uv.lock", "poetry.lock", "Pipfile.lock"):
            self._check_related_file(path.parent / lock)
        result = analyze_dependencies_file(path, allow_network=self.allow_network)
        normalized = transform_analysis_to_findings(result).to_dict()
        normalized["network_mode"] = result["network_mode"]
        normalized["ecosystem"] = result["ecosystem"]
        return normalized
