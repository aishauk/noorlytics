from __future__ import annotations

import base64
import binascii
import json
import math
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Dict, Any, List, Tuple, Optional
from urllib.parse import quote

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .settings import get_settings
from . import net
from .llm_interface import LLMClient
from .findings import (
    VerifiedFinding,
    FindingsCollection,
    FindingBuilder,
    FindingType,
    ConfidenceLevel,
)


# ---------------- Ecosystem detection ----------------

def detect_ecosystem(filename: str, content: str) -> str:
    name = filename.lower()

    if name == "packages.config":
        return "dotnet"

    if "requirements" in name or name.endswith(".txt"):
        return "python"
    if name.endswith("pyproject.toml"):
        return "python"
    if name.endswith("package.json"):
        return "node"
    if name.endswith("pom.xml") or name.endswith(".gradle"):
        return "java"

    return "unknown"


# ---------------- Parsers ----------------

def _requirement_is_not_a_plain_package(line: str) -> bool:
    """pip options (-r, -c, --index-url ...), paths (./lib, ../lib), editable installs and URLs are not packages."""
    return line.startswith(("-", ".", "/")) or line.lower().startswith(("file:", "git+", "http://", "https://"))


def parse_requirements_txt(text: str) -> List[Tuple[str, Optional[str]]]:
    out = []

    for line in text.splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue
        if _requirement_is_not_a_plain_package(line):
            continue

        m = re.match(
            r"([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|>|<)?\s*([A-Za-z0-9_.\-]+)?",
            line
        )

        if m:
            pinned_version = m.group(2) if "==" in line else None
            out.append((m.group(1), pinned_version))

    return out


def parse_package_json(text: str) -> Dict[str, str]:
    try:
        data = json.loads(text)
    except Exception:
        return {}

    deps = {}

    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        if key in data and isinstance(data[key], dict):
            deps.update(data[key])

    return deps


def parse_pyproject(text: str) -> List[Tuple[str, Optional[str]]]:
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib
        except ImportError:
            tomllib = None

    if tomllib is not None:
        try:
            data = tomllib.loads(text)
        except (ValueError, TypeError):
            data = {}

        project = data.get("project", {})
        dependencies: List[str] = []
        if isinstance(project.get("dependencies"), list):
            dependencies.extend(project["dependencies"])
        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for group in optional.values():
                if isinstance(group, list):
                    dependencies.extend(group)

        poetry = data.get("tool", {}).get("poetry", {})
        poetry_deps = poetry.get("dependencies", {})
        if isinstance(poetry_deps, dict):
            dependencies.extend(
                f"{name}{value}" if isinstance(value, str) else name
                for name, value in poetry_deps.items()
                if name.lower() != "python"
            )
        for group in poetry.get("group", {}).values():
            group_deps = group.get("dependencies", {}) if isinstance(group, dict) else {}
            if isinstance(group_deps, dict):
                dependencies.extend(
                    f"{name}{value}" if isinstance(value, str) else name
                    for name, value in group_deps.items()
                    if name.lower() != "python"
                )

        parsed: List[Tuple[str, Optional[str]]] = []
        for requirement in dependencies:
            match = re.match(
                r"\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)",
                requirement,
            )
            if not match:
                continue
            version_match = re.search(r"==\s*([A-Za-z0-9_.+-]+)", match.group(2))
            parsed.append((match.group(1), version_match.group(1) if version_match else None))
        if dependencies or "project" in data or "tool" in data:
            return parsed  # a real pyproject with no dependencies is an empty list, not a text file

    pkgs: List[Tuple[str, Optional[str]]] = []

    for line in text.splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        if re.match(r"[A-Za-z0-9_.\-]+", line) and any(op in line for op in ("=", ">", "<", "~")):
            name = re.split(r"[><=~! ]+", line)[0]
            version = None

            m = re.search(r"==\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", line)

            if m:
                version = m.group(1)

            pkgs.append((name, version))

    return pkgs


def parse_packages_config(text: str) -> List[Tuple[str, Optional[str]]]:
    packages: List[Tuple[str, Optional[str]]] = []

    for match in re.finditer(
        r'<package\s+[^>]*id="([^"]+)"[^>]*version="([^"]+)"',
        text,
        re.IGNORECASE
    ):
        packages.append((match.group(1), match.group(2)))

    return packages


# ---------------- Local projects (file:, path =, workspaces) ----------------

_NODE_DEP_GROUPS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


def _read_json(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _toml_data(text: str) -> Dict[str, Any]:
    try:
        import tomllib
    except ImportError:  # pragma: no cover - python < 3.11
        try:
            import tomli as tomllib
        except ImportError:
            return {}
    try:
        data = tomllib.loads(text)
    except (ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _python_project_name(data: Dict[str, Any]) -> Optional[str]:
    name = (data.get("project") or {}).get("name") if isinstance(data.get("project"), dict) else None
    if not name:
        poetry = ((data.get("tool") or {}).get("poetry") or {}) if isinstance(data.get("tool"), dict) else {}
        name = poetry.get("name") if isinstance(poetry, dict) else None
    return name if isinstance(name, str) and name else None


def _workspace_members(package_json: Path) -> Dict[str, str]:
    """npm workspaces: names (and folders) of the sibling projects this file may depend on by plain version.

    Looks for the nearest ``package.json`` above (or at) this file's folder that lists ``workspaces`` globs and
    covers this folder. Only members that really exist on disk count.
    """
    here = package_json.parent.resolve()
    for folder in [here, *list(here.parents)[:8]]:
        data = _read_json(folder / "package.json")
        raw = data.get("workspaces")
        patterns = raw.get("packages") if isinstance(raw, dict) else raw
        if not isinstance(patterns, list):
            continue
        members: Dict[str, str] = {}
        for pattern in patterns:
            if not isinstance(pattern, str) or pattern.startswith("!") or Path(pattern).is_absolute():
                continue
            try:
                matches = list(folder.glob(pattern.rstrip("/")))
            except (NotImplementedError, ValueError, OSError):
                continue
            for match in matches:
                match = match.resolve()
                if match.is_dir() and match.is_relative_to(folder) and "node_modules" not in match.parts \
                        and (match / "package.json").is_file():
                    name = _read_json(match / "package.json").get("name")
                    if isinstance(name, str) and name:
                        members[name] = str(match)
        if here == folder or str(here) in members.values():
            own = data.get("name") if here == folder else _read_json(package_json).get("name")
            return {n: p for n, p in members.items() if n != own and p != str(here)}
    return {}


def _inspect_local(path: Path, eco: str, text: str) -> Tuple[Optional[str], Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    """-> (this project's own name, {normalised dependency name: {"name", "path"}}, extra dependencies from paths).

    A dependency is *local* when it is another project in the same repo: ``file:``/``link:``/``workspace:`` specs,
    npm workspace members, uv/poetry ``path`` sources and ``-e ../lib`` lines. A name match alone never counts.
    """
    base = path.parent
    local: Dict[str, Dict[str, Any]] = {}
    extra: List[Dict[str, Any]] = []
    name: Optional[str] = None

    if eco == "node":
        data = _read_json(path)
        name = data.get("name") if isinstance(data.get("name"), str) else None
        members = _workspace_members(path)
        for group in _NODE_DEP_GROUPS:
            deps = data.get(group)
            for dep, spec in (deps.items() if isinstance(deps, dict) else []):
                if not isinstance(spec, str):
                    continue
                found: Optional[str] = None
                if spec.startswith(("file:", "link:")):
                    rel = spec.split(":", 1)[1]
                    found = str((base / rel[2:] if rel.startswith("//") else base / rel).resolve())
                elif spec.startswith("workspace:") or dep in members:
                    found = members.get(dep)
                else:
                    continue
                local[_normalize_package_name(dep)] = {"name": dep, "path": found}

    elif eco == "python":
        if path.name.endswith(".toml"):
            data = _toml_data(text)
            name = _python_project_name(data)
            tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
            sources = ((tool.get("uv") or {}).get("sources") or {}) if isinstance(tool.get("uv"), dict) else {}
            for dep, spec in (sources.items() if isinstance(sources, dict) else []):
                if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                    local[_normalize_package_name(dep)] = {"name": dep, "path": str((base / spec["path"]).resolve())}
                elif isinstance(spec, dict) and spec.get("workspace") is True:
                    local[_normalize_package_name(dep)] = {"name": dep, "path": None}
            poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
            groups = [poetry.get("dependencies")] + [g.get("dependencies") for g in (poetry.get("group") or {}).values() if isinstance(g, dict)]
            for deps in groups:
                for dep, spec in (deps.items() if isinstance(deps, dict) else []):
                    if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                        local[_normalize_package_name(dep)] = {"name": dep, "path": str((base / spec["path"]).resolve())}
        else:
            for raw in text.splitlines():
                line = raw.split(" #", 1)[0].strip()
                target = None
                if line.startswith(("-e ", "--editable ")):
                    target = line.split(None, 1)[1].strip()
                elif line.startswith(("./", "../", "/")) or line.lower().startswith("file:"):
                    target = line
                if not target or target.lower().startswith(("git+", "http://", "https://")):
                    continue
                target = re.sub(r"\[[^\]]*\]$", "", target.replace("file://", "", 1) if target.lower().startswith("file://") else target)
                folder = (base / target).resolve()
                dep = _python_project_name(_toml_data((folder / "pyproject.toml").read_text(encoding="utf-8", errors="ignore"))) \
                    if (folder / "pyproject.toml").is_file() else None
                dep = dep or folder.name
                local[_normalize_package_name(dep)] = {"name": dep, "path": str(folder)}
                extra.append({"name": dep, "version": None})
    return name, local, extra


# ---------------- License helpers ----------------

RISKY_LICENSES = {
    "GPL",
    "GPL-2.0",
    "GPL-3.0",
    "AGPL",
    "AGPL-3.0",
    "LGPL",
    "LGPL-2.1",
    "LGPL-3.0",
    "UNKNOWN",
    "NONE",
    None
}

LOCAL_LICENSE_ALIASES = {
    "click": "BSD-3-Clause",
    "setuptools": "MIT",
    "typing-extensions": "PSF",
    "python-dotenv": "BSD-3-Clause",
    "requests": "Apache-2.0",
    "urllib3": "MIT",
    "rich": "MIT",
}

PERMISSIVE_HINTS = {
    "MIT",
    "APACHE",
    "APACHE-2.0",
    "BSD",
    "BSD-3-CLAUSE",
    "PSF",
    "ISC",
    "MPL",
    "MPL-2.0"
}


def _normalize_package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name).strip().lower())


def _get_local_license_alias(pkg: str) -> Optional[str]:
    normalized = _normalize_package_name(pkg)

    if normalized in LOCAL_LICENSE_ALIASES:
        return LOCAL_LICENSE_ALIASES[normalized]

    for alias, license_name in LOCAL_LICENSE_ALIASES.items():
        if normalized.endswith(alias) or alias.endswith(normalized):
            return license_name

    return None


def _normalize_license_name(lic_raw: Optional[str]) -> str:
    if not lic_raw:
        return "UNKNOWN"

    lic = str(lic_raw).strip().strip('"').strip("'")
    u = lic.upper().replace(" LICENSE", "").replace("LICENCE", "").replace("BSD LICENSE", "BSD").strip()

    if "APACHE SOFTWARE LICENSE" in u or "APACHE" in u and ("2" in u or "SOFTWARE" in u):
        return "Apache-2.0"
    if "APACHE" in u and "2" in u:
        return "Apache-2.0"
    if u in {"APACHE", "APACHE2", "APACHE-2"}:
        return "Apache-2.0"
    if "MIT" in u:
        return "MIT"
    if "BSD-3" in u or ("BSD" in u and "3" in u) or u == "BSD":
        return "BSD-3-Clause"
    if "ISC" in u:
        return "ISC"
    if "MPL" in u and "2" in u:
        return "MPL-2.0"
    if "GPL-3" in u or ("GPL" in u and "3" in u):
        return "GPL-3.0"
    if "GPL-2" in u or ("GPL" in u and "2" in u):
        return "GPL-2.0"
    if "AGPL" in u:
        return "AGPL-3.0"
    if "LGPL-3" in u or ("LGPL" in u and "3" in u):
        return "LGPL-3.0"
    if "LGPL-2" in u or ("LGPL" in u and "2" in u):
        return "LGPL-2.1"
    if "PSF" in u:
        return "PSF"
    if u in {"UNKNOWN", "NONE", ""}:
        return "UNKNOWN"

    return lic


def _extract_license_from_local_metadata(pkg: str) -> Optional[str]:
    try:
        meta = importlib_metadata.metadata(pkg)
    except Exception:
        return None

    check_values: List[str] = []
    license_value = meta.get("License")
    if license_value:
        check_values.append(license_value)

    for classifier in meta.get_all("Classifier") or []:
        if "license" in classifier.lower():
            check_values.append(classifier)

    for candidate in check_values:
        if not candidate:
            continue
        if "::" in candidate:
            parts = [p.strip() for p in candidate.split("::") if p.strip()]
            if len(parts) >= 2 and parts[-1].lower() not in {"osi approved"}:
                return parts[-1]
        return candidate

    return None


def _risk_from_license(lic: str) -> str:
    up = lic.upper()

    if up in {"UNKNOWN", "NONE"}:
        return "unknown"

    if any(bad in up for bad in ("AGPL", "GPL", "LGPL")):
        return "high"

    if any(ok in up for ok in PERMISSIVE_HINTS):
        return "low"

    return "medium"


# ---------------- Rendering helpers ----------------

def _split_md_sections(md: str) -> Dict[str, List[str]]:
    sections: Dict[str, List[str]] = {
        "Risks": [],
        "Suggestions": []
    }

    current = None

    for line in md.splitlines():
        hdr = line.strip().lstrip("# ").lower()

        if hdr.startswith("risks"):
            current = "Risks"
            continue

        if hdr.startswith("suggestions"):
            current = "Suggestions"
            continue

        if current and line.strip():
            sections[current].append(line.rstrip())

    return sections


def _format_risk_chip(risk: str) -> str:
    try:
        from rich.text import Text

        chip = Text(f" {risk.upper()} ")

        if risk == "high":
            chip.stylize("bold white on red")
        elif risk == "medium":
            chip.stylize("bold black on yellow")
        elif risk == "unknown":
            chip.stylize("bold white on grey23")
        else:
            chip.stylize("bold white on green")

        return chip.__rich__()

    except Exception:
        return f"[{risk.upper()}]"


def render_vulns_cli(vulns: List[Dict[str, Optional[str]]]) -> None:
    if not vulns:
        return

    try:
        from rich.console import Console
        from rich.table import Table

        console = Console()
        tbl = Table(title="Known vulnerabilities (HIGH/CRITICAL)")

        tbl.add_column("Package", style="cyan", no_wrap=True)
        tbl.add_column("ID", style="magenta")
        tbl.add_column("Severity", style="bold")
        tbl.add_column("Fix", style="")
        tbl.add_column("Version", style="dim")

        for v in vulns:
            tbl.add_row(
                v.get("name") or "?",
                v.get("id") or "-",
                (v.get("severity") or "").upper(),
                v.get("fix_version") or "-",
                v.get("version") or "-"
            )

        console.print(tbl)

    except Exception:
        import click

        click.echo(click.style("\nKnown vulnerabilities (HIGH/CRITICAL)", fg="cyan", bold=True))

        for v in vulns:
            click.echo(
                f"  - {v.get('name')}@{v.get('version') or '-'}  "
                f"{v.get('id') or '-'}  "
                f"{v.get('severity') or ''}  "
                f"fix: {v.get('fix_version') or '-'}"
            )


def render_notes_cli(notes_sections: Dict[str, List[str]], license_risk: List[Dict[str, Any]]) -> None:
    try:
        from rich.console import Console
        from rich.table import Table
        from rich.markdown import Markdown

        console = Console()

        table = Table(title="License / Risk overview", show_lines=False)
        table.add_column("Dependency", style="cyan", no_wrap=True)
        table.add_column("License", style="magenta")
        table.add_column("Risk", style="bold")

        for item in license_risk:
            chip = _format_risk_chip(item.get("risk", "low"))
            table.add_row(
                item["name"],
                str(item.get("license", "UNKNOWN")),
                chip
            )

        console.print(table)

        for title in ("Risks", "Suggestions"):
            body = "\n".join(notes_sections.get(title, [])) or "_(none)_"
            console.rule(f"[bold cyan]{title}")
            console.print(Markdown(body))

    except Exception:
        import click

        click.echo(click.style("\nLicense / Risk overview", fg="cyan", bold=True))

        for item in license_risk:
            risk = item.get("risk", "low")
            color = {"high": "red", "medium": "yellow"}.get(risk, "green")
            chip = f"[{risk.upper()}]"

            click.echo(
                f"  - {item['name']:<24} "
                f"lic={item.get('license','UNKNOWN'):<10} "
                f"{click.style(chip, fg=color, bold=True)}"
            )

        for title in ("Risks", "Suggestions"):
            click.echo(click.style(f"\n## {title}", fg="cyan", bold=True))

            for line in notes_sections.get(title, []):
                click.echo(line)


# ---------------- Transitives lockfiles ----------------

_HASH_ALGS = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "md5": "MD5"}
_HEX_LENGTH = {"SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128, "MD5": 32}


def _clean_hashes(items: List[Dict[str, str]]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for item in items:
        if item and len(item["content"]) == _HEX_LENGTH.get(item["alg"]) and item not in out:
            out.append(item)
    return out


def _npm_integrity_hashes(value: Any) -> List[Dict[str, str]]:
    """npm 'integrity' is SRI text ('sha512-<base64>', several may be space separated); SBOMs want hex."""
    out: List[Dict[str, str]] = []
    for token in str(value or "").split():
        alg, _, b64 = token.partition("-")
        if alg not in _HASH_ALGS:
            continue
        try:
            out.append({"alg": _HASH_ALGS[alg], "content": base64.b64decode(b64, validate=True).hex()})
        except (ValueError, binascii.Error):
            continue
    return _clean_hashes(out)


def _prefixed_hashes(values: Any) -> List[Dict[str, str]]:
    """Python lockfiles write 'sha256:<hex>'."""
    out: List[Dict[str, str]] = []
    for value in values if isinstance(values, list) else [values]:
        alg, _, digest = str(value or "").partition(":")
        if alg.lower() in _HASH_ALGS:
            out.append({"alg": _HASH_ALGS[alg.lower()], "content": digest.strip().lower()})
    return _clean_hashes(out)


def _hash_map(records: List[Dict[str, Any]], resolved: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, str]]]:
    """Checksums for the packages that were actually resolved, keyed by package id."""
    wanted = {_package_key(r["name"], r.get("version")) for r in resolved}
    out: Dict[str, List[Dict[str, str]]] = {}
    for record in records:
        if not record.get("name"):
            continue
        key = _package_key(record["name"], record.get("version"))
        if key in wanted and record.get("hashes"):
            merged = out.setdefault(key, [])
            merged.extend(h for h in record["hashes"] if h not in merged)
    return out


PROJECT_NODE_ID = "__project__"  # synthetic graph root; edges from it mark the project's direct dependencies


def _package_key(name: str, version: Optional[str]) -> str:
    return f"{_normalize_package_name(name)}@{version or ''}"


def _resolve_lock_graph(
    records: List[Dict[str, Any]],
    direct_dependencies: Optional[List[Dict[str, Any]]],
) -> Tuple[List[Dict[str, Optional[str]]], List[Dict[str, str]]]:
    """Walk the lockfile graph from the direct dependencies.

    Returns the reachable packages plus the parent -> child edges between them
    (ids are ``_package_key`` values). Edges are de-duplicated and cycle-safe.
    """
    by_name: Dict[str, List[Dict[str, Any]]] = {}
    by_key: Dict[str, Dict[str, Any]] = {}
    for record in records:
        name = record.get("name")
        if not name:
            continue
        normalized = _normalize_package_name(name)
        by_name.setdefault(normalized, []).append(record)
        by_key[_package_key(name, record.get("version"))] = record

    if direct_dependencies is None:
        roots = [{"name": record["name"], "version": None} for record in records]
    elif direct_dependencies:
        roots = direct_dependencies
    else:
        roots = [
            {"name": record["name"], "version": None}
            for record in records
            if record.get("root")
        ]
    pending: List[Dict[str, Any]] = []
    edges: Dict[Tuple[str, str], Dict[str, str]] = {}
    # With no declared dependencies the walk starts from the lockfile's own virtual project package.
    # That package IS the project, so it is not reported as a dependency of itself.
    virtual_keys = (
        {_package_key(r["name"], r.get("version")) for r in records if r.get("root") and r.get("name")}
        if direct_dependencies is not None and not direct_dependencies else set()
    )
    for dependency in roots:
        candidates = by_name.get(_normalize_package_name(dependency["name"]), [])
        hinted_version = dependency.get("version")
        exact = [r for r in candidates if hinted_version and r.get("version") == hinted_version]
        chosen = exact or candidates
        if len(chosen) > 1:
            # npm: the project's own dependency is the top-level install, not a nested copy.
            top_level = [r for r in chosen if r.get("location") == f"node_modules/{r['name']}"]
            chosen = top_level or chosen
        pending.extend(chosen)
        if direct_dependencies:
            for record in chosen:
                edges.setdefault((PROJECT_NODE_ID, _package_key(record["name"], record.get("version"))), {})

    visited: set[str] = set()
    resolved: List[Dict[str, Optional[str]]] = []
    while pending:
        current = pending.pop()
        key = _package_key(current["name"], current.get("version"))
        if key in visited:
            continue
        visited.add(key)
        resolved.append({"name": current["name"], "version": current.get("version")})
        for child in current.get("dependencies", []):
            exact = by_key.get(_package_key(child["name"], child.get("version")))
            if exact is not None:
                pending.append(exact)
                edges.setdefault((key, _package_key(exact["name"], exact.get("version"))), {})
            else:
                candidates = by_name.get(_normalize_package_name(child["name"]), [])
                constraint = child.get("constraint") or child.get("version")
                if constraint:
                    specifier_text = str(constraint).strip()
                    if specifier_text.startswith("^"):
                        lower = specifier_text[1:]
                        try:
                            parsed = Version(lower)
                            release = list(parsed.release)
                            boundary_index = next(
                                (index for index, value in enumerate(release) if value != 0),
                                0,
                            )
                            upper_release = release[:boundary_index + 1]
                            upper_release[boundary_index] += 1
                            upper_release.extend([0] * (len(release) - len(upper_release)))
                            upper = ".".join(map(str, upper_release))
                            specifier_text = f">={lower},<{upper}"
                        except InvalidVersion:
                            specifier_text = ""
                    elif specifier_text.startswith("~") and not specifier_text.startswith("~="):
                        lower = specifier_text[1:]
                        try:
                            parsed = Version(lower)
                            release = list(parsed.release)
                            index = max(len(release) - 2, 1) if len(release) > 1 else 0
                            upper_release = release[:index + 1]
                            upper_release[index] += 1
                            upper_release.extend([0] * (len(release) - len(upper_release)))
                            upper = ".".join(map(str, upper_release))
                            specifier_text = f">={lower},<{upper}"
                        except InvalidVersion:
                            specifier_text = ""
                    elif re.fullmatch(r"[0-9][A-Za-z0-9.+!-]*", specifier_text):
                        specifier_text = f"=={specifier_text}"

                    try:
                        specifier = SpecifierSet(specifier_text)
                        versioned = [record for record in candidates if record.get("version")]
                        matching = []
                        for record in versioned:
                            try:
                                if Version(str(record["version"])) in specifier:
                                    matching.append(record)
                            except InvalidVersion:
                                continue
                        if versioned:
                            candidates = matching
                    except (InvalidSpecifier, InvalidVersion):
                        pass
                pending.extend(candidates)
                for candidate in candidates:
                    edges.setdefault((key, _package_key(candidate["name"], candidate.get("version"))), {})
    if virtual_keys:
        resolved = [r for r in resolved if _package_key(r["name"], r.get("version")) not in virtual_keys]
        edges = {
            (PROJECT_NODE_ID if src in virtual_keys else src, dst): {}
            for (src, dst) in edges if dst not in virtual_keys
        }
    return resolved, [{"source": s, "target": t} for (s, t) in edges]


def _collect_node_transitives(
    lock_path: Path,
    direct_dependencies: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Optional[str]]], List[Dict[str, str]], List[Dict[str, str]], Dict[str, List[Dict[str, str]]]]:
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read npm lockfile {lock_path}: {exc}") from exc

    records: List[Dict[str, Any]] = []
    if isinstance(data.get("packages"), dict):
        packages = data["packages"]
        for package_path, metadata in packages.items():
            if not package_path or not isinstance(metadata, dict):
                continue
            name = metadata.get("name")
            if not name:
                match = re.search(r"(?:^|/)node_modules/(@[^/]+/[^/]+|[^/]+)$", package_path)
                name = match.group(1) if match else None
            if not name:
                continue
            records.append({
                "name": name,
                "version": metadata.get("version"),
                "dependencies": [
                    {"name": child}
                    for group in ("dependencies", "optionalDependencies", "peerDependencies")
                    for child in (metadata.get(group) or {})
                ],
                "location": package_path,
                "hashes": _npm_integrity_hashes(metadata.get("integrity")),
            })

        # Prefer the nearest nested installation for a dependency edge.
        by_location = {record["location"]: record for record in records}
        for record in records:
            children: List[Dict[str, Optional[str]]] = []
            parent = record["location"]
            for group in ("dependencies", "optionalDependencies", "peerDependencies"):
                metadata = packages.get(parent, {})
                for child_name in (metadata.get(group) or {}):
                    location = parent
                    candidate = None
                    while True:
                        candidate = f"{location}/node_modules/{child_name}" if location else f"node_modules/{child_name}"
                        if candidate in by_location:
                            break
                        if not location:
                            candidate = None
                            break
                        location = location.rsplit("/node_modules/", 1)[0] if "/node_modules/" in location else ""
                    if candidate and candidate in by_location:
                        child = by_location[candidate]
                        children.append({"name": child["name"], "version": child.get("version")})
            record["dependencies"] = children
    else:
        def add_legacy_dependencies(dependencies: Dict[str, Any], outer_scopes: List[Dict[str, Any]]) -> None:
            # lockfileVersion 1: "dependencies" only nests conflicting copies; what a package
            # needs is in "requires" and is found in the nearest enclosing scope (npm hoisting).
            local = {n: m for n, m in dependencies.items() if isinstance(m, dict)}
            local_records: Dict[str, Dict[str, Any]] = {}
            for name, metadata in local.items():
                record = {"name": name, "version": metadata.get("version"), "dependencies": [],
                          "hashes": _npm_integrity_hashes(metadata.get("integrity"))}
                records.append(record)
                local_records[name] = record
            scopes = outer_scopes + [local]
            for name, metadata in local.items():
                nested_raw = metadata.get("dependencies") or {}
                nested = {n: m for n, m in nested_raw.items() if isinstance(m, dict)}
                add_legacy_dependencies(nested_raw, scopes)
                wanted = list(dict.fromkeys(list(nested) + list(metadata.get("requires") or {})))
                children = []
                for child in wanted:
                    for scope in reversed(scopes + [nested]):
                        if child in scope:
                            children.append({"name": child, "version": scope[child].get("version")})
                            break
                local_records[name]["dependencies"] = children

        add_legacy_dependencies(data.get("dependencies") or {}, [])

    src = [{
        "type": "node-lockfile",
        "path": str(lock_path)
    }]

    resolved, edges = _resolve_lock_graph(records, direct_dependencies)
    return resolved, src, edges, _hash_map(records, resolved)


def _load_toml(path: Path) -> Dict[str, Any]:
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib
        except ImportError as exc:
            raise RuntimeError("TOML lockfile parsing requires Python 3.11+ or the tomli package") from exc

    return tomllib.loads(path.read_text(encoding="utf-8"))


def _collect_python_lock_transitives(
    lock_path: Path,
    lock_type: str,
    direct_dependencies: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Optional[str]]], List[Dict[str, str]], List[Dict[str, str]], Dict[str, List[Dict[str, str]]]]:
    records: List[Dict[str, Any]] = []
    if lock_type == "pipenv":
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        for section in ("default", "develop"):
            for name, metadata in (data.get(section) or {}).items():
                if not isinstance(metadata, dict):
                    continue
                records.append({
                    "name": name,
                    "version": str(metadata.get("version", "")).lstrip("=") or None,
                    "hashes": _prefixed_hashes(metadata.get("hashes")),
                    "dependencies": [
                        {"name": child, "constraint": constraint}
                        for child, constraint in (metadata.get("dependencies") or {}).items()
                    ],
                })
        source_type = "pipenv-lock"
    else:
        data = _load_toml(lock_path)
        packages = data.get("package", [])
        for package in packages:
            dependencies = package.get("dependencies", [])
            if isinstance(dependencies, dict):
                children = [
                    {
                        "name": name,
                        "constraint": value.get("version") if isinstance(value, dict) else value,
                    }
                    for name, value in dependencies.items()
                ]
            else:
                children = [
                    {
                        "name": dep["name"],
                        "version": dep.get("version"),
                        "constraint": dep.get("version"),
                    }
                    for dep in dependencies
                    if isinstance(dep, dict) and dep.get("name")
                ]
            artifacts = [package.get("sdist")] + list(package.get("wheels") or []) + list(package.get("files") or [])
            records.append({
                "name": package.get("name"),
                "version": package.get("version"),
                "dependencies": children,
                "root": bool(package.get("source", {}).get("virtual")),
                "hashes": _prefixed_hashes([a.get("hash") for a in artifacts if isinstance(a, dict)]),
            })
        source_type = "python-uv-lock" if lock_type == "uv" else "python-poetry-lock"

    src = [{
        "type": source_type,
        "path": str(lock_path)
    }]

    resolved, edges = _resolve_lock_graph(records, direct_dependencies)
    if lock_type == "pipenv" and not any(r["dependencies"] for r in records):
        # Pipfile.lock does not record who needs whom: show every locked package, but say the chain is unknown.
        seen = {_package_key(r["name"], r.get("version")) for r in resolved}
        resolved += [
            {"name": r["name"], "version": r.get("version")}
            for r in records if _package_key(r["name"], r.get("version")) not in seen
        ]
        src[0]["edges_known"] = False
    return resolved, src, edges, _hash_map(records, resolved)


def _expand_from_lockfiles(
    project_root: Path,
    eco: str,
    direct_dependencies: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Optional[str]]], List[Dict[str, str]]]:
    """Resolved transitive packages and lockfile sources (no edges)."""
    resolved, sources, _edges, _hashes = _expand_from_lockfiles_with_edges(project_root, eco, direct_dependencies)
    return resolved, sources


def _expand_from_lockfiles_with_edges(
    project_root: Path,
    eco: str,
    direct_dependencies: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Optional[str]]], List[Dict[str, str]], List[Dict[str, str]], Dict[str, List[Dict[str, str]]]]:
    """Like ``_expand_from_lockfiles`` but also returns parent -> child edges."""
    if eco == "node":
        p = project_root / "package-lock.json"

        if p.exists():
            try:
                return _collect_node_transitives(p, direct_dependencies)
            except (AttributeError, TypeError, KeyError) as exc:
                raise ValueError(f"Could not read dependency lockfile {p}: unexpected structure ({exc})") from exc

        return [], [], [], {}

    if eco == "python":
        for lock, lock_type in (
            ("uv.lock", "uv"),
            ("poetry.lock", "poetry"),
            ("Pipfile.lock", "pipenv"),
        ):
            p = project_root / lock

            if p.exists():
                try:
                    return _collect_python_lock_transitives(p, lock_type, direct_dependencies)
                except (OSError, ValueError, AttributeError, TypeError, KeyError, json.JSONDecodeError) as exc:
                    raise ValueError(f"Could not read dependency lockfile {p}: {exc}") from exc

        return [], [], [], {}

    return [], [], [], {}


# ---------------- Offline license detection ----------------

def _detect_license_python(pkg: str, allow_network: bool = False) -> Tuple[str, str]:
    try:
        out = subprocess.check_output(
            [sys.executable, "-m", "pip", "show", pkg],
            stderr=subprocess.DEVNULL,
            text=True
        )

        lic_raw = None

        for line in out.splitlines():
            if line.lower().startswith("license:"):
                lic_raw = line.split(":", 1)[1].strip()
                break

        lic = _normalize_license_name(lic_raw)

        if lic != "UNKNOWN":
            return lic, "pip-show"

    except Exception:
        pass

    alias = _get_local_license_alias(pkg)
    if alias:
        return _normalize_license_name(alias), "local-alias"

    local_meta = _extract_license_from_local_metadata(pkg)
    if local_meta:
        lic = _normalize_license_name(local_meta)
        if lic != "UNKNOWN":
            return lic, "local-metadata"

    if not allow_network:
        return "UNKNOWN", "local-only"

    try:
        r = net.session().get(f"https://pypi.org/pypi/{pkg}/json", timeout=5)

        if r.ok:
            info = r.json().get("info", {})
            lic_raw = info.get("license")

            if not lic_raw:
                for c in info.get("classifiers", []):
                    if c.startswith("License ::"):
                        lic_raw = c.split("::")[-1].strip()
                        break

            lic = _normalize_license_name(lic_raw)
            return lic, "pypi"

    except Exception:
        pass

    return "UNKNOWN", "unknown"


def _detect_license_node(pkg: str, project_root: Path, version_hint: Optional[str], allow_network: bool = False) -> Tuple[str, str]:
    try:
        pkg_json = project_root / "node_modules" / pkg / "package.json"

        if pkg_json.exists():
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            lic_raw = data.get("license")

            if not lic_raw and isinstance(data.get("licenses"), list) and data["licenses"]:
                lic_raw = data["licenses"][0].get("type")

            lic = _normalize_license_name(lic_raw)

            if lic != "UNKNOWN":
                return lic, "node_modules"

    except Exception:
        pass

    if not allow_network:
        return "UNKNOWN", "local-only"

    try:
        ver = None

        if version_hint:
            m = re.search(r"\d+(\.\d+){0,2}", version_hint)

            if m:
                ver = m.group(0)

        url = f"https://registry.npmjs.org/{pkg}/" + (ver or "latest")
        r = net.session().get(url, timeout=5)

        if r.ok:
            data = r.json()
            lic_raw = data.get("license")

            if not lic_raw and isinstance(data.get("licenses"), list) and data["licenses"]:
                lic_raw = data["licenses"][0].get("type")

            lic = _normalize_license_name(lic_raw)
            return lic, "npm-registry"

    except Exception:
        pass

    return "UNKNOWN", "unknown"


def _detect_license_nuget(pkg: str, version_hint: Optional[str], allow_network: bool = False) -> Tuple[str, str]:
    if not allow_network:
        return "UNKNOWN", "local-only"

    try:
        registration_url = f"https://api.nuget.org/v3/registration5-semver1/{pkg.lower()}/index.json"
        r = net.session().get(registration_url, timeout=6)

        if not r.ok:
            return "UNKNOWN", "nuget"

        data = r.json()
        items = data.get("items", [])
        target_version = version_hint.lower() if version_hint else None

        for page in items:
            page_items = page.get("items")

            if page_items is None and page.get("@id"):
                page_response = net.session().get(page["@id"], timeout=6)

                if page_response.ok:
                    page_items = page_response.json().get("items", [])

            if not page_items:
                continue

            for item in page_items:
                catalog_entry = item.get("catalogEntry", {})
                version = str(catalog_entry.get("version", "")).lower()

                if target_version and version != target_version:
                    continue

                lic_raw = (
                    catalog_entry.get("licenseExpression")
                    or catalog_entry.get("licenseUrl")
                    or catalog_entry.get("license")
                )

                lic = _normalize_license_name(lic_raw)

                if lic != "UNKNOWN":
                    return lic, "nuget"

                if target_version:
                    return "UNKNOWN", "nuget"

        return "UNKNOWN", "nuget"

    except Exception:
        return "UNKNOWN", "nuget"


# ---------------- Vulnerability scanning OSV plus fallbacks ----------------

_CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _cvss3_base_score(vector: str) -> Optional[float]:
    """CVSS v3.x base score from a vector like 'CVSS:3.1/AV:N/AC:L/...' (None if not parseable)."""
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        iss = 1 - ((1 - _CVSS3_WEIGHTS["CIA"][m["C"]]) * (1 - _CVSS3_WEIGHTS["CIA"][m["I"]]) * (1 - _CVSS3_WEIGHTS["CIA"][m["A"]]))
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        exploit = 8.22 * _CVSS3_WEIGHTS["AV"][m["AV"]] * _CVSS3_WEIGHTS["AC"][m["AC"]] * pr * _CVSS3_WEIGHTS["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    total = min((1.08 if changed else 1.0) * (impact + exploit), 10)
    return math.ceil(round(total * 10, 6)) / 10


def _severity_from_osv_vuln(v: Dict[str, Any]) -> str:
    # 1) The advisory database's own label (GitHub advisories: CRITICAL / HIGH / MODERATE / LOW).
    db_sev = str((v.get("database_specific") or {}).get("severity") or "").upper()
    for needle, label in (("CRITICAL", "CRITICAL"), ("HIGH", "HIGH"), ("MODERATE", "MEDIUM"), ("MEDIUM", "MEDIUM"), ("LOW", "LOW")):
        if needle in db_sev:
            return label

    # 2) Otherwise score the CVSS data. The score field is usually a *vector string*, not a number.
    best: Optional[float] = None
    for entry in v.get("severity") or []:
        raw = str((entry or {}).get("score", "")).strip()
        if raw.upper().startswith("CVSS:3"):
            score = _cvss3_base_score(raw)
        else:
            try:
                score = float(raw)
            except ValueError:
                score = None
        if score is not None and (best is None or score > best):
            best = score
    if best is None:
        return "UNKNOWN"
    return "CRITICAL" if best >= 9.0 else "HIGH" if best >= 7.0 else "MEDIUM" if best >= 4.0 else "LOW"


def _nearest_fix_version(vuln: Dict[str, Any], installed: Optional[str]) -> Optional[str]:
    """Lowest fixed version above the installed one (advisories list one fix per release branch)."""
    fixes: List[str] = []
    for aff in vuln.get("affected") or []:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    fixes.append(str(ev["fixed"]))
    if not fixes:
        return None
    try:
        current = Version(str(installed))
        above = sorted((Version(f), f) for f in fixes if Version(f) > current)
        if above:
            return above[0][1]
    except InvalidVersion:
        pass
    return fixes[0]


_OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
_OSV_MAX_DETAILS = 300


def _osv_fetch_details(ids: List[str], failures: Optional[List[str]]) -> Dict[str, Dict[str, Any]]:
    """The batch endpoint returns only ids; severity and fixed versions live in each advisory."""
    details: Dict[str, Dict[str, Any]] = {}
    session = net.session()

    def fetch(vid: str) -> Dict[str, Any]:
        response = session.get(_OSV_VULN_URL + quote(vid, safe=""), timeout=10)
        response.raise_for_status()
        return response.json()

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {vid: pool.submit(fetch, vid) for vid in ids[:_OSV_MAX_DETAILS]}
        for vid, future in futures.items():
            try:
                details[vid] = future.result()
            except Exception as exc:
                if failures is not None:
                    failures.append(f"{vid}: {type(exc).__name__}: {exc}")
    return details


def _osv_querybatch(
    ecosystem: str,
    pkgs: List[Tuple[str, Optional[str]]],
    allow_network: bool = False,
    failures: Optional[List[str]] = None,
) -> List[Dict[str, Optional[str]]]:
    if not allow_network:
        return []

    queries = []
    names: List[str] = []
    versions: List[str] = []

    for name, ver in pkgs:
        if not ver:
            continue

        if ecosystem == "npm":
            m = re.search(r"\d+(\.\d+){0,2}", ver)

            if not m:
                continue

            ver = m.group(0)

        osv_ecosystem = (
            "PyPI" if ecosystem == "pypi"
            else "npm" if ecosystem == "npm"
            else "NuGet"
        )

        queries.append({
            "package": {
                "name": name,
                "ecosystem": osv_ecosystem
            },
            "version": ver
        })

        names.append(name)
        versions.append(ver)

    if not queries:
        return []

    try:
        r = net.session().post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": queries},
            timeout=10
        )

        r.raise_for_status()
        data = r.json()

    except Exception as exc:
        if failures is not None:  # a failed look-up must not look like "no vulnerabilities"
            failures.append(f"{type(exc).__name__}: {exc}")
        return []

    out: List[Dict[str, Optional[str]]] = []

    wanted = list(dict.fromkeys(
        v["id"] for res in data.get("results", []) for v in (res.get("vulns") or []) if v.get("id")
    ))
    details = _osv_fetch_details(wanted, failures) if wanted else {}

    for idx, res in enumerate(data.get("results", [])):
        vulns = res.get("vulns") or []

        for v in vulns:
            vid = v.get("id") or (v.get("aliases") or [None])[0]
            if vid in details:
                v = details[vid]
            elif vid in wanted:
                continue  # details could not be fetched: already reported as a failed look-up
            sev_label = _severity_from_osv_vuln(v)

            fix = _nearest_fix_version(v, versions[idx])

            out.append({
                "name": names[idx],
                "version": versions[idx],
                "id": vid,
                "severity": sev_label,
                "fix_version": fix,
                "title": v.get("summary") or v.get("details"),
            })

    return [
        v for v in out
        if (v.get("severity") or "").upper() in {"HIGH", "CRITICAL"}
    ]


def _version_tuple(version: Optional[str]) -> Tuple[int, ...]:
    if not version:
        return ()

    numbers = re.findall(r"\d+", str(version))

    return tuple(int(n) for n in numbers[:4])


def _version_lt(version: Optional[str], target: str) -> bool:
    current = _version_tuple(version)
    expected = _version_tuple(target)

    if not current or not expected:
        return False

    max_len = max(len(current), len(expected))
    current = current + (0,) * (max_len - len(current))
    expected = expected + (0,) * (max_len - len(expected))

    return current < expected


def _dotnet_fallback_vulns(deps: List[Dict[str, Any]]) -> List[Dict[str, Optional[str]]]:
    """
    Small deterministic fallback for well known NuGet demo findings.
    This is useful because OSV/NuGet matching can be incomplete or inconsistent.
    Keep this list small and conservative.
    """
    fallback_rules = {
        "newtonsoft.json": {
            "affected_below": "13.0.1",
            "id": "GHSA-5crp-9r3c-p9vr",
            "severity": "HIGH",
            "fix_version": "13.0.1",
            "title": "Improper handling of exceptional conditions in Newtonsoft.Json"
        },
        "system.text.encodings.web": {
            "affected_below": "4.5.1",
            "id": "GHSA-ghhp-997w-qr28",
            "severity": "HIGH",
            "fix_version": "4.5.1",
            "title": "System.Text.Encodings.Web vulnerability in older versions"
        }
    }

    out: List[Dict[str, Optional[str]]] = []

    for d in deps:
        name = str(d.get("name", ""))
        key = name.lower()
        version = d.get("version")

        rule = fallback_rules.get(key)

        if not rule:
            continue

        if _version_lt(version, rule["affected_below"]):
            out.append({
                "name": name,
                "version": version,
                "id": rule["id"],
                "severity": rule["severity"],
                "fix_version": rule["fix_version"],
                "title": rule["title"],
            })

    return out


def _dedupe_vulns(vulns: List[Dict[str, Optional[str]]]) -> List[Dict[str, Optional[str]]]:
    seen = set()
    out = []

    for v in vulns:
        key = (
            str(v.get("name", "")).lower(),
            str(v.get("version", "")),
            str(v.get("id", ""))
        )

        if key in seen:
            continue

        seen.add(key)
        out.append(v)

    return out


def _collect_known_vulns(path: Path, eco: str, deps: List[Dict[str, Any]], allow_network: bool = False) -> Tuple[List[Dict[str, Optional[str]]], Dict[str, str]]:
    sources: Dict[str, str] = {}
    failures: List[str] = []
    vulns: List[Dict[str, Optional[str]]] = []

    if eco == "node":
        osv = _osv_querybatch("npm", [(d["name"], d.get("version")) for d in deps], allow_network=allow_network, failures=failures)

        if osv:
            vulns.extend(osv)
            sources["node"] = "osv"
        elif not allow_network:
            sources["node"] = "offline-local-only"

    elif eco == "python":
        osv = _osv_querybatch("pypi", [(d["name"], d.get("version")) for d in deps], allow_network=allow_network, failures=failures)

        if osv:
            vulns.extend(osv)
            sources["python"] = "osv"
        elif not allow_network:
            sources["python"] = "offline-local-only"

    elif eco == "dotnet":
        osv = _osv_querybatch("nuget", [(d["name"], d.get("version")) for d in deps], allow_network=allow_network, failures=failures)
        fallback = _dotnet_fallback_vulns(deps) if allow_network else []

        if osv:
            vulns.extend(osv)
            sources["dotnet"] = "osv"

        if fallback:
            vulns.extend(fallback)
            sources["dotnet_fallback"] = "curated-known-nuget-findings"

        if not osv and not fallback:
            sources["dotnet"] = "offline-local-only" if not allow_network else "osv-no-high-critical-found"

    if failures:
        sources["osv_lookup"] = "failed"

    return _dedupe_vulns(vulns), sources


# ---------------- Main dependency analysis ----------------

def analyze_dependencies_file(path: Path, allow_network: bool = False) -> Dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    eco = detect_ecosystem(path.name, text)

    deps: List[Dict[str, Any]] = []

    if eco == "python":
        if path.name.endswith("requirements.txt") or path.suffix == ".txt":
            pairs = parse_requirements_txt(text)
        else:
            pairs = parse_pyproject(text)

        deps = [{"name": n, "version": v} for (n, v) in pairs]

    elif eco == "node":
        m = parse_package_json(text)
        deps = [{"name": k, "version": v} for k, v in m.items()]

    elif eco == "dotnet":
        pairs = parse_packages_config(text)
        deps = [{"name": n, "version": v} for (n, v) in pairs]

    project_name, local_map, local_extra = _inspect_local(path, eco, text)
    known_names = {_normalize_package_name(d["name"]) for d in deps}
    deps.extend(d for d in local_extra if _normalize_package_name(d["name"]) not in known_names)

    dependency_roots = [{"name": d["name"], "version": d.get("version")} for d in deps]
    transitive, dependency_sources, dependency_edges, dependency_hashes = _expand_from_lockfiles_with_edges(path.parent, eco, deps)

    if transitive:
        resolved_names = {_normalize_package_name(d["name"]) for d in transitive}
        deps = [
            d for d in deps
            if _normalize_package_name(d["name"]) not in resolved_names
        ]
        deps.extend(transitive)

    for d in deps:  # another project in this repo: never looked up online, never matched to a public package
        info = local_map.get(_normalize_package_name(d["name"]))
        if info:
            d["local"], d["local_path"] = True, info["path"]
    remote = [d for d in deps if not d.get("local")]

    license_risk: List[Dict[str, Any]] = []
    license_sources: Dict[str, str] = {}

    for d in deps:
        name = d["name"]
        ver_hint = d.get("version")

        if d.get("local"):
            license_risk.append({"name": name, "license": "LOCAL", "risk": "low"})
            license_sources[name] = "local"
            continue

        if eco == "python":
            lic, src = _detect_license_python(name, allow_network=allow_network)
        elif eco == "node":
            lic, src = _detect_license_node(name, path.parent, ver_hint, allow_network=allow_network)
        elif eco == "dotnet":
            lic, src = _detect_license_nuget(name, ver_hint, allow_network=allow_network)
        else:
            lic, src = "UNKNOWN", "unknown"

        lic_norm = _normalize_license_name(lic)
        risk = _risk_from_license(lic_norm)

        license_risk.append({
            "name": name,
            "license": lic_norm,
            "risk": risk
        })

        license_sources[name] = src

    known_vulns, vuln_sources = _collect_known_vulns(path, eco, remote, allow_network=allow_network)

    # ---- Standards Compliance Check ----
    standards_compliance = []
    for d in remote:
        pkg_name = d["name"]
        pkg_version = d.get("version")
        
        # Check compliance against all standards
        from .scan_standards import check_dependency_standards
        compliance_issues = check_dependency_standards(pkg_name, pkg_version, standard="all")
        standards_compliance.extend(compliance_issues)

    risk_lines: List[str] = []
    risk_lines.append("**Known high-profile vulnerabilities:**")

    if known_vulns:
        for v in known_vulns:
            pkg = v.get("name")
            ver = v.get("version") or "unknown"
            vid = v.get("id") or "Advisory"
            sev = (v.get("severity") or "").upper()
            fix = v.get("fix_version")
            fix_txt = f", fix: {fix}" if fix else ""

            risk_lines.append(f"- {pkg}@{ver} — {vid} ({sev}){fix_txt}")
    else:
        unpinned = [d["name"] for d in remote if not d.get("version")]

        if unpinned:
            risk_lines.append("- No high or critical vulnerabilities found because some packages are unpinned and cannot be audited precisely.")
        else:
            risk_lines.append("- No high or critical vulnerabilities found via OSV for the specified versions.")
            risk_lines.append("- This does not mean the dependencies are risk free.")

    risk_lines.append("")

    risky = [
        r for r in license_risk
        if r["risk"] == "high" and r["license"].upper() != "UNKNOWN"
    ]

    unknowns = [
        r for r in license_risk
        if r["license"].upper() == "UNKNOWN"
    ]

    risk_lines.append("**Risky licenses:**")

    if risky:
        for r in risky:
            risk_lines.append(f"- {r['name']}: {r['license']}")
    else:
        risk_lines.append("- None flagged as high risk based on license.")

    if unknowns:
        risk_lines.append("")
        show = unknowns[:10]
        risk_lines.append("**Unknown licenses top 10:**")

        for r in show:
            risk_lines.append(f"- {r['name']}: UNKNOWN")

        if len(unknowns) > 10:
            risk_lines.append(f"- … and {len(unknowns) - 10} more")

    risk_lines.append("")

    unpinned = [d["name"] for d in remote if not d.get("version")]

    if unpinned:
        risk_lines.append("**Unpinned packages:**")

        for n in unpinned[:20]:
            risk_lines.append(f"- {n}")

        if len(unpinned) > 20:
            risk_lines.append(f"- … and {len(unpinned) - 20} more")

        risk_lines.append("")

    if eco == "dotnet":
        legacy_candidates = [
            d for d in deps
            if d.get("version") and re.match(r"^[0-3]\.", str(d.get("version")))
        ]

        if legacy_candidates:
            risk_lines.append("**Legacy dependency signals:**")

            for d in legacy_candidates[:15]:
                risk_lines.append(
                    f"- {d['name']}@{d.get('version')} appears very old and should be reviewed."
                )

            if len(legacy_candidates) > 15:
                risk_lines.append(f"- … and {len(legacy_candidates) - 15} more")

            risk_lines.append("")

        risk_lines.append("**Dependency management model:**")
        risk_lines.append("- This project uses packages.config, which is common in older .NET Framework projects.")
        risk_lines.append("- Consider migrating to PackageReference if the project structure allows it.")
        risk_lines.append("")

    sug_lines: List[str] = []

    sug_lines.append("1. **Upgrade vulnerable packages**: apply the fixed versions listed above as soon as possible.")
    sug_lines.append("2. **Pin and update regularly**: keep versions pinned and schedule routine updates.")
    sug_lines.append("3. **Verify licenses**: ensure each dependency has a clear SPDX license compatible with your project.")

    if eco == "node":
        sug_lines.append("4. **Automate in CI**: run Noorlytics dependency scan and OSV checks on every PR.")

    elif eco == "python":
        sug_lines.append("4. **Automate in CI**: run Noorlytics dependency scan and OSV checks on every PR and pin versions in requirements.")

    elif eco == "dotnet":
        sug_lines.append("4. **Modernize dependency management**: consider migrating from packages.config to PackageReference.")
        sug_lines.append("5. **Review old NuGet packages**: prioritize upgrades for legacy packages that are several major versions behind.")
        sug_lines.append("6. **Check .NET Framework compatibility**: verify whether the project can move to a newer .NET Framework version or modern .NET.")

    else:
        sug_lines.append("4. **Automate in CI**: run Noorlytics dependency scan and OSV checks on every PR.")

    notes_sections = {
        "Risks": risk_lines,
        "Suggestions": sug_lines
    }

    notes_md = (
        "## Risks\n"
        + "\n".join(risk_lines)
        + "\n## Suggestions\n"
        + "\n".join(sug_lines)
    )

    return {
        "file": str(path),
        "ecosystem": eco,
        "dependencies": deps,
        "dependency_sources": dependency_sources,
        "dependency_edges": dependency_edges,
        "dependency_hashes": dependency_hashes,
        "dependency_roots": dependency_roots,
        "project_name": project_name,
        "local_dependencies": [{"name": d["name"], "path": d.get("local_path")} for d in deps if d.get("local")],
        "has_lockfile": bool(dependency_sources),
        "edges_known": all(src.get("edges_known", True) for src in dependency_sources),
        "license_risk": license_risk,
        "license_sources": license_sources,
        "vulnerability_sources": vuln_sources,
        "known_vulns": known_vulns,
        "standards_compliance": standards_compliance,
        "notes_md": notes_md,
        "notes_sections": notes_sections,
        "network_mode": "online" if allow_network else "offline",
        "allow_network": allow_network,
    }


def transform_analysis_to_findings(
    analysis_result: Dict[str, Any],
) -> FindingsCollection:
    """Transform dependency analysis result into normalized verified findings.

    Args:
        analysis_result: Output from analyze_dependencies_file()

    Returns:
        FindingsCollection with all findings normalized and tagged
    """
    manifest_path = analysis_result.get("file", "")
    collection = FindingsCollection(manifest_path=manifest_path)

    # Map known vulnerabilities
    for vuln in analysis_result.get("known_vulns", []):
        finding = FindingBuilder.vulnerability(
            package=vuln.get("name", "unknown"),
            current_version=vuln.get("version", "unknown"),
            advisory_id=vuln.get("id", "unknown-advisory"),
            severity=vuln.get("severity", "high").lower(),
            fix_version=vuln.get("fix_version"),
            source="osv",
            manifest_path=manifest_path,
        )
        collection.add(finding)

    # Map risky licenses
    for lic in analysis_result.get("license_risk", []):
        risk = lic.get("risk", "low")
        lic_name = lic.get("license", "UNKNOWN")

        if lic_name.upper() == "UNKNOWN":
            finding = FindingBuilder.license_unknown(
                package=lic.get("name", "unknown"),
                version=None,
                source=analysis_result.get("license_sources", {}).get(
                    lic.get("name", ""), "manifest"
                ),
                manifest_path=manifest_path,
            )
        elif risk == "high":
            finding = FindingBuilder.license_risk(
                package=lic.get("name", "unknown"),
                license_name=lic_name,
                version=None,
                source=analysis_result.get("license_sources", {}).get(
                    lic.get("name", ""), "manifest"
                ),
                manifest_path=manifest_path,
            )
        else:
            continue  # Skip low/medium risk licenses

        collection.add(finding)

    # Map unpinned dependencies
    for dep in analysis_result.get("dependencies", []):
        if not dep.get("version") and not dep.get("local"):  # your own project in this repo cannot be pinned
            finding = FindingBuilder.unpinned_dependency(
                package=dep.get("name", "unknown"),
                source="manifest",
                manifest_path=manifest_path,
            )
            collection.add(finding)

    # Map legacy dependencies (dotnet specific)
    if analysis_result.get("ecosystem") == "dotnet":
        for dep in analysis_result.get("dependencies", []):
            version = dep.get("version", "")
            if version and re.match(r"^[0-3]\.", str(version)):
                finding = FindingBuilder.legacy_dependency(
                    package=dep.get("name", "unknown"),
                    version=version,
                    ecosystem="dotnet",
                    source="heuristic",
                    manifest_path=manifest_path,
                )
                collection.add(finding)

    return collection