"""CycloneDX 1.5 SBOM (JSON) built from the dependency graph.

The graph (dependency_graph.py) already knows the packages, who needs whom, licences and
advisories; lockfile checksums come in separately. Rules this module keeps on purpose:

* Never invent data. A licence that is unknown is left out; a version that is only a range
  ("^4.17.0") is not published as a version; a "dependsOn" entry is only written for a package
  when we really know its dependencies (an empty list would claim "has none").
* Whether security look-ups ran is recorded, so an empty vulnerability list is not misread as clean.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from .analyze_dependencies import _normalize_package_name
from .dependency_graph import ROOT_ID

SPEC_VERSION = "1.5"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.5.schema.json"

_SPDX = [
    "0BSD", "AFL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-1.1", "Apache-2.0", "Artistic-2.0",
    "BlueOak-1.0.0", "BSD-1-Clause", "BSD-2-Clause", "BSD-3-Clause", "BSD-4-Clause", "BSL-1.0",
    "CC-BY-3.0", "CC-BY-4.0", "CC-BY-SA-4.0", "CC0-1.0", "CDDL-1.0", "EPL-1.0", "EPL-2.0", "EUPL-1.2",
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "ISC", "LGPL-2.1-only",
    "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MIT-0", "MPL-1.1", "MPL-2.0",
    "OFL-1.1", "PostgreSQL", "Python-2.0", "Unlicense", "WTFPL", "Zlib",
]
_SPDX_BY_LOWER = {name.lower(): name for name in _SPDX}
# Older spellings that Noorlytics' licence normaliser (and many registries) still emit.
_SPDX_BY_LOWER.update({
    "gpl-2.0": "GPL-2.0-only", "gpl-3.0": "GPL-3.0-only", "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0-only", "agpl-3.0": "AGPL-3.0-only", "gpl-2.0+": "GPL-2.0-or-later",
    "gpl-3.0+": "GPL-3.0-or-later", "bsd": "BSD-3-Clause",
})

_PURL_TYPE = {"node": "npm", "python": "pypi", "dotnet": "nuget"}
_EXACT_VERSION = re.compile(r"^\d[0-9A-Za-z.+!_-]*$")
_WILDCARD = re.compile(r"(^|\.)[xX*]($|\.)")
_TOKEN = re.compile(r"\(|\)|[^\s()]+")
_SEVERITIES = {"low", "medium", "high", "critical"}


def _is_exact_version(version: Any) -> bool:
    text = str(version or "")
    return bool(_EXACT_VERSION.match(text)) and not _WILDCARD.search(text)


def _purl(ecosystem: Optional[str], name: str, version: Optional[str]) -> str:
    kind = _PURL_TYPE.get(str(ecosystem), "generic")
    if kind == "pypi":
        path = quote(_normalize_package_name(name), safe="")
    elif kind == "npm" and name.startswith("@") and "/" in name:
        scope, _, rest = name.partition("/")
        path = f"{quote(scope, safe='')}/{quote(rest, safe='')}"
    else:
        path = quote(name, safe="")
    suffix = f"@{quote(version, safe='')}" if version else ""
    return f"pkg:{kind}/{path}{suffix}"


def _licenses(value: Any) -> Optional[List[Dict[str, Any]]]:
    text = str(value or "").strip()
    if not text or text.upper() in ("UNKNOWN", "NONE", "NOASSERTION"):
        return None
    if text.lower() in _SPDX_BY_LOWER:
        return [{"license": {"id": _SPDX_BY_LOWER[text.lower()]}}]
    tokens = _TOKEN.findall(text)
    if any(t in ("OR", "AND") for t in tokens):
        parts = []
        for token in tokens:
            if token in ("(", ")", "OR", "AND"):
                parts.append(token)
            elif token.lower() in _SPDX_BY_LOWER:
                parts.append(_SPDX_BY_LOWER[token.lower()])
            else:
                parts = []
                break
        if parts:
            return [{"expression": " ".join(parts).replace("( ", "(").replace(" )", ")")}]
    return [{"license": {"name": text}}]


def _tool_version() -> str:
    try:
        from importlib.metadata import version
        return version("noorlytics")
    except Exception:
        return "0.1.0"


def build_sbom(
    graph: Dict[str, Any],
    hashes: Optional[Dict[str, List[Dict[str, str]]]] = None,
    *,
    timestamp: Optional[str] = None,
    serial: Optional[str] = None,
) -> Dict[str, Any]:
    """Return a CycloneDX 1.5 document (a dict ready for ``json.dumps``).

    ``hashes`` maps package id -> [{"alg": "SHA-256", "content": "<hex>"}, ...] (lockfile checksums).
    ``timestamp`` / ``serial`` exist so tests and reproducible builds can pin them.
    """
    hashes = hashes or {}
    ecosystem = graph.get("ecosystem")
    nodes = {n["id"]: n for n in graph.get("nodes", [])}
    root = nodes.get(ROOT_ID, {"name": "project", "requires": []})
    packages = [n for n in graph.get("nodes", []) if n["id"] != ROOT_ID]
    # Dependencies are only stated when the lockfile really describes them.
    edges_known = bool(graph.get("has_lockfile")) and graph.get("edges_known", True) is not False

    components: List[Dict[str, Any]] = []
    for node in packages:
        version = node.get("version")
        exact = _is_exact_version(version)
        component: Dict[str, Any] = {
            "type": "library",
            "bom-ref": node["id"],
            "name": node["name"],
        }
        if exact:
            component["version"] = str(version)
        component["purl"] = _purl(ecosystem, node["name"], str(version) if exact else None)
        licenses = _licenses(node.get("license"))
        if licenses:
            component["licenses"] = licenses
        if hashes.get(node["id"]):
            component["hashes"] = [dict(h) for h in hashes[node["id"]]]
        if version and not exact:
            component["properties"] = [{"name": "noorlytics:declared-version", "value": str(version)}]
        if node.get("local"):  # not a registry package: say so instead of letting a tool look it up
            component.setdefault("properties", []).append({"name": "noorlytics:local-project", "value": "true"})
        components.append(component)

    dependencies: List[Dict[str, Any]] = [{"ref": ROOT_ID, "dependsOn": list(root.get("requires", []))}]
    if edges_known:
        dependencies += [{"ref": n["id"], "dependsOn": list(n.get("requires", []))} for n in packages]

    advisories: Dict[str, Dict[str, Any]] = {}
    for node in packages:
        for vuln in node.get("vulns", []):
            entry = advisories.setdefault(vuln["id"], {
                "id": vuln["id"],
                "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{quote(vuln['id'], safe='')}"},
                "ratings": [{
                    "source": {"name": "OSV"},
                    "severity": vuln["severity"] if vuln.get("severity") in _SEVERITIES else "unknown",
                }],
                "affects": [],
                "_fixes": [],
            })
            entry["affects"].append({"ref": node["id"]})
            if vuln.get("fix_version"):
                entry["_fixes"].append(f"upgrade {node['name']} to {vuln['fix_version']} or later")
    vulnerabilities = []
    for entry in advisories.values():
        fixes = entry.pop("_fixes")
        if fixes:
            entry["recommendation"] = "; ".join(fixes).capitalize() + "."
        vulnerabilities.append(entry)

    bom: Dict[str, Any] = {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "noorlytics", "version": _tool_version()}]},
            "component": {"type": "application", "bom-ref": ROOT_ID, "name": root.get("name") or "project"},
            "properties": [
                {"name": "noorlytics:vulnerability-check", "value": graph.get("vulnerability_check") or "unknown"},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }
    if components and not edges_known:
        bom["compositions"] = [{"aggregate": "unknown", "dependencies": sorted(c["bom-ref"] for c in components)}]
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities
    return bom
