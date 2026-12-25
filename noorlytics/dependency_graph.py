"""Build the dependency graph JSON consumed by the graph viewer.

The output is a versioned contract (``schema_version``) so the same viewer can be
fed from an embedded HTML report today and from ``noor serve`` or a hosted
service later. See docs/superpowers/specs/2026-12-23-dependency-graph-design.md.
"""

from __future__ import annotations

from collections import deque
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set

from .analyze_dependencies import PROJECT_NODE_ID, _normalize_package_name, _package_key

SCHEMA_VERSION = 1
ROOT_ID = PROJECT_NODE_ID
RISK_ORDER = ["none", "low", "medium", "high", "critical"]
_RANK = {name: i for i, name in enumerate(RISK_ORDER)}
_SEVERITY_ALIASES = {"moderate": "medium", "important": "high"}


def _severity(raw: Any) -> str:
    value = _SEVERITY_ALIASES.get(str(raw or "").strip().lower(), str(raw or "").strip().lower())
    return value if value in ("low", "medium", "high", "critical") else "medium"


_VERSION_PREFIX = re.compile(r"\d+(\.\d+){0,2}")


def _same_version(node_version: Any, advisory_version: Any) -> bool:
    """OSV is queried with the plain number pulled out of a range ("^4.17.0" -> "4.17.0",
    "1.0.0-beta.1" -> "1.0.0"), so compare against that too, not only the raw string."""
    if not node_version or not advisory_version:
        return True
    node_version, advisory_version = str(node_version), str(advisory_version)
    if node_version == advisory_version:
        return True
    match = _VERSION_PREFIX.search(node_version)
    return bool(match) and match.group(0) == advisory_version


_LOCKFILE_HINT = {
    "node": "Add a package-lock.json",
    "python": "Add a lockfile (uv.lock, poetry.lock or Pipfile.lock)",
}


def _worst(risks) -> str:
    return max(risks, key=_RANK.__getitem__, default="none")


def _license_risk_level(license_risk: str) -> str:
    # Only a known restrictive licence counts as a risk. "Unknown" is very common offline
    # (nothing installed to inspect); colouring it would drown out real problems.
    return "medium" if license_risk == "high" else "none"


def build_dependency_graph(result: Dict[str, Any]) -> Dict[str, Any]:
    """Convert an ``analyze_dependencies_file`` result into the graph contract."""
    manifest = str(result.get("file") or "")
    has_lockfile = bool(result.get("has_lockfile"))
    edges_known = result.get("edges_known", True) is not False
    mode = result.get("network_mode") if result.get("network_mode") in ("online", "offline") else None
    if mode == "online" and (result.get("vulnerability_sources") or {}).get("osv_lookup") == "failed":
        mode = "failed"  # the look-up errored: that is not the same as "no vulnerabilities"

    licenses = {
        _normalize_package_name(item.get("name", "")): item
        for item in result.get("license_risk") or []
    }
    vulns_by_name: Dict[str, List[Dict[str, Any]]] = {}
    for vuln in result.get("known_vulns") or []:
        vulns_by_name.setdefault(_normalize_package_name(vuln.get("name", "")), []).append(vuln)

    # ---- package nodes ----
    packages: Dict[str, Dict[str, Any]] = {}
    for dep in result.get("dependencies") or []:
        name, version = dep.get("name"), dep.get("version")
        if not name:
            continue
        node_id = _package_key(name, version)
        if node_id in packages:
            continue
        norm = _normalize_package_name(name)
        lic = licenses.get(norm, {})
        seen_ids: Set[str] = set()
        vulns = []
        for vuln in vulns_by_name.get(norm, []):
            vuln_version = vuln.get("version")
            if not _same_version(version, vuln_version):
                continue
            vuln_id = str(vuln.get("id") or "advisory")
            if vuln_id in seen_ids:
                continue
            seen_ids.add(vuln_id)
            vulns.append({
                "id": vuln_id,
                "severity": _severity(vuln.get("severity")),
                "fix_version": vuln.get("fix_version"),
            })
        license_risk = str(lic.get("risk") or "unknown").lower()
        risk = _worst([v["severity"] for v in vulns] + [_license_risk_level(license_risk)])
        packages[node_id] = {
            "id": node_id,
            "name": name,
            "version": version,
            "direct": False,
            "depth": None,
            "required_by": [],
            "requires": [],
            "license": lic.get("license") or "UNKNOWN",
            "license_risk": license_risk,
            "vulns": vulns,
            "risk": risk,
            "inherited_risk": "none",
            "descendant_count": 0,
            "security_check": (
                "unknown" if mode is None else mode if mode in ("offline", "failed")
                else "checked" if version else "no_version"
            ),
        }

    # ---- edges (only between known packages, no duplicates, no self loops) ----
    children: Dict[str, List[str]] = {node_id: [] for node_id in packages}
    parents: Dict[str, List[str]] = {node_id: [] for node_id in packages}
    project_targets: List[str] = []
    for edge in result.get("dependency_edges") or []:
        src, dst = edge.get("source"), edge.get("target")
        if src == ROOT_ID:
            if dst in packages and dst not in project_targets:
                project_targets.append(dst)
        elif src in packages and dst in packages and src != dst and dst not in children[src]:
            children[src].append(dst)
            parents[dst].append(src)

    # ---- which packages the project asks for itself ----
    root_names = {_normalize_package_name(r.get("name", "")) for r in result.get("dependency_roots") or []}
    by_name: Dict[str, List[str]] = {}
    for node_id, node in packages.items():
        by_name.setdefault(_normalize_package_name(node["name"]), []).append(node_id)
    direct_ids: List[str] = list(project_targets)
    if project_targets:
        # The resolver told us exactly which installs the project asked for. Manifest packages the
        # lockfile did not resolve are still the project's own.
        direct_ids.extend(
            i for i in packages
            if not parents[i] and _normalize_package_name(packages[i]["name"]) in root_names and i not in direct_ids
        )
    else:
        # No resolver hint (no lockfile, or edges supplied by another tool): go by name.
        for norm, ids in by_name.items():
            if norm not in root_names:
                continue
            # Several versions of one name: the ones nothing else pulls in are the project's own.
            chosen = ids if len(ids) == 1 else ([i for i in ids if not parents[i]] or ids)
            direct_ids.extend(i for i in chosen if i not in direct_ids)
    # A package nothing else requires can only be there because the project wants it,
    # unless the lockfile simply does not say who needs what.
    unknown_origin: List[str] = []
    for i in packages:
        if not parents[i] and i not in direct_ids:
            (direct_ids if edges_known else unknown_origin).append(i)
    for node_id in direct_ids:
        packages[node_id]["direct"] = True

    # ---- depth: shortest path from the project (breadth first, cycle safe) ----
    def walk(starts: List[str], first_depth: int) -> None:
        queue = deque()
        for node_id in starts:
            if packages[node_id]["depth"] is None:
                packages[node_id]["depth"] = first_depth
                queue.append(node_id)
        while queue:
            current = queue.popleft()
            for child in children[current]:
                if packages[child]["depth"] is None:
                    packages[child]["depth"] = packages[current]["depth"] + 1
                    queue.append(child)

    walk(direct_ids, 1)
    walk(unknown_origin, 1)  # shown beside the direct ones: we know they are used, not by whom
    for node_id in sorted(packages):  # entry-less cycles: pick a deterministic entry point
        if packages[node_id]["depth"] is None:
            packages[node_id]["direct"] = True
            direct_ids.append(node_id)
            walk([node_id], 1)

    # ---- relationships, descendants and inherited risk ----
    for node_id, node in packages.items():
        node["requires"] = sorted(children[node_id])
        node["required_by"] = sorted(parents[node_id]) + ([ROOT_ID] if node["direct"] else [])
        seen: Set[str] = set()
        stack = list(children[node_id])
        while stack:
            current = stack.pop()
            if current in seen or current == node_id:
                continue
            seen.add(current)
            stack.extend(children[current])
        node["descendant_count"] = len(seen)
        node["inherited_risk"] = _worst(packages[d]["risk"] for d in seen)

    # ---- project root node ----
    project_name = Path(manifest).resolve().parent.name if manifest else ""
    root = {
        "id": ROOT_ID,
        "name": project_name or "project",
        "version": None,
        "direct": False,
        "depth": 0,
        "required_by": [],
        "requires": sorted(direct_ids),
        "license": None,
        "license_risk": "none",
        "vulns": [],
        "risk": "none",
        "inherited_risk": _worst(n["risk"] for n in packages.values()),
        "descendant_count": len(packages),
    }

    ordered = sorted(packages.values(), key=lambda n: (n["depth"], n["name"].lower(), str(n["version"])))
    edges = [{"source": ROOT_ID, "target": i} for i in root["requires"]]
    edges += [{"source": s, "target": t} for s in sorted(children) for t in sorted(children[s])]

    by_risk = {level: 0 for level in RISK_ORDER}
    for node in ordered:
        by_risk[node["risk"]] += 1
    direct_count = sum(1 for n in ordered if n["direct"])
    notes: List[str] = []
    manifest_name = Path(manifest).name or "the manifest"
    if not has_lockfile and ordered:
        if result.get("ecosystem") == "dotnet":
            notes.append(
                f"{manifest_name} lists packages in a flat list and does not record which package needs which, "
                "so the chain of dependencies cannot be shown; every package is drawn beside the others."
            )
        else:
            hint = _LOCKFILE_HINT.get(
                str(result.get("ecosystem")), "Add a lockfile supported by your package manager"
            )
            notes.append(
                f"No supported lockfile was found next to {manifest_name}, so only the packages the project "
                f"lists itself are shown. {hint} to see what each package brings in."
            )
    if has_lockfile and not edges_known and ordered:
        notes.append(
            "Your lockfile lists every package but does not say which one needs which, so the packages "
            "brought in behind the scenes are shown beside the ones you chose instead of as a chain."
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "manifest": manifest,
        "ecosystem": result.get("ecosystem"),
        "has_lockfile": has_lockfile,
        "edges_known": edges_known,
        "vulnerability_check": mode,
        "notes": notes,
        "summary": {
            "total": len(ordered),
            "direct": direct_count,
            "transitive": len(ordered) - direct_count,
            "max_depth": max((n["depth"] for n in ordered), default=0),
            "vulnerable": sum(1 for n in ordered if n["vulns"]),
            "risky_licenses": sum(1 for n in ordered if n["license_risk"] == "high"),
            "unknown_licenses": sum(1 for n in ordered if n["license_risk"] == "unknown"),
            "by_risk": by_risk,
        },
        "nodes": [root] + ordered,
        "edges": edges,
    }
