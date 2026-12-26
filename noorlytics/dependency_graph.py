"""Build the dependency graph JSON consumed by the graph viewer.

The output is a versioned contract (``schema_version``) so the same viewer can be
fed from an embedded HTML report today and from ``noor serve`` or a hosted
service later. See docs/superpowers/specs/2026-12-23-dependency-graph-design.md.
"""

from __future__ import annotations

import copy
from collections import deque
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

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
    local_by_name = {_normalize_package_name(d.get("name", "")): d.get("path") for d in result.get("local_dependencies") or []}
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
        is_local = norm in local_by_name
        seen_ids: Set[str] = set()
        vulns = []
        for vuln in [] if is_local else vulns_by_name.get(norm, []):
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
        license_risk = "none" if is_local else str(lic.get("risk") or "unknown").lower()
        risk = _worst([v["severity"] for v in vulns] + [_license_risk_level(license_risk)])
        packages[node_id] = {
            "id": node_id,
            "name": name,
            "version": version,
            "direct": False,
            "depth": None,
            "required_by": [],
            "requires": [],
            "license": None if is_local else (lic.get("license") or "UNKNOWN"),
            "license_risk": license_risk,
            "vulns": vulns,
            "risk": risk,
            "inherited_risk": "none",
            "descendant_count": 0,
            "security_check": (
                "local" if is_local else
                "unknown" if mode is None else mode if mode in ("offline", "failed")
                else "checked" if version else "no_version"
            ),
        }
        if is_local:
            packages[node_id]["local"] = {"path": local_by_name[norm]}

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
        "project_name": result.get("project_name"),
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


# ---------------------------------------------------------------------------
# Business decisions (from `noor assess`) attached to the graph
# ---------------------------------------------------------------------------

_PRIORITIES = ("P1", "P2", "P3", "P4")
_DECISION_FIELDS = (
    "title", "category", "rationale", "recommended_action", "owner_hint",
    "target_timeframe", "effort_estimate", "business_impact",
)


def _decision_dict(decision: Any) -> Dict[str, Any]:
    raw = decision.to_dict() if hasattr(decision, "to_dict") else dict(decision)
    out: Dict[str, Any] = {
        "id": raw.get("decision_id") or raw.get("id"),
        "priority": str(getattr(raw.get("priority"), "value", raw.get("priority")) or "P4"),
    }
    for key in _DECISION_FIELDS:
        value = raw.get(key)
        out[key] = str(getattr(value, "value", value)) if value is not None else ""
    out["tradeoff_summary"] = dict(raw.get("tradeoff_summary") or {})
    out["affected_packages"] = [str(p) for p in raw.get("affected_packages") or []]
    return out


def _match_package(entry: str, by_name: Dict[str, List[str]]) -> List[str]:
    """Node ids a decision's package string refers to: 'name', 'name@version' or '@scope/name@version'."""
    name, version = (entry.rsplit("@", 1) if "@" in entry[1:] else (entry, None))
    candidates = by_name.get(_normalize_package_name(name), [])
    if version:
        exact = _package_key(name, version)
        if exact in candidates:
            return [exact]
    return candidates


def attach_decisions(
    graph: Dict[str, Any],
    decisions: List[Any],
    context: Optional[Dict[str, Any]] = None,
    *,
    version: Optional[int] = None,
) -> Dict[str, Any]:
    """Add business decisions to the graph (in place) so the viewer can show what to do and where.

    ``decisions`` are ``Decision`` objects or their dicts. Each decision lists the graph nodes it affects
    (matched by normalised package name; ``name@version`` narrows to that version when it exists).
    A graph without this call has no ``decisions`` key at all, which the viewer reads as "not assessed",
    as opposed to an empty list, which means "assessed, nothing to decide".
    """
    package_nodes = [n for n in graph["nodes"] if n["id"] != ROOT_ID]
    by_name: Dict[str, List[str]] = {}
    for node in package_nodes:
        by_name.setdefault(_normalize_package_name(node["name"]), []).append(node["id"])
        node["decision_ids"] = []

    flattened = [_decision_dict(d) for d in decisions]
    flattened.sort(key=lambda d: (_PRIORITIES.index(d["priority"]) if d["priority"] in _PRIORITIES else len(_PRIORITIES), d["title"].lower(), str(d["id"])))
    order = {n["id"]: i for i, n in enumerate(package_nodes)}
    nodes_by_id = {n["id"]: n for n in package_nodes}
    for decision in flattened:
        matched = {i for entry in decision["affected_packages"] for i in _match_package(entry, by_name)}
        decision["affected_nodes"] = sorted(matched, key=order.__getitem__)
        for node_id in decision["affected_nodes"]:
            nodes_by_id[node_id]["decision_ids"].append(decision["id"])

    graph["decisions"] = flattened
    graph["summary"]["decisions"] = {"total": len(flattened), **{p: sum(1 for d in flattened if d["priority"] == p) for p in _PRIORITIES}}
    if context is not None:
        graph["decision_context"] = {**context, **({"assessment_version": version} if version is not None else {})}
    else:
        graph.pop("decision_context", None)
    return graph


# ---------------------------------------------------------------------------
# Several files, one map (``noor deps-graph <folder>``)
# ---------------------------------------------------------------------------

MANIFEST_PREFIX = "manifest:"


def _combine_checks(checks: List[Optional[str]]) -> Optional[str]:
    """What the combined map may claim about security look-ups: never more than every file achieved."""
    if "failed" in checks:
        return "failed"
    if checks and all(c == "online" for c in checks):
        return "online"
    if checks and all(c == "offline" for c in checks):
        return "offline"
    return None


def merge_graphs(items: Sequence[Tuple[str, Dict[str, Any]]], *, folder_name: str, folder_path: str) -> Dict[str, Any]:
    """Merge per-file graphs into one: folder (root) -> dependency files -> packages.

    ``items`` is ``[(relative_path, graph), ...]`` where each graph comes from ``build_dependency_graph``
    (optionally with ``attach_decisions``). Package ids get an ecosystem prefix so npm ``requests`` and PyPI
    ``requests`` stay apart; the same package in several files of one ecosystem becomes one node with several
    parents. Decisions stay per file (their ids are prefixed and they remember their file). The inputs are not modified.
    """
    items = list(items)
    if not items:
        raise ValueError("Nothing to merge: give at least one dependency graph.")
    rels = [rel for rel, _ in items]
    if len(set(rels)) != len(rels):
        raise ValueError("Every dependency file must have a different path.")

    packages: Dict[str, Dict[str, Any]] = {}
    children: Dict[str, List[str]] = {}
    manifests: List[Dict[str, Any]] = []
    decisions: List[Dict[str, Any]] = []
    assessed, context, notes = False, None, []

    for idx, (rel, graph) in enumerate(items):
        eco = graph.get("ecosystem") or "unknown"
        nodes = {n["id"]: n for n in graph["nodes"]}
        remap = {i: f"{eco}:{i}" for i in nodes if i != ROOT_ID}
        asked = [remap[i] for i in nodes[ROOT_ID]["requires"] if i in remap]
        orphans = [remap[i] for i, n in nodes.items() if i != ROOT_ID and not n["direct"] and not n["required_by"]]
        has_decisions = "decisions" in graph
        assessed = assessed or has_decisions
        for old_id, node in nodes.items():
            if old_id == ROOT_ID:
                continue
            new_id = remap[old_id]
            decision_ids = [f"m{idx}:{d}" for d in node.get("decision_ids", [])]
            if new_id not in packages:
                merged_node = copy.deepcopy(node)
                merged_node.update(id=new_id, ecosystem=eco, sources=[rel], requires=[], required_by=[],
                                   direct=False, depth=None)
                if has_decisions or "decision_ids" in node:
                    merged_node["decision_ids"] = decision_ids
                packages[new_id], children[new_id] = merged_node, []
            else:
                existing = packages[new_id]
                existing["sources"].append(rel)
                have = {v["id"] for v in existing["vulns"]}
                existing["vulns"].extend(copy.deepcopy(v) for v in node["vulns"] if v["id"] not in have)
                existing["risk"] = _worst([existing["risk"], node["risk"]] + [v["severity"] for v in existing["vulns"]])
                if existing.get("license") in (None, "UNKNOWN") and node.get("license") not in (None, "UNKNOWN"):
                    existing["license"], existing["license_risk"] = node["license"], node["license_risk"]
                if has_decisions or "decision_ids" in node:
                    existing.setdefault("decision_ids", []).extend(decision_ids)
            for child in node["requires"]:
                if remap[child] not in children[new_id]:
                    children[new_id].append(remap[child])
        folder = Path(graph["manifest"]).resolve().parent if graph.get("manifest") else None
        manifests.append({"id": f"{MANIFEST_PREFIX}{rel}", "rel": rel, "eco": eco, "asked": asked,
                          "orphans": orphans, "graph": graph, "dir": folder, "name": graph.get("project_name"),
                          "locals": [(remap[n["id"]], n) for n in nodes.values() if n["id"] != ROOT_ID and n.get("local")]})
        if has_decisions:
            context = context or graph.get("decision_context")
            for d in graph["decisions"]:
                item = copy.deepcopy(d)
                item["id"] = f"m{idx}:{d['id']}"
                item["affected_nodes"] = [remap[i] for i in d.get("affected_nodes", []) if i in remap]
                item["manifest"] = rel
                decisions.append(item)
        for note in graph.get("notes") or []:
            tagged = f"{rel}: {note}"  # the per-file wording only names the file's base name
            if tagged not in notes:
                notes.append(tagged)

    # ---- local projects: a package that IS another file of the folder brings in everything that file needs ----
    by_dir: Dict[Tuple[str, Path], List[Dict[str, Any]]] = {}
    by_name: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for m in manifests:
        if m["dir"] is not None:
            by_dir.setdefault((m["eco"], m["dir"]), []).append(m)
        if m["name"]:
            by_name.setdefault((m["eco"], _normalize_package_name(m["name"])), []).append(m)
    for m in manifests:
        for node_id, original in m["locals"]:
            path = original["local"].get("path")
            if path:  # the spec names a folder: only the files in exactly that folder
                targets = by_dir.get((m["eco"], Path(path).resolve()), [])
            else:     # ``workspace:`` and friends name no folder: a name match, but only if it is unambiguous
                targets = by_name.get((m["eco"], _normalize_package_name(original["name"])), [])
                targets = targets if len(targets) == 1 else []
            targets = [t for t in targets if t is not m]
            if not targets:
                continue
            for target in targets:
                for child in sorted(set(target["asked"]) | set(target["orphans"])):
                    if child != node_id and child not in children[node_id]:
                        children[node_id].append(child)
            packages[node_id]["local"]["files"] = [t["rel"] for t in targets]
            packages[node_id]["local"]["file"] = targets[0]["rel"]

    # ---- relationships ----
    parents: Dict[str, List[str]] = {i: [] for i in packages}
    for parent, kids in children.items():
        for kid in kids:
            parents[kid].append(parent)
    manifest_ids = [m["id"] for m in manifests]
    file_requires: Dict[str, List[str]] = {}
    for m in manifests:
        file_requires[m["id"]] = sorted(set(m["asked"]) | set(m["orphans"]))
        for pid in m["asked"]:
            packages[pid]["direct"] = True
    for pid, node in packages.items():
        node["required_by"] = sorted(parents[pid]) + [mid for mid in manifest_ids if pid in file_requires[mid]]
        node["requires"] = sorted(children[pid])

    # ---- depth: root 0, files 1, packages from 2 (shortest route, cycle safe) ----
    queue = deque()
    for mid in manifest_ids:
        for pid in file_requires[mid]:
            if packages[pid]["depth"] is None:
                packages[pid]["depth"] = 2
                queue.append(pid)
    while queue:
        current = queue.popleft()
        for kid in children[current]:
            if packages[kid]["depth"] is None:
                packages[kid]["depth"] = packages[current]["depth"] + 1
                queue.append(kid)
    for node in packages.values():  # cannot happen for graphs built by build_dependency_graph; stay safe anyway
        if node["depth"] is None:
            node["depth"] = 2

    def below(start: Sequence[str]) -> Set[str]:
        seen: Set[str] = set()
        stack = list(start)
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(children[cur])
        return seen

    for pid, node in packages.items():
        seen = below(children[pid]) - {pid}
        node["descendant_count"] = len(seen)
        node["inherited_risk"] = _worst(packages[d]["risk"] for d in seen)

    manifest_nodes = []
    for m in manifests:
        seen = below(file_requires[m["id"]])
        g = m["graph"]
        manifest_nodes.append({
            "id": m["id"], "kind": "manifest", "name": m["rel"], "version": None, "ecosystem": m["eco"],
            "direct": False, "depth": 1, "required_by": [ROOT_ID], "requires": file_requires[m["id"]],
            "license": None, "license_risk": "none", "vulns": [], "risk": "none",
            "inherited_risk": _worst(packages[d]["risk"] for d in seen), "descendant_count": len(seen),
            "has_lockfile": bool(g.get("has_lockfile")), "edges_known": g.get("edges_known", True) is not False,
            "direct_count": len(m["asked"]),
            **({"decision_ids": []} if assessed else {}),
        })

    root = {
        "id": ROOT_ID, "name": folder_name or "folder", "version": None, "direct": False, "depth": 0,
        "required_by": [], "requires": manifest_ids, "license": None, "license_risk": "none", "vulns": [],
        "risk": "none", "inherited_risk": _worst(n["risk"] for n in packages.values()),
        "descendant_count": len(packages),
    }

    ordered = sorted(packages.values(), key=lambda n: (n["depth"], n["name"].lower(), n["id"]))
    edges = [{"source": ROOT_ID, "target": mid} for mid in manifest_ids]
    edges += [{"source": mid, "target": pid} for mid in manifest_ids for pid in file_requires[mid]]
    edges += [{"source": s, "target": t} for s in sorted(children) for t in sorted(children[s])]

    by_risk = {level: 0 for level in RISK_ORDER}
    for node in ordered:
        by_risk[node["risk"]] += 1
    direct_count = sum(1 for n in ordered if n["direct"])
    max_depth = max((n["depth"] for n in ordered), default=1)
    ecosystems = {m["eco"] for m in manifests}
    graphs = [m["graph"] for m in manifests]
    summary: Dict[str, Any] = {
        "total": len(ordered), "direct": direct_count, "transitive": len(ordered) - direct_count,
        "max_depth": max_depth, "levels": max_depth - 1, "files": len(manifests),
        "vulnerable": sum(1 for n in ordered if n["vulns"]),
        "risky_licenses": sum(1 for n in ordered if n["license_risk"] == "high"),
        "unknown_licenses": sum(1 for n in ordered if n["license_risk"] == "unknown"),
        "by_risk": by_risk,
    }
    out: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "manifest": folder_path,
        "ecosystem": next(iter(ecosystems)) if len(ecosystems) == 1 else "mixed",
        "has_lockfile": any(g.get("has_lockfile") for g in graphs),
        "edges_known": all(g.get("edges_known", True) is not False for g in graphs if g.get("has_lockfile")),
        "vulnerability_check": _combine_checks([g.get("vulnerability_check") for g in graphs]),
        "notes": notes,
        "summary": summary,
        "nodes": [root] + manifest_nodes + ordered,
        "edges": edges,
    }
    if assessed:
        decisions.sort(key=lambda d: (_PRIORITIES.index(d["priority"]) if d["priority"] in _PRIORITIES else len(_PRIORITIES),
                                      d["title"].lower(), str(d["id"])))
        order = {n["id"]: i for i, n in enumerate(ordered)}
        nodes_by_id = {n["id"]: n for n in ordered}
        for d in decisions:
            d["affected_nodes"] = sorted(set(d["affected_nodes"]), key=lambda i: order.get(i, 0))
        for node in ordered:
            node["decision_ids"] = [d["id"] for d in decisions if node["id"] in d["affected_nodes"]]
        out["decisions"] = decisions
        summary["decisions"] = {"total": len(decisions), **{p: sum(1 for d in decisions if d["priority"] == p) for p in _PRIORITIES}}
        if context:
            out["decision_context"] = {k: v for k, v in context.items() if k != "assessment_version"}
    return out
