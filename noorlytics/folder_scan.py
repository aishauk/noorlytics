"""Find every dependency file under a folder and build one dependency map for each, plus an index page.

Each file gets its own map because packages from different ecosystems (npm, PyPI, NuGet) cannot safely share one
graph. The index page ties them together with the numbers that matter.
"""

from __future__ import annotations

import html
import json
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from noorlytics.dependency_graph import merge_graphs
from noorlytics.graph_report import write_graph_html
from noorlytics.scan_service import ScanError, scan_manifest

IGNORE_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", "node_modules", "dist", "build", "out", "target",
    ".venv", "venv", "env", ".env", "site-packages", ".tox", ".nox", ".eggs", "bower_components",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".idea", ".vscode", ".noor", ".noorlytics_cache", ".noor_backups",
}
EXACT_NAMES = {"package.json", "pyproject.toml", "packages.config"}
REQUIREMENTS = re.compile(r".*requirements.*\.txt", re.IGNORECASE)
SUPPORTED_DESCRIPTION = "package.json, pyproject.toml, requirements*.txt, packages.config"
ECOSYSTEM_LABEL = {"python": "Python", "node": "JavaScript (npm)", "dotnet": ".NET"}


def is_manifest_name(name: str) -> bool:
    return name in EXACT_NAMES or bool(REQUIREMENTS.fullmatch(name))


def find_manifests(root: Path) -> List[Path]:
    """Every dependency file under ``root``, sorted by path. Never follows symlinks, skips junk folders."""
    root = Path(root)
    found: List[Path] = []
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIRS and not d.endswith(".egg-info"))
        for name in sorted(files):
            path = Path(current) / name
            if is_manifest_name(name) and not path.is_symlink():
                found.append(path)
    return sorted(found, key=lambda p: p.relative_to(root).as_posix())


@dataclass
class Entry:
    manifest: Path
    relative: str
    map_file: Optional[str] = None
    ecosystem: Optional[str] = None
    summary: Optional[Dict[str, Any]] = None
    check: Optional[str] = None            # vulnerability_check of the graph
    assessed: bool = False
    history_version: Optional[int] = None
    save_error: Optional[str] = None
    error: Optional[str] = None
    graph: Optional[Dict[str, Any]] = field(default=None, repr=False)
    sbom: Optional[Dict[str, Any]] = field(default=None, repr=False)


COMBINED_FILE = "all.graph.html"


@dataclass
class FolderResult:
    root: Path
    out_dir: Path
    index: Path
    allow_network: bool
    entries: List[Entry] = field(default_factory=list)
    combined: Optional[Path] = None

    @property
    def ok(self) -> List[Entry]:
        return [e for e in self.entries if not e.error]

    @property
    def failed(self) -> List[Entry]:
        return [e for e in self.entries if e.error]


def _slug(relative: str, taken: set) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", relative).lstrip(".-") or "project"
    slug, n = base, 2
    while slug in taken:
        slug, n = f"{base}-{n}", n + 1
    taken.add(slug)
    return slug


def scan_folder(root: Path, *, allow_network: bool = False, with_decisions: bool = True,
                context_path: Optional[Path] = None, save_history: bool = False,
                on_progress: Optional[Callable[[Entry], None]] = None) -> List[Entry]:
    """Scan every dependency file under ``root``; one broken file never stops the others. Writes nothing."""
    root = Path(root).resolve()
    entries: List[Entry] = []
    for manifest in find_manifests(root):
        entry = Entry(manifest=manifest, relative=manifest.relative_to(root).as_posix())
        try:
            outcome = scan_manifest(manifest, allow_network=allow_network, with_decisions=with_decisions,
                                    context_path=context_path, save_history=save_history)
            entry.graph, entry.sbom = outcome.graph, outcome.sbom
            entry.ecosystem = outcome.graph.get("ecosystem")
            entry.summary = outcome.graph["summary"]
            entry.check = outcome.graph.get("vulnerability_check")
            entry.assessed = "decisions" in outcome.graph
            entry.history_version, entry.save_error = outcome.history_version, outcome.save_error
        except ScanError as exc:
            entry.error = str(exc)
        except Exception as exc:  # noqa: BLE001 - one odd file must not lose the whole run
            entry.error = f"Unexpected problem ({type(exc).__name__})"
        entries.append(entry)
        if on_progress:
            on_progress(entry)
    return entries


def combined_graph(root: Path, entries: List[Entry]) -> Dict[str, Any]:
    """One graph for all the files that could be read."""
    root = Path(root).resolve()
    good = [(e.relative, e.graph) for e in entries if not e.error and e.graph]
    return merge_graphs(good, folder_name=root.name or "folder", folder_path=str(root))


def _dump_json(html_path: Path, graph: Dict[str, Any]) -> None:
    html_path.with_suffix(".json").write_text(json.dumps(graph, indent=2, ensure_ascii=False), encoding="utf-8")


def write_combined_file(root: Path, entries: List[Entry], path: Path, *, write_json: bool = False) -> Path:
    """Write ONE html file holding every dependency of the folder (no per-file maps, no index)."""
    graph = combined_graph(root, entries)
    write_graph_html(graph, Path(path))
    if write_json:
        _dump_json(Path(path), graph)
    return Path(path)


def write_folder_report(root: Path, entries: List[Entry], out_dir: Path, *, allow_network: bool = False,
                        write_json: bool = False) -> FolderResult:
    """Write the combined map, one map per file and the index into ``out_dir``."""
    root, out_dir = Path(root).resolve(), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    result = FolderResult(root=root, out_dir=out_dir, index=out_dir / "index.html", allow_network=allow_network,
                          entries=entries)
    taken: set = {"all"}
    for entry in entries:
        if entry.error:
            continue
        name = _slug(entry.relative, taken) + ".graph.html"
        write_graph_html(entry.graph, out_dir / name, entry.sbom)
        if write_json:
            _dump_json(out_dir / name, entry.graph)
        entry.map_file = name
    if result.ok:
        result.combined = write_combined_file(root, entries, out_dir / COMBINED_FILE, write_json=write_json)
    result.index.write_text(render_index(result), encoding="utf-8")
    return result


# ---------------------------------------------------------------------------------------------
# Index page

CSS = """
:root { color-scheme: light dark; --bg:#e8edf3; --surface:#fff; --ink:#0e2233; --muted:#566878; --line:#d3dbe4;
  --accent:#3d4fd9; --bad:#cf3636; --warn:#b36a00; --font: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
@media (prefers-color-scheme: dark) { :root { --bg:#0b1620; --surface:#13212e; --ink:#e6eef5; --muted:#98a9b9;
  --line:#26384a; --accent:#8da0ff; --bad:#f26b6b; --warn:#e0b84a; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--ink); font:15px/1.5 var(--font); }
main { max-width: 1100px; margin: 0 auto; padding: 28px 20px 48px; }
h1 { font-size: clamp(1.4rem, 1.1rem + 1.4vw, 2rem); line-height: 1.2; letter-spacing: -.02em; margin: 0 0 6px; }
.lead { color: var(--muted); margin: 0 0 22px; max-width: 46rem; }
.root { word-break: break-all; }
table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--line); border-radius: 12px; overflow: hidden; }
th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-size: .85rem; font-weight: 650; color: var(--muted); }
tr:last-child td { border-bottom: 0; }
td.num { font-variant-numeric: tabular-nums; }
td .path { font-weight: 600; word-break: break-all; }
td .eco { color: var(--muted); font-size: .85rem; }
a { color: var(--accent); font-weight: 600; text-decoration: none; } a:hover { text-decoration: underline; }
a:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 3px; }
.bad { color: var(--bad); } .warn { color: var(--warn); } .muted { color: var(--muted); }
.wrap { overflow-x: auto; }
.together { margin: 0 0 16px; font-size: 1.05rem; } .together a { margin-right: 8px; }
"""


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _security_cell(e: Entry) -> str:
    n = (e.summary or {}).get("vulnerable", 0)
    if n:
        return f'<span class="bad">{_plural(n, "package has", "packages have")} known problems</span>'
    if e.check == "online":
        return "No high or critical problems found"
    if e.check == "failed":
        return '<span class="warn">Not checked: the look-up failed</span>'
    return '<span class="muted">Not checked (offline run)</span>'


def _decisions_cell(e: Entry) -> str:
    if not e.assessed:
        return '<span class="muted">Not assessed</span>'
    d = (e.summary or {}).get("decisions") or {}
    total = d.get("total", 0)
    if not total:
        return "None needed"
    detail = ", ".join(f"{d[p]} {p}" for p in ("P1", "P2", "P3", "P4") if d.get(p))
    text = f"{_plural(total, 'decision', 'decisions')}" + (f" ({_esc(detail)})" if detail else "")
    if e.save_error:
        text += f'<br><span class="warn">Not saved to history: {_esc(e.save_error)}</span>'
    elif e.history_version:
        text += f'<br><span class="muted">Saved as version {_esc(e.history_version)}</span>'
    return text


def render_index(result: FolderResult) -> str:
    n_ok, n_bad = len(result.ok), len(result.failed)
    unchecked = sum(1 for e in result.ok if e.check != "online")
    with_problems = sum(1 for e in result.ok if (e.summary or {}).get("vulnerable"))
    bits = []
    if with_problems:
        bits.append(f"{_plural(with_problems, 'file lists', 'files list')} packages with known security problems.")
    if unchecked:
        bits.append(f"Security problems were not checked for {_plural(unchecked, 'file', 'files')}"
                    f"{' (offline run)' if not result.allow_network else ''}.")
    if n_bad:
        bits.append(f"{_plural(n_bad, 'file', 'files')} could not be read, so {'it is' if n_bad == 1 else 'they are'} left out of the combined map.")
    rows = []
    for e in result.entries:
        eco = ECOSYSTEM_LABEL.get(e.ecosystem or "", "")
        name = f'<div class="path">{_esc(e.relative)}</div>' + (f'<div class="eco">{_esc(eco)}</div>' if eco else "")
        if e.error:
            rows.append(f'<tr><td>{name}</td><td colspan="4" class="bad">This file could not be read: {_esc(e.error)}</td></tr>')
            continue
        s = e.summary or {}
        rows.append(
            f"<tr><td>{name}</td><td class=\"num\">{_esc(s.get('direct', 0))}</td><td class=\"num\">{_esc(s.get('transitive', 0))}</td>"
            f"<td>{_security_cell(e)}</td><td>{_decisions_cell(e)}</td>"
            f'<td><a href="{_esc(e.map_file)}">Open map</a></td></tr>'
        )
    # the map column has no header text of its own, but an empty <th> is not accessible
    table = (
        '<div class="wrap"><table><thead><tr><th scope="col">Dependency file</th><th scope="col">Used directly</th>'
        '<th scope="col">Brought in</th><th scope="col">Security</th><th scope="col">Decisions</th>'
        '<th scope="col"><span class="muted">Map</span></th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>"
    )
    head = f"{_plural(len(result.entries), 'dependency file', 'dependency files')} found"
    together = (f'<p class="together"><a href="{_esc(COMBINED_FILE)}">Open everything together</a>'
                f'<span class="muted"> one map with every file and everything it brings in</span></p>') if result.combined else ""
    stamp = datetime.now(UTC).isoformat(timespec="seconds")
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1"><title>Dependency maps</title>'
        f"<style>{CSS}</style></head><body><main><h1>{_esc(head)}</h1>"
        f'<p class="lead"><span class="root">{_esc(result.root)}</span><br>{_esc(" ".join(bits)) if bits else "Open a map to see what each file brings in."} '
        f'<span class="muted">Checked {_esc(stamp)}.</span></p>{together}{table}</main></body></html>'
    )
