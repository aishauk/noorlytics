"""Turn one manifest into everything the dependency map shows: graph, decisions and SBOM.

Shared by the CLI (``noor deps-graph``) and any other front end, so they always agree.
Nothing here prints or exits; problems are raised as :class:`ScanError`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, Optional

from noorlytics.analyze_dependencies import analyze_dependencies_file, transform_analysis_to_findings
from noorlytics.assessment import AssessmentEngine, CustomerContext
from noorlytics.dependency_graph import attach_decisions, build_dependency_graph
from noorlytics.sbom import build_sbom

DEFAULT_CONTEXT_PATH = Path(__file__).parent / "templates" / "customer_context_default.json"


class ScanError(Exception):
    """The manifest, its lockfile or the customer context could not be read."""


@dataclass
class AssessmentOutcome:
    version: Optional[int] = None      # history version written, if any
    save_error: Optional[str] = None   # why saving failed (None = not attempted or fine)
    db_path: Optional[str] = None


@dataclass
class ScanOutcome:
    graph: Dict[str, Any]
    sbom: Dict[str, Any]
    scanned_at: str
    allow_network: bool
    history_version: Optional[int] = None
    save_error: Optional[str] = None
    db_path: Optional[str] = None


def load_graph(manifest: Path, allow_network: bool):
    """Analyse ``manifest`` and build its dependency graph. Returns ``(analysis_result, graph)``."""
    try:
        result = analyze_dependencies_file(Path(manifest), allow_network=allow_network)
    except (ValueError, RuntimeError, OSError) as exc:
        raise ScanError(f"Could not read dependencies or lockfile for {Path(manifest).name}: {exc}") from exc
    return result, build_dependency_graph(result)


def attach_assessment(graph, result, manifest: Path, context_path: Optional[Path] = None,
                      save_history: bool = False) -> AssessmentOutcome:
    """Assess the findings, attach the decisions to ``graph`` and optionally save them as a new history version."""
    path = Path(context_path) if context_path else DEFAULT_CONTEXT_PATH
    try:
        customer = CustomerContext.from_json_file(str(path))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ScanError(f"Could not read the customer context {path}: {exc}") from exc
    assessment = AssessmentEngine(customer).assess(transform_analysis_to_findings(result), str(Path(manifest).resolve()))

    outcome = AssessmentOutcome()
    if save_history:
        from noorlytics.decision_store import DecisionStore, DecisionStoreError
        try:
            store = DecisionStore()
            outcome.db_path = str(store.db_path)
            outcome.version = store.store_assessment(assessment.decisions, customer, str(manifest)) or None
        except (DecisionStoreError, OSError) as exc:
            outcome.save_error = str(exc)
    attach_decisions(
        graph, assessment.decisions,
        {"customer_name": customer.customer_name, "industry": customer.industry, "deployment": customer.deployment},
        version=outcome.version,
    )
    return outcome


def scan_manifest(manifest: Path, *, allow_network: bool = False, with_decisions: bool = True,
                  context_path: Optional[Path] = None, save_history: bool = False) -> ScanOutcome:
    """Full scan of one manifest. ``allow_network`` permits live registry/OSV look-ups."""
    manifest = Path(manifest)
    result, graph = load_graph(manifest, allow_network)
    assessed = AssessmentOutcome()
    if with_decisions:
        assessed = attach_assessment(graph, result, manifest, context_path, save_history)
    return ScanOutcome(
        graph=graph,
        sbom=build_sbom(graph, result.get("dependency_hashes")),
        scanned_at=datetime.now(UTC).isoformat(timespec="seconds"),
        allow_network=allow_network,
        history_version=assessed.version,
        save_error=assessed.save_error,
        db_path=assessed.db_path,
    )
