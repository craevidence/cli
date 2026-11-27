"""Review dimensions for the local no-key check."""

from __future__ import annotations

from typing import Any

from cra_evidence_cli.local.enrich import feed_freshness_status, grype_freshness_status
from cra_evidence_cli.local.models import (
    Component,
    CoverageSource,
    Finding,
    components_for_vulnerability_review,
    summarize_findings,
)

RESULT_NEEDS_REVIEW = "Needs Review"
RESULT_ACTION_REQUIRED = "Action required"
RESULT_UNKNOWN = "Unknown - stale, re-run online"
RESULT_UNKNOWN_FRESHNESS = "Unknown - freshness cannot be verified"


def build_dimensions(
    components: list[Component],
    findings: list[Finding],
    coverage: list[CoverageSource],
    sbom_quality: dict[str, Any] | None = None,
    indicative_count: int = 0,
) -> list[dict[str, Any]]:
    """Build local review dimensions.

    ``citation_ids`` are CLI-local, human-readable labels for reviewers. They
    are not a bundled CRA source index and are not machine-traceable.
    """
    summary = summarize_findings(findings)
    assessment_components = components_for_vulnerability_review(components)
    scope_skipped = any(
        source.source == "software-scope" and source.status == "skipped"
        for source in coverage
    )
    vuln_status = RESULT_ACTION_REQUIRED if findings else RESULT_NEEDS_REVIEW
    if scope_skipped:
        vuln_status = "Unknown - no software assessed"
    if any(
        source.status == "stale"
        for source in coverage
        if source.source in {"grype-db", "cisa-kev"}
    ):
        vuln_status = RESULT_UNKNOWN
    if any(
        source.status == "unknown"
        or (
            source.source == "grype-db"
            and source.status == "unavailable"
            and not any(item.source == "osv.dev" for item in coverage)
        )
        for source in coverage
        if source.source in {"grype-db", "cisa-kev"}
    ):
        vuln_status = RESULT_UNKNOWN_FRESHNESS
    if any(source.source == "grype-db" and source.status == "partial" for source in coverage):
        vuln_status = "Unknown - incomplete vulnerability assessment"

    dimensions: list[dict[str, Any]] = [
        {
            "entry_id": "cra:annex-i-part-ii-1",
            "title": "SBOM exists and is machine-readable",
            "result": RESULT_NEEDS_REVIEW if components else RESULT_ACTION_REQUIRED,
            "citation_ids": ["annex_I.part-ii-item-1", "annex_VII.item-2-b", "annex_VII.item-8"],
            "message": (
                f"Parsed {len(components)} SBOM components. Presence is stored for review; "
                "this local check cannot auto-confirm the legal obligation."
            ),
        },
        {
            "entry_id": "cra:annex-i-part-i-2-a",
            "title": "Known vulnerability snapshot",
            "result": vuln_status,
            "citation_ids": ["annex_I.part-i-item-2-a", "art_013.002"],
            "message": _vulnerability_message(
                summary,
                indicative_count,
                no_software_scope=scope_skipped,
                inventory_only_count=len(components) - len(assessment_components),
            ),
        },
        {
            "entry_id": "cra:annex-i-part-ii-2",
            "title": "Remediation information",
            "result": RESULT_ACTION_REQUIRED
            if any(item.fixed_versions for item in findings)
            else RESULT_NEEDS_REVIEW,
            "citation_ids": ["annex_I.part-ii-item-2"],
            "message": (
                "Published upstream fix versions are advisory; "
                "verify they apply to your build."
            ),
        },
        {
            "entry_id": "cra:art-13-5",
            "title": "Third-party component inventory",
            "result": RESULT_NEEDS_REVIEW if components else RESULT_ACTION_REQUIRED,
            "citation_ids": ["art_013.005"],
            "message": (
                "Component inventory supports due diligence review "
                "but does not prove it occurred."
            ),
        },
    ]

    if sbom_quality and sbom_quality.get("score") is not None:
        weakest = ", ".join(sbom_quality.get("weakest") or []) or "n/a"
        dimensions.append(
            {
                "entry_id": "cra:annex-i-part-ii-1-quality",
                "title": "SBOM quality (BSI TR-03183-2 v2 proxy)",
                "result": RESULT_NEEDS_REVIEW,
                "citation_ids": ["annex_I.part-ii-item-1"],
                "message": (
                    f"sbomqs BSI score {sbom_quality['score']}/100 - a proxy for SBOM "
                    "completeness, non-binding, not CRA conformance. "
                    f"Weakest fields: {weakest}."
                ),
            }
        )

    return dimensions


def mark_stale_sources(coverage: list[CoverageSource]) -> None:
    for source in coverage:
        if source.status != "present":
            continue
        if source.source in {"cisa-kev", "first-epss"}:
            freshness = feed_freshness_status(source.as_of, 7)
            if freshness != "fresh":
                source.status = freshness
        if source.source == "grype-db":
            freshness = grype_freshness_status(source.as_of, 30)
            if freshness != "fresh":
                source.status = freshness


def assert_no_cra_pass(dimensions: list[dict[str, Any]]) -> None:
    for item in dimensions:
        if str(item.get("entry_id", "")).startswith("cra:") and item.get("result") == "Passed":
            msg = "CRA-mapped local check dimension cannot be Passed"
            raise AssertionError(msg)


_EUVD_NOTE = (
    "KEV flags US-catalogued known-exploited CVEs; it is enrichment, not the CRA "
    "Article 3(41)/(42) determination. The European Vulnerability Database "
    "(EUVD, established by Art 12(2) of Directive (EU) 2022/2555) is not queried here."
)


def _vulnerability_message(
    summary: dict[str, int],
    indicative_count: int = 0,
    *,
    no_software_scope: bool = False,
    inventory_only_count: int = 0,
) -> str:
    indicative_note = (
        f" {indicative_count} indicative candidate(s) with an unconfirmed component version "
        "are listed separately and not counted."
        if indicative_count
        else ""
    )
    if no_software_scope:
        return (
            "No vulnerability source assessed the software scope. SBOM entries remain in the "
            "inventory; this result says nothing about vulnerability status. "
            f"{_EUVD_NOTE}"
        )
    if summary["total"]:
        return (
            f"Found {summary['total']} vulnerabilities "
            f"(critical={summary['critical']}, high={summary['high']}, "
            f"medium={summary['medium']}, known-exploited={summary['known_exploited']})."
            f"{indicative_note} {_EUVD_NOTE}"
        )
    inventory_note = (
        f" The supplied inventory includes {inventory_only_count} context-only component(s)."
        if inventory_only_count
        else ""
    )
    return (
        "No component matched the consulted vulnerability sources in this local snapshot."
        f"{indicative_note}{inventory_note} "
        "This does not establish Annex I Part I(2)(a) conformity, which is conditioned on the "
        f"Article 13(2) risk assessment. {_EUVD_NOTE}"
    )
