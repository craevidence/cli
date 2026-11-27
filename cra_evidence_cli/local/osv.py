"""OSV.dev fallback client for local no-key checks."""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable
from typing import Any, cast

import httpx

from cra_evidence_cli.local.enrich import new_feed_client
from cra_evidence_cli.local.models import (
    Component,
    CoverageSource,
    Finding,
    components_for_vulnerability_review,
    normalize_severity,
)
from cra_evidence_cli.local.version_applicability import (
    REASON_VERSION_CONFLICT,
    InvalidPurlEpoch,
    canonical_rpm_conflict_version,
    effective_purl_version,
    is_concrete_version,
    is_rpm_purl,
    parse_purl_version,
    purl_version_token,
)

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
MAX_HTTP1_RESPONSE_BYTES = 32 * 1024 * 1024


class OSVClientError(RuntimeError):
    """Raised when the OSV query cannot be completed."""


class OSVClient:
    def __init__(self, timeout: float = 30.0, max_batch_bytes: int = 28 * 1024 * 1024) -> None:
        self.timeout = timeout
        self.max_batch_bytes = max_batch_bytes

    def query_components(
        self,
        components: list[Component],
    ) -> tuple[list[Finding], CoverageSource]:
        eligible = components_for_vulnerability_review(components)
        queries = []
        conflicts = 0
        invalid_epochs = 0
        missing_purls = 0
        for component in eligible:
            if not component.purl:
                missing_purls += 1
                continue
            try:
                query = self._query_for(component)
            except InvalidPurlEpoch:
                invalid_epochs += 1
                continue
            queries.append(query)
            conflicts += "_applicability_evidence" in query

        details = []
        excluded_context = len(components) - len(eligible)
        if missing_purls:
            details.append(
                f"{missing_purls} software component(s) skipped: no package PURL for OSV.dev"
            )
        if conflicts:
            details.append(
                f"{conflicts} component occurrence(s) have conflicting explicit and PURL versions; "
                "PURL-query candidates, if any, are indicative"
            )
        if invalid_epochs:
            details.append(
                f"{invalid_epochs} component occurrence(s) skipped locally: "
                "invalid or ambiguous RPM PURL epoch"
            )
        if not queries:
            if not components:
                return [], CoverageSource("osv.dev", "skipped", detail="No component entries")
            if not eligible:
                detail = (
                    f"{excluded_context} context-only component(s) retained in inventory; "
                    "no software package query was attempted"
                )
                return [], CoverageSource("osv.dev", "skipped", detail=detail)
            detail = "; ".join(details) or "No component PURLs found"
            return [], CoverageSource("osv.dev", "skipped", detail=detail)

        findings: list[Finding] = []
        skipped = 0
        # HTTP/1.1 only: enabling http2 would require the optional `h2` package,
        # which is not a declared dependency, so the no-key OSV.dev fallback must
        # not assume it. OSV.dev serves these queries fine over HTTP/1.1.
        try:
            feed = new_feed_client(self.timeout, source="OSV.dev")
        except httpx.TransportError as exc:
            raise OSVClientError(str(exc)) from exc
        try:
            with feed as client:
                for batch in self._batches(queries):
                    batch_findings, batch_skipped = self._query_batch(client, batch)
                    findings.extend(batch_findings)
                    skipped += batch_skipped
                self._enrich_findings(client, findings)
        except httpx.HTTPError as exc:
            msg = f"OSV.dev request failed: {exc}"
            raise OSVClientError(msg) from exc
        if skipped:
            details.append(f"{skipped} component(s) skipped: OSV.dev rejected the identifier")
        if details:
            return findings, CoverageSource("osv.dev", "partial", detail="; ".join(details))
        detail = (
            f"{excluded_context} explicit context-only component(s) retained in inventory "
            "and not queried as software"
            if excluded_context
            else None
        )
        return findings, CoverageSource("osv.dev", "present", detail=detail)

    def _query_batch(
        self, client: httpx.Client, queries: list[dict[str, Any]]
    ) -> tuple[list[Finding], int]:
        """Run one batch of queries; return (findings, skipped_count).

        OSV.dev rejects a whole querybatch with a 400 when any single identifier
        is malformed. To keep one bad purl from dropping every other component, a
        400 on a multi-item batch is retried per item, and only the offending
        identifiers are skipped and counted.
        """
        api_queries = [self._api_query(query) for query in queries]
        try:
            data = self._post_with_retries(client, {"queries": api_queries})
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 400:
                raise
            if len(queries) == 1:
                return [], 1
            findings: list[Finding] = []
            skipped = 0
            for query in queries:
                sub_findings, sub_skipped = self._query_batch(client, [query])
                findings.extend(sub_findings)
                skipped += sub_skipped
            return findings, skipped
        return self._parse_results(queries, data.get("results")), 0

    def _query_for(self, component: Component) -> dict[str, Any]:
        query = {
            "package": {"purl": component.purl},
            "version": component.version or "",
            "_component_name": component.name,
            "_component_purl": component.purl,
        }
        version = effective_purl_version(component.purl)
        if is_concrete_version(component.version) and is_concrete_version(version):
            canonical = canonical_rpm_conflict_version if is_rpm_purl(component.purl) else str.strip
            concrete_versions = sorted(
                {canonical(cast(str, component.version)), canonical(cast(str, version))}
            )
            if len(concrete_versions) > 1:
                evidence = {
                    "component_version": component.version,
                    "purl": component.purl,
                    "purl_version": parse_purl_version(component.purl),
                    "concrete_versions": concrete_versions,
                }
                if version != evidence["purl_version"]:
                    evidence["effective_purl_version"] = version
                query["_applicability_evidence"] = evidence
        return query

    def _api_query(self, query: dict[str, Any]) -> dict[str, Any]:
        """Build the OSV payload for one query, dropping internal bookkeeping.

        Internal keys (prefixed with '_') are never sent to OSV. OSV returns 400
        if a version is supplied both inside the purl and in the separate version
        field, so the version is only sent when the purl carries none.
        """
        purl = query.get("_component_purl") or query["package"].get("purl") or ""
        api: dict[str, Any] = {"package": {"purl": purl}}
        version = query.get("version")
        if version and purl_version_token(purl) is None:
            api["version"] = version
        return api

    def _batches(self, queries: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        batches: list[list[dict[str, Any]]] = []
        current: list[dict[str, Any]] = []
        for query in queries:
            candidate = [*current, query]
            size = len(json.dumps({"queries": candidate}).encode())
            if current and size > self.max_batch_bytes:
                batches.append(current)
                current = [query]
            else:
                current = candidate
        if current:
            batches.append(current)
        return batches

    def _enrich_findings(self, client: httpx.Client, findings: list[Finding]) -> None:
        """Fill severity, aliases, and fix data from per-vulnerability records.

        /v1/querybatch returns only the id and modified timestamp for each
        vulnerability, so each unique id is fetched once from /v1/vulns/{id}
        over the same HTTP client and the detail is applied to every finding
        carrying that id.
        """
        by_id: dict[str, list[Finding]] = {}
        for finding in findings:
            by_id.setdefault(finding.id, []).append(finding)
        for vuln_id, group in by_id.items():
            try:
                detail = self._get_with_retries(client, f"{OSV_VULN_URL}/{vuln_id}")
            except httpx.HTTPStatusError:
                # A missing or rejected detail record leaves the querybatch
                # stub in place with severity "unknown".
                continue
            for finding in group:
                _apply_detail(finding, detail)

    def _post_with_retries(self, client: httpx.Client, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._request_with_retries(
            lambda: client.post(OSV_QUERYBATCH_URL, json=payload)
        )
        if "next_page_token" in data or data.get("truncated"):
            msg = "OSV response was paginated/truncated; local scan is incomplete"
            raise OSVClientError(msg)
        return data

    def _get_with_retries(self, client: httpx.Client, url: str) -> dict[str, Any]:
        return self._request_with_retries(lambda: client.get(url))

    def _request_with_retries(self, send: Callable[[], Any]) -> dict[str, Any]:
        for attempt in range(4):
            response = send()
            if response.status_code not in {429, 500, 502, 503, 504}:
                response.raise_for_status()
                if len(response.content) > MAX_HTTP1_RESPONSE_BYTES:
                    msg = "OSV response exceeded 32 MiB cap; local scan is incomplete"
                    raise OSVClientError(msg)
                try:
                    data = response.json()
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    msg = "OSV response was not valid JSON; local scan is incomplete"
                    raise OSVClientError(msg) from exc
                if not isinstance(data, dict):
                    msg = "OSV response was not a JSON object; local scan is incomplete"
                    raise OSVClientError(msg)
                return data
            retry_after = response.headers.get("Retry-After")
            # Jitter for retry backoff; not security-sensitive.
            jitter = random.random() / 10  # noqa: S311
            delay = float(retry_after) if retry_after else (0.5 * (2**attempt) + jitter)
            time.sleep(delay)
        msg = "OSV.dev did not return a complete response after retries"
        raise OSVClientError(msg)

    def _parse_results(
        self,
        queries: list[dict[str, Any]],
        results: Any,
    ) -> list[Finding]:
        if not isinstance(results, list):
            msg = "OSV querybatch response did not contain a results list"
            raise OSVClientError(msg)
        if len(results) != len(queries):
            msg = "OSV querybatch returned an unexpected number of results"
            raise OSVClientError(msg)

        for result in results:
            if not isinstance(result, dict):
                msg = "OSV querybatch result was not a JSON object"
                raise OSVClientError(msg)
            if "next_page_token" in result or result.get("truncated"):
                msg = "OSV response was paginated/truncated; local scan is incomplete"
                raise OSVClientError(msg)
            if "vulns" in result and not isinstance(result["vulns"], list):
                msg = "OSV querybatch result did not contain a vulnerabilities list"
                raise OSVClientError(msg)
            for vuln in result.get("vulns", []):
                if not isinstance(vuln, dict):
                    msg = "OSV querybatch vulnerability was not a JSON object"
                    raise OSVClientError(msg)
                vuln_id = vuln.get("id")
                if not isinstance(vuln_id, str) or not vuln_id.strip():
                    msg = "OSV querybatch vulnerability did not contain a valid id"
                    raise OSVClientError(msg)

        findings: list[Finding] = []
        for query, result in zip(queries, results, strict=True):
            package = str(query.get("_component_name") or "unknown")
            purl = query.get("_component_purl")
            for vuln in result.get("vulns", []):
                vuln_id = vuln["id"]
                aliases = {str(item) for item in vuln.get("aliases") or [] if item}
                aliases.discard(vuln_id)
                findings.append(
                    Finding(
                        id=vuln_id,
                        package=package,
                        version=query.get("version"),
                        severity=_severity_from_osv(vuln),
                        aliases=aliases,
                        fixed_versions=_fixed_versions(vuln),
                        purl=purl if isinstance(purl, str) else None,
                        title=vuln.get("summary") or vuln.get("details"),
                        references=[
                            str(ref.get("url"))
                            for ref in vuln.get("references") or []
                            if isinstance(ref, dict) and ref.get("url")
                        ],
                        known_exploited=None,
                        source="osv",
                        indicative_reason=(
                            REASON_VERSION_CONFLICT if "_applicability_evidence" in query else None
                        ),
                        applicability_evidence=query.get("_applicability_evidence"),
                    )
                )
        return findings


def _apply_detail(finding: Finding, vuln: dict[str, Any]) -> None:
    """Merge a /v1/vulns/{id} detail record into a querybatch finding stub."""
    aliases = {str(item) for item in vuln.get("aliases") or [] if item}
    aliases.discard(finding.id)
    finding.aliases |= aliases
    finding.severity = _severity_from_osv(vuln)
    if not finding.fixed_versions:
        finding.fixed_versions = _fixed_versions(vuln)
    if not finding.title:
        finding.title = vuln.get("summary") or vuln.get("details")
    if not finding.references:
        finding.references = [
            str(ref.get("url"))
            for ref in vuln.get("references") or []
            if isinstance(ref, dict) and ref.get("url")
        ]


def _severity_from_osv(vuln: dict[str, Any]) -> str:
    # The qualitative label in database_specific/ecosystem_specific (present for
    # GitHub Advisory records) is preferred. When absent, a rating is derived
    # from the CVSS entry in severity[]; otherwise severity stays "unknown".
    for block in ("database_specific", "ecosystem_specific"):
        label = (vuln.get(block) or {}).get("severity")
        if label:
            return normalize_severity(label)
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("type") or "").upper() not in {"CVSS_V3", "CVSS_V4"}:
            continue
        score = _cvss_base_score(str(entry.get("score") or ""))
        if score is not None:
            return _rating_from_score(score)
    return "unknown"


def _rating_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _cvss_base_score(score: str) -> float | None:
    """Numeric base score from an OSV severity score string.

    OSV records carry either a plain numeric score or a CVSS vector string.
    CVSS v3 vectors are scored with the standard base-score formula. CVSS v4
    vectors carry no metric weights a base score can be derived from without
    the full v4 scoring tables, so only numeric v4 scores map.
    """
    try:
        return float(score)
    except ValueError:
        pass
    if score.startswith("CVSS:3"):
        return _cvss3_base_score(score)
    return None


_CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges Required weights depend on the Scope metric.
_CVSS3_PR_WEIGHTS = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}


def _cvss3_base_score(vector: str) -> float | None:
    """CVSS v3.x base score computed from a vector string, per the spec formula."""
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    scope = metrics.get("S")
    if scope not in _CVSS3_PR_WEIGHTS:
        return None
    try:
        exploitability = (
            8.22
            * _CVSS3_WEIGHTS["AV"][metrics["AV"]]
            * _CVSS3_WEIGHTS["AC"][metrics["AC"]]
            * _CVSS3_PR_WEIGHTS[scope][metrics["PR"]]
            * _CVSS3_WEIGHTS["UI"][metrics["UI"]]
        )
        iss = 1 - (
            (1 - _CVSS3_WEIGHTS["C"][metrics["C"]])
            * (1 - _CVSS3_WEIGHTS["I"][metrics["I"]])
            * (1 - _CVSS3_WEIGHTS["A"][metrics["A"]])
        )
    except KeyError:
        return None
    if scope == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    raw = 1.08 * (impact + exploitability) if scope == "C" else impact + exploitability
    return _roundup(min(raw, 10.0))


def _roundup(value: float) -> float:
    """Round up to one decimal, per the CVSS v3.1 Roundup definition."""
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000
    return (scaled // 10000) / 10 + 0.1


def _fixed_versions(vuln: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for affected in vuln.get("affected") or []:
        for event_range in affected.get("ranges") or []:
            for event in event_range.get("events") or []:
                if "fixed" in event:
                    fixed.append(str(event["fixed"]))
    return sorted(set(fixed))
