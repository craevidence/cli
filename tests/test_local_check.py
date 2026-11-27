import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import click
import httpx
import pytest
from click.testing import CliRunner

from cra_evidence_cli.cli import cli
from cra_evidence_cli.commands import check as check_module
from cra_evidence_cli.engine import EngineIdentity, EngineInspection
from cra_evidence_cli.exceptions import (
    CRAEvidenceError,
    LicensePolicyExceeded,
    SbomqsThresholdExceeded,
    ScanEngineUnavailable,
    VulnerabilityThresholdExceeded,
)
from cra_evidence_cli.local import enrich
from cra_evidence_cli.local.enrich import apply_cve_alias_enrichment
from cra_evidence_cli.local.models import (
    Component,
    CoverageSource,
    Finding,
    LocalCheckResult,
    UnassessedPackage,
    identifier_coverage,
)
from cra_evidence_cli.local.osv import OSVClient, OSVClientError
from cra_evidence_cli.local.scanner import parse_grype_output
from cra_evidence_cli.local.signal import build_dimensions, mark_stale_sources


def _direct_match_details(version):
    return [
        {
            "type": "exact-direct-match",
            "matcher": "python-matcher",
            "searchedBy": {"package": {"name": "pkg", "version": version}},
            "found": {"versionConstraint": "<2.0 (python)", "vulnerabilityID": "CVE-0000-0000"},
        }
    ]


def _write_sbom(path: Path) -> None:
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "type": "library",
                        "name": "jinja2",
                        "version": "3.1.3",
                        "purl": "pkg:pypi/jinja2@3.1.3",
                    }
                ],
            }
        )
    )


@pytest.mark.parametrize("config_contents", [":\n", "date: 2024-02-30\n"])
def test_check_without_api_key_tolerates_malformed_config(monkeypatch, tmp_path, config_contents):
    home = tmp_path / "home"
    config_dir = home / ".cra-evidence"
    config_dir.mkdir(parents=True)
    (config_dir / "config.yaml").write_text(config_contents)
    sbom_path = tmp_path / "sbom.json"
    _write_sbom(sbom_path)

    result_obj = check_module.LocalCheckResult(
        target=str(sbom_path),
        target_type="sbom",
        sbom_path=sbom_path,
        components=[],
        findings=[],
        dimensions=[],
        coverage=[],
        provenance={"engine": "test"},
        attributions=[],
        sources_consulted=[],
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.setattr(check_module, "run_local_check", lambda **kwargs: result_obj)

    runner = CliRunner()
    result = runner.invoke(cli, ["--output", "json", "check", "--sbom", str(sbom_path)])

    assert result.exit_code == 0
    assert "API key is required" not in result.output
    assert '"engine": "test"' in result.output
    assert json.loads(result.output)["provenance"]["engine"] == "test"


def test_check_json_gate_error_goes_to_stderr(monkeypatch, tmp_path):
    sbom_path = tmp_path / "sbom.json"
    _write_sbom(sbom_path)
    result_obj = check_module.LocalCheckResult(
        target=str(sbom_path),
        target_type="sbom",
        sbom_path=sbom_path,
        components=[],
        findings=[
            Finding(
                id="CVE-2021-44228",
                package="log4j-core",
                version="2.14.1",
                severity="critical",
                known_exploited=True,
                known_exploited_sources=["cisa-kev"],
            )
        ],
        dimensions=[],
        coverage=[
            CoverageSource(
                "cisa-kev",
                "present",
                as_of=datetime.now(UTC).date().isoformat(),
                catalog_complete=True,
            )
        ],
        provenance={"engine": "test"},
        attributions=[],
        sources_consulted=[],
    )
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.setattr(check_module, "run_local_check", lambda **kwargs: result_obj)

    emitted = []

    def fake_echo(message="", *args, **kwargs):
        emitted.append((message, kwargs.get("err", False)))

    monkeypatch.setattr(check_module.click, "echo", fake_echo)
    ctx = check_module.click.Context(
        check_module.check,
        obj={"config": SimpleNamespace(output_format="json"), "verbose": False},
    )

    with pytest.raises(SystemExit) as exc_info, ctx:
        check_module.check.callback(
            path=Path("."),
            image=None,
            sbom_file=sbom_path,
            baseline=None,
            scan_timeout=300,
            fail_on="known-exploited",
            fail_on_new=None,
            deny_license="",
            sbom_quality=False,
            fail_on_score=None,
            strict=False,
            vex_file=None,
            policy_file=None,
            annotations=None,
            annotations_file=None,
            sbom_output=None,
            output_file=None,
            json_output=None,
            sarif_output=None,
            markdown_output=None,
        )
    assert exc_info.value.code == 17

    stdout = [message for message, is_err in emitted if not is_err]
    stderr = [message for message, is_err in emitted if is_err]
    assert json.loads(stdout[0])["schema_version"] == "craevidence.local_check.v1"
    assert stderr[0].startswith("Error: Found 1 known-exploited vulnerabilities")


def test_check_scan_engine_unavailable_goes_to_stderr(monkeypatch, tmp_path):
    sbom_path = tmp_path / "sbom.json"
    _write_sbom(sbom_path)

    def raise_unavailable(**kwargs):
        msg = "missing local DB"
        raise ScanEngineUnavailable(msg)

    emitted = []

    def fake_echo(message="", *args, **kwargs):
        emitted.append((message, kwargs.get("err", False)))

    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.setattr(check_module, "run_local_check", raise_unavailable)
    monkeypatch.setattr(check_module.click, "echo", fake_echo)
    ctx = check_module.click.Context(
        check_module.check,
        obj={"config": SimpleNamespace(output_format="json"), "verbose": False},
    )

    with pytest.raises(SystemExit) as exc_info, ctx:
        check_module.check.callback(
            path=Path("."),
            image=None,
            sbom_file=sbom_path,
            baseline=None,
            scan_timeout=300,
            fail_on=None,
            fail_on_new=None,
            deny_license="",
            sbom_quality=False,
            fail_on_score=None,
            strict=False,
            vex_file=None,
            policy_file=None,
            annotations=None,
            annotations_file=None,
            sbom_output=None,
            output_file=None,
            json_output=None,
            sarif_output=None,
            markdown_output=None,
        )
    assert exc_info.value.code == 15

    assert emitted == [("Error: missing local DB", True)]


def test_cra_dimensions_never_passed():
    dimensions = build_dimensions(
        components=[],
        findings=[],
        coverage=[CoverageSource("osv.dev", "present")],
    )

    assert all(
        item["result"] != "Passed" for item in dimensions if item["entry_id"].startswith("cra:")
    )


def test_cve_alias_join_sets_known_exploited_before_kev_lookup():
    finding = Finding(
        id="GHSA-test",
        package="pkg",
        version="1.0",
        severity="high",
        aliases={"CVE-2024-1234"},
    )

    apply_cve_alias_enrichment(
        [finding], kev_cves={"CVE-2024-1234"}, epss_scores={"CVE-2024-1234": (0.7, None)}
    )

    assert finding.known_exploited is True
    assert finding.known_exploited_sources == ["cisa-kev"]
    assert finding.epss_probability == 0.7


def test_live_kev_miss_does_not_erase_matcher_positive():
    finding = Finding(
        id="CVE-2025-0001",
        package="pkg",
        version="1.0",
        known_exploited=True,
        known_exploited_sources=["grype-db"],
    )

    apply_cve_alias_enrichment([finding], kev_cves=set())

    assert finding.known_exploited is True
    assert finding.known_exploited_sources == ["grype-db"]


def _stub_cisa_catalog(monkeypatch, payload):
    original_client = httpx.Client

    def client_factory(*, timeout, follow_redirects=False):
        transport = httpx.MockTransport(
            lambda request: httpx.Response(200, json=payload)
        )
        return original_client(
            transport=transport,
            timeout=timeout,
            follow_redirects=follow_redirects,
        )

    monkeypatch.setattr(enrich.httpx, "Client", client_factory)


def test_live_kev_negative_requires_nonempty_counted_complete_catalog(monkeypatch):
    today = datetime.now(UTC).date().isoformat()
    _stub_cisa_catalog(
        monkeypatch,
        {
            "count": 1,
            "dateReleased": today,
            "vulnerabilities": [{"cveID": "CVE-2026-0001"}],
        },
    )

    cves, source = enrich.fetch_kev_catalog()

    assert cves == {"CVE-2026-0001"}
    assert source.catalog_complete is True


def test_live_kev_duplicate_cve_rows_cannot_support_negative(monkeypatch):
    today = datetime.now(UTC).date().isoformat()
    _stub_cisa_catalog(
        monkeypatch,
        {
            "count": 2,
            "dateReleased": today,
            "vulnerabilities": [
                {"cveID": "CVE-2026-0001"},
                {"cveID": "CVE-2026-0001"},
            ],
        },
    )

    cves, source = enrich.fetch_kev_catalog()

    assert cves == {"CVE-2026-0001"}
    assert source.catalog_complete is False


def test_live_kev_invalid_cve_row_is_rejected(monkeypatch):
    _stub_cisa_catalog(
        monkeypatch,
        {
            "count": 1,
            "dateReleased": datetime.now(UTC).date().isoformat(),
            "vulnerabilities": [{"cveID": "CVE-2026-invalid"}],
        },
    )

    with pytest.raises(ValueError, match="must contain a CVE ID"):
        enrich.fetch_kev_catalog()


@pytest.mark.parametrize(
    "payload",
    [
        {"count": 0, "vulnerabilities": []},
        {"count": 2, "vulnerabilities": [{"cveID": "CVE-2026-0001"}]},
        {"vulnerabilities": [{"cveID": "CVE-2026-0001"}]},
    ],
    ids=["empty", "truncated", "missing-count"],
)
def test_live_kev_incomplete_catalog_cannot_support_negative(monkeypatch, payload):
    _stub_cisa_catalog(
        monkeypatch, {"dateReleased": datetime.now(UTC).date().isoformat(), **payload}
    )

    _, source = enrich.fetch_kev_catalog()

    assert source.catalog_complete is False


def test_cve_less_finding_keeps_unknown_kev_state():
    finding = Finding(id="GHSA-only", package="pkg", version="1.0", severity="high")

    apply_cve_alias_enrichment([finding], kev_cves={"CVE-2024-1234"})

    assert finding.known_exploited is None


def test_grype_cve_less_finding_keeps_unknown_kev_state():
    findings = parse_grype_output(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {
                            "id": "GHSA-only",
                            "severity": "High",
                            "aliases": [],
                            "knownExploited": [],
                        },
                        "artifact": {"name": "pkg", "version": "1.0"},
                        "matchDetails": _direct_match_details("1.0"),
                    }
                ]
            }
        )
    )

    assert findings[0].cve_aliases == set()
    assert findings[0].known_exploited is None


@pytest.mark.parametrize(
    "case",
    [
        "missing-vulnerability",
        "null-vulnerability",
        "wrong-vulnerability",
        "missing-id",
        "blank-id",
        "numeric-id",
        "missing-artifact",
        "null-artifact",
        "wrong-artifact",
        "missing-name",
        "null-name",
        "numeric-name",
        "numeric-version",
        "numeric-purl",
        "unhashable-version",
        "unhashable-purl",
    ],
)
def test_grype_rejects_missing_or_invalid_finding_identity(case):
    """Catches placeholder identities, string coercion and unhashable identity fields."""
    match = {
        "vulnerability": {"id": "CVE-2026-0001"},
        "artifact": {"name": "pkg", "version": "1.0", "purl": "pkg:pypi/pkg@1.0"},
    }
    if case == "missing-vulnerability":
        del match["vulnerability"]
    elif case == "null-vulnerability":
        match["vulnerability"] = None
    elif case == "wrong-vulnerability":
        match["vulnerability"] = []
    elif case == "missing-id":
        del match["vulnerability"]["id"]
    elif case == "blank-id":
        match["vulnerability"]["id"] = "  "
    elif case == "numeric-id":
        match["vulnerability"]["id"] = 123
    elif case == "missing-artifact":
        del match["artifact"]
    elif case == "null-artifact":
        match["artifact"] = None
    elif case == "wrong-artifact":
        match["artifact"] = []
    elif case == "missing-name":
        del match["artifact"]["name"]
    elif case == "null-name":
        match["artifact"]["name"] = None
    elif case == "numeric-name":
        match["artifact"]["name"] = 123
    elif case == "numeric-version":
        match["artifact"]["version"] = 123
    elif case == "numeric-purl":
        match["artifact"]["purl"] = 123
    elif case == "unhashable-version":
        match["artifact"]["version"] = []
    elif case == "unhashable-purl":
        match["artifact"]["purl"] = {}

    with pytest.raises(ScanEngineUnavailable, match="malformed match data"):
        parse_grype_output(json.dumps({"matches": [match]}))


@pytest.mark.parametrize(
    ("name", "artifact_fields"),
    [
        ("", {"version": "", "purl": None}),
        ("pkg", {"version": None}),
    ],
)
def test_grype_preserves_empty_name_version_and_optional_purl(name, artifact_fields):
    artifact = {"name": name, **artifact_fields}
    (finding,) = parse_grype_output(json.dumps({"matches": [{
        "vulnerability": {"id": "CVE-2026-0001"},
        "artifact": artifact,
        "matchDetails": _direct_match_details(artifact.get("version")),
    }]}))

    assert finding.package == name
    assert finding.version == artifact.get("version")
    assert finding.purl == artifact.get("purl")


@pytest.mark.parametrize(
    "known_exploited",
    [
        "false",
        {"cve": "CVE-2026-0001"},
        None,
        [None],
        [{}],
        [{"cve": "  "}],
        [{"cve": 123}],
    ],
)
def test_grype_rejects_malformed_known_exploited_data(known_exploited):
    """Catches truthy non-list data and KEV rows without a usable CVE identity."""
    report = {"matches": [{
        "vulnerability": {"id": "CVE-2026-0001", "knownExploited": known_exploited},
        "artifact": {"name": "pkg", "version": "1.0"},
        "matchDetails": _direct_match_details("1.0"),
    }]}

    with pytest.raises(ScanEngineUnavailable, match="malformed match data"):
        parse_grype_output(json.dumps(report))


@pytest.mark.parametrize("known_exploited", [[], [{"cve": "CVE-2026-0001"}]])
def test_grype_keeps_empty_and_valid_known_exploited_data(known_exploited):
    findings = parse_grype_output(json.dumps({"matches": [{
        "vulnerability": {"id": "CVE-2026-0001", "knownExploited": known_exploited},
        "artifact": {"name": "pkg", "version": "1.0"},
        "matchDetails": _direct_match_details("1.0"),
    }]}))

    assert findings[0].known_exploited is (True if known_exploited else None)


def test_grype_match_level_related_cve_reaches_kev_and_epss_enrichment():
    # Grype places the CVE behind a GHSA finding on the match. Reading it from the
    # vulnerability object left GHSA findings without CVE aliases, so KEV and EPSS
    # never attached to them.
    findings = parse_grype_output(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {
                            "id": "GHSA-pg57-6jwg-q645",
                            "severity": "High",
                            "knownExploited": [],
                        },
                        "relatedVulnerabilities": [
                            {"id": "CVE-2026-53493", "dataSource": "nvd"},
                            {"id": "GHSA-pg57-6jwg-q645"},
                        ],
                        "artifact": {"name": "pkg", "version": "1.0"},
                        "matchDetails": _direct_match_details("1.0"),
                    }
                ]
            }
        )
    )

    assert findings[0].aliases == {"CVE-2026-53493"}
    apply_cve_alias_enrichment(
        findings, kev_cves={"CVE-2026-53493"}, epss_scores={"CVE-2026-53493": (0.42, None)}
    )
    assert findings[0].known_exploited is True
    assert findings[0].epss_probability == 0.42


@pytest.mark.parametrize(("rows", "expected"), [
    ([{"epss": "bad", "cve": "CVE-2026-9999", "date": "2026-10-16"},
      {"epss": "0.25", "cve": " cve-2026-0001 ", "date": "2026-10-14"},
      {"epss": 0.9, "cve": "CVE-2026-0002", "date": "2026-10-15"}],
     (0.9, "CVE-2026-0002", "2026-10-15", "grype-db")),
    ([{"epss": 0, "cve": "CVE-2026-0001", "date": "2026-10-14"}],
     (0.0, "CVE-2026-0001", "2026-10-14", "grype-db")),
    ([{"epss": 0.25, "cve": 42, "date": "not-a-date"}],
     (0.25, None, None, "grype-db")),
    ([{"epss": 0.25, "cve": "  "}], (0.25, None, None, "grype-db")),
    ([], (None, None, None, None)),
    ([{"cve": "CVE-2026-0001", "date": "2026-10-14"}], (None, None, None, None)),
])
def test_grype_epss_keeps_first_scored_row_without_inventing_metadata(rows, expected):
    """Catches mixing rows, selecting the maximum, losing zero or borrowing the finding ID."""
    (finding,) = parse_grype_output(json.dumps({"matches": [{
        "vulnerability": {"id": "CVE-2026-1234", "epss": rows},
        "artifact": {"name": "pkg", "version": "1.0"},
        "matchDetails": _direct_match_details("1.0"),
    }]}))

    assert (
        finding.epss_probability, finding.epss_cve, finding.epss_date, finding.epss_source
    ) == expected
    assert finding.source == "grype"


@pytest.mark.parametrize(
    "score",
    [float("nan"), float("inf"), float("-inf"), True, "0.25"],
    ids=["nan", "positive-infinity", "negative-infinity", "boolean", "numeric-string"],
)
def test_grype_epss_skips_nonfinite_and_non_numeric_rows(score):
    """Catches float coercion and nonfinite EPSS values while preserving later-row recovery."""
    (finding,) = parse_grype_output(json.dumps({"matches": [{
        "vulnerability": {"id": "CVE-2026-0001", "epss": [
            {"epss": score, "cve": "CVE-2026-0001"},
            {"epss": 0.25, "cve": "CVE-2026-0002", "date": "2026-10-15"},
        ]},
        "artifact": {"name": "pkg", "version": "1.0"},
        "matchDetails": _direct_match_details("1.0"),
    }]}))

    assert (
        finding.epss_probability, finding.epss_cve, finding.epss_date, finding.epss_source
    ) == (0.25, "CVE-2026-0002", "2026-10-15", "grype-db")


@pytest.mark.parametrize("score", [float("nan"), float("inf"), False, "0.25"])
def test_grype_epss_without_valid_rows_keeps_finding_unenriched(score):
    """Catches treating invalid optional scores as data or discarding the finding."""
    (finding,) = parse_grype_output(json.dumps({"matches": [{
        "vulnerability": {"id": "CVE-2026-0001", "epss": [{"epss": score}]},
        "artifact": {"name": "pkg", "version": "1.0"},
        "matchDetails": _direct_match_details("1.0"),
    }]}))

    assert finding.id == "CVE-2026-0001"
    assert finding.epss_probability is None
    assert finding.epss_source is None


def test_stale_source_downgrades_vulnerability_dimension():
    coverage = [CoverageSource("cisa-kev", "present", as_of="2000-01-01")]
    mark_stale_sources(coverage)

    dimensions = build_dimensions(
        components=[],
        findings=[],
        coverage=coverage,
    )

    assert coverage[0].status == "stale"
    assert any(item["result"].startswith("Unknown - stale") for item in dimensions)


@pytest.mark.parametrize("as_of", [None, "not-a-date", "2026-10-15T00:00:00Z-extra"])
def test_unknown_kev_freshness_is_reported_without_calling_it_stale(as_of):
    coverage = [CoverageSource("cisa-kev", "present", as_of=as_of)]
    mark_stale_sources(coverage)

    dimensions = build_dimensions(
        components=[],
        findings=[Finding(id="CVE-2026-0001", package="pkg", version="1.0")],
        coverage=coverage,
    )

    assert coverage[0].status == "unknown"
    vulnerability = next(
        item for item in dimensions if item["title"] == "Known vulnerability snapshot"
    )
    assert vulnerability["result"] == "Unknown - freshness cannot be verified"


@pytest.mark.parametrize(
    ("as_of", "expected"),
    [
        (None, "unknown"),
        ("not-a-date", "unknown"),
        ("2000-01-01 garbage", "unknown"),
        ("2999-01-01", "unknown"),
        ("2000.01.01", "stale"),
    ],
)
def test_grype_freshness_distinguishes_unknown_future_and_stale_dates(as_of, expected):
    coverage = [CoverageSource("grype-db", "present", as_of=as_of)]

    mark_stale_sources(coverage)

    assert coverage[0].status == expected


def test_grype_current_dotted_date_is_fresh():
    today = datetime.now(UTC).strftime("%Y.%m.%d")
    coverage = [CoverageSource("grype-db", "present", as_of=today)]

    mark_stale_sources(coverage)

    assert coverage[0].status == "present"
    assert enrich.feed_freshness_status(today, 30) == "unknown"


@pytest.mark.parametrize("status", ["unknown", "unavailable"])
def test_unknown_grype_freshness_is_visible_in_dimension(status):
    dimensions = build_dimensions(
        components=[],
        findings=[Finding(id="CVE-2026-0001", package="pkg", version="1.0")],
        coverage=[CoverageSource("grype-db", status)],
    )

    vulnerability = next(
        item for item in dimensions if item["title"] == "Known vulnerability snapshot"
    )
    assert vulnerability["result"] == "Unknown - freshness cannot be verified"


@pytest.mark.parametrize(
    ("age_days", "expected"),
    [(30, "fresh"), (31, "stale")],
)
def test_grype_rfc3339_build_timestamp_uses_30_day_boundary(age_days, expected):
    now = datetime(2026, 10, 27, 12, 0, tzinfo=UTC)
    built = now - timedelta(days=age_days)

    assert enrich.grype_freshness_status(
        built.strftime("%Y-%m-%dT%H:%M:%SZ"), 30, now
    ) == expected


@pytest.mark.parametrize("output_format", ["json", "text", "markdown", "sarif"])
def test_unknown_grype_freshness_fails_strict_without_dropping_findings(
    monkeypatch, tmp_path, output_format
):
    finding = _critical_finding()
    _install_fake_scanner(monkeypatch, [finding])

    def mark_unknown(coverage):
        for source in coverage:
            if source.source == "grype-db":
                source.status = "unknown"

    monkeypatch.setattr(check_module, "mark_stale_sources", mark_unknown)
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    args = ["--sbom", str(sbom), "--output", output_format, "--verbose"]
    optional = _run_check(args)
    strict = _run_check([*args, "--strict"])

    assert optional.exit_code == 0, optional.output
    assert strict.exit_code == 15, strict.output
    if output_format in {"json", "sarif"}:
        assert finding.id in optional.stdout
        assert finding.id in strict.stdout
    else:
        for output in (optional.stdout, strict.stdout):
            assert "Vulnerabilities: 1" in output
            assert "acme 1.0.0" in output
    if output_format == "json":
        strict_report = json.loads(strict.stdout)
        assert strict_report["findings"][0]["id"] == finding.id
        assert strict_report["provenance"]["grype-db"]["status"] == "unknown"
    elif output_format == "sarif":
        properties = json.loads(strict.stdout)["runs"][0]["tool"]["driver"]["properties"]
        assert any(
            row["source"] == "grype-db" and row["status"] == "unknown"
            for row in properties["coverage"]
        )
    else:
        assert "strict mode failed because a consulted source is unknown" in " ".join(
            strict.stdout.split()
        )


def test_grype_partial_source_marks_incomplete_dimension_not_stale():
    dimensions = build_dimensions(
        components=[],
        findings=[],
        coverage=[CoverageSource("grype-db", "partial")],
    )

    vulnerability = next(
        item for item in dimensions if item["title"] == "Known vulnerability snapshot"
    )
    assert vulnerability["result"] == "Unknown - incomplete vulnerability assessment"


def test_osv_partial_source_does_not_change_vulnerability_dimension():
    dimensions = build_dimensions(
        components=[],
        findings=[],
        coverage=[CoverageSource("osv.dev", "partial")],
    )

    vulnerability = next(
        item for item in dimensions if item["title"] == "Known vulnerability snapshot"
    )
    assert vulnerability["result"] == "Needs Review"


def test_strict_gate_does_not_fail_for_osv_partial_coverage_alone():
    result = _result()
    result.coverage = [CoverageSource("osv.dev", "partial")]

    check_module._enforce_gate(result, None, True)


@pytest.mark.parametrize("status", ["unknown", "stale", "unavailable"])
def test_unknown_feed_freshness_fails_strict_but_keeps_findings_in_optional_mode(status):
    """Catches treating zero EPSS or its provenance as a severity or freshness waiver."""
    finding = Finding(
        id="CVE-2026-0001", package="pkg", version="1.0", severity="critical",
        epss_probability=0, epss_cve="CVE-2026-0001", epss_date="2026-10-14",
        epss_source="grype-db",
    )
    result = _result(findings=[finding])
    result.coverage = [CoverageSource("first-epss", status)]

    with pytest.raises(ScanEngineUnavailable, match="unknown, stale, or unavailable"):
        check_module._enforce_gate(result, None, True)

    check_module._enforce_gate(result, None, False)
    assert result.findings == [finding]
    with pytest.raises(VulnerabilityThresholdExceeded):
        check_module._enforce_gate(result, "critical", False)


def test_osv_batches_under_size_limit():
    client = OSVClient(max_batch_bytes=150)
    queries = [
        {"package": {"purl": f"pkg:pypi/package-{index}@1.0.0"}, "version": "1.0.0"}
        for index in range(10)
    ]

    batches = client._batches(queries)

    assert len(batches) > 1
    assert sum(len(batch) for batch in batches) == len(queries)


def test_osv_truncation_fails_loud(monkeypatch):
    class Response:
        status_code = 200
        content = b"{}"
        headers = {}

        def raise_for_status(self):
            return None

        def json(self):
            return {"next_page_token": "more", "results": []}

    class Client:
        def post(self, *args, **kwargs):
            return Response()

    client = OSVClient()

    try:
        client._post_with_retries(Client(), {"queries": []})
    except OSVClientError:
        return
    msg = "Expected truncated OSV response to fail"
    raise AssertionError(msg)


def test_attribution_gated_to_sources():
    lines = check_module._attributions({"osv.dev"})

    assert any("OSV.dev" in line for line in lines)
    assert not any("CISA" in line for line in lines)


def _result(*, findings=None, components=None, baseline=None, provenance=None):
    return LocalCheckResult(
        target="x",
        target_type="sbom",
        sbom_path=None,
        components=components or [],
        findings=findings or [],
        dimensions=[],
        coverage=[],
        provenance=provenance or {},
        attributions=[],
        sources_consulted=[],
        baseline=baseline,
    )


def test_license_deny_gate_exits_16():
    res = _result(components=[Component(name="reqs", version="1", licenses=["AGPL-3.0-only"])])
    with pytest.raises(LicensePolicyExceeded) as exc:
        check_module._enforce_gate(res, None, False, deny_license=["agpl-3.0-only"])
    assert exc.value.exit_code == 16
    # A non-denied license does not trip the gate.
    ok = _result(components=[Component(name="reqs", version="1", licenses=["MIT"])])
    check_module._enforce_gate(ok, None, False, deny_license=["agpl-3.0-only"])


def test_fail_on_new_gates_only_new_findings(tmp_path):
    finding = Finding(id="CVE-2025-0001", package="p", version="1", severity="high")
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"findings": []}))
    new = _result(
        findings=[finding],
        baseline=check_module._baseline_delta(path, [finding]),
    )
    with pytest.raises(VulnerabilityThresholdExceeded) as exc:
        check_module._enforce_gate(new, None, False, fail_on_new="any")
    assert exc.value.exit_code == 12
    # Same finding present in the baseline is not "new" -> no failure.
    path.write_text(json.dumps({"findings": [{"id": finding.id}]}))
    unchanged = _result(
        findings=[finding],
        baseline=check_module._baseline_delta(path, [finding]),
    )
    check_module._enforce_gate(unchanged, None, False, fail_on_new="any")


def test_baseline_alias_swap_preserves_same_package_occurrence(tmp_path):
    """Changing an advisory's primary ID must not create a new occurrence."""
    path = tmp_path / "baseline.json"
    path.write_text(
        json.dumps(
            {
                "findings": [
                    {"id": "GHSA-old", "aliases": ["CVE-2025-0001"], "package": "p", "version": "1"}
                ]
            }
        )
    )
    finding = Finding(id="CVE-2025-0001", package="p", version="1", severity="high")
    delta = check_module._baseline_delta(path, [finding])
    assert delta == {
        "new_vulnerabilities": [],
        "removed_vulnerabilities": [],
        "reclassified_vulnerabilities": [],
        "not_reassessed_vulnerabilities": [],
        "not_reassessed_reasons": {},
        "new_occurrences": [],
    }
    check_module._enforce_gate(
        _result(findings=[finding], baseline=delta), None, False, fail_on_new="any"
    )


@pytest.mark.parametrize(
    ("package", "version", "purl"),
    [("other", "1", None), ("p", "2", None), ("p", "1", "pkg:npm/p@1")],
)
def test_baseline_alias_does_not_collapse_different_installation(tmp_path, package, version, purl):
    """A shared advisory must not hide a new affected package, version or PURL."""
    path = tmp_path / "baseline.json"
    path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "GHSA-old",
                        "aliases": ["CVE-2025-0001"],
                        "package": "p",
                        "version": "1",
                        "purl": "pkg:pypi/p@1",
                    }
                ]
            }
        )
    )
    finding = Finding(id="CVE-2025-0001", package=package, version=version, purl=purl)
    delta = check_module._baseline_delta(path, [finding])
    assert delta["new_vulnerabilities"] == [finding.id]
    assert delta["removed_vulnerabilities"] == ["GHSA-old"]
    assert delta["new_occurrences"] == [
        {"id": finding.id, "package": package, "version": version, "purl": purl}
    ]


@pytest.mark.parametrize("purl", ["", " \t"], ids=["empty", "whitespace"])
def test_baseline_rejects_blank_supplied_purl(tmp_path, purl):
    path = tmp_path / "baseline.json"
    path.write_text(
        json.dumps(
            {"findings": [{"id": "CVE-2025-0001", "package": "p", "version": "1", "purl": purl}]}
        )
    )

    with pytest.raises(click.ClickException, match="invalid package identity"):
        check_module._baseline_delta(path, [Finding(id="CVE-2025-0001", package="p", version="1")])


def test_baseline_legacy_rows_match_ids_case_insensitively_without_alias(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"findings": [{"id": "GHSA-old"}]}))
    old = Finding(id="GHSA-old", package="p", version="1")
    case_variant = Finding(id="ghsa-OLD", package="p", version="1")
    alias_only = Finding(id="CVE-2025-0001", aliases={"GHSA-old"}, package="p", version="1")
    assert check_module._baseline_delta(path, [old])["new_vulnerabilities"] == []
    assert check_module._baseline_delta(path, [case_variant])["new_vulnerabilities"] == []
    assert check_module._baseline_delta(path, [alias_only])["new_vulnerabilities"] == [
        alias_only.id
    ]


def test_fail_on_new_counts_only_new_package_for_duplicate_advisory(tmp_path):
    """An old high-severity occurrence must not borrow another package's newness."""
    path = tmp_path / "baseline.json"
    path.write_text(
        json.dumps({"findings": [{"id": "CVE-2025-0001", "package": "old", "version": "1"}]})
    )
    old = Finding(id="CVE-2025-0001", package="old", version="1", severity="high")
    new = Finding(id="CVE-2025-0001", package="new", version="1", severity="low")
    result = _result(findings=[old, new], baseline=check_module._baseline_delta(path, [old, new]))
    check_module._enforce_gate(result, None, False, fail_on_new="high")
    with pytest.raises(VulnerabilityThresholdExceeded) as exc:
        check_module._enforce_gate(result, None, False, fail_on_new="any")
    assert exc.value.count == 1


@pytest.mark.parametrize(
    "payload",
    [
        "{",
        "[]",
        "{}",
        '{"findings":null}',
        '{"findings":[null]}',
        '{"findings":[{"id":""}]}',
        '{"findings":[{"id":1}]}',
        '{"findings":[{"id":"x","aliases":"CVE-x"}]}',
        '{"findings":[{"id":"x","package":"p"}]}',
    ],
)
def test_invalid_baseline_is_a_controlled_error(tmp_path, payload):
    path = tmp_path / "baseline.json"
    path.write_text(payload)
    with pytest.raises(click.ClickException, match="[Bb]aseline"):
        check_module._baseline_delta(path, [])


def test_explicit_empty_baseline_is_distinct_from_missing_findings(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text('{"findings":[]}')
    finding = Finding(id="CVE-2025-0001", package="p", version="1")
    assert check_module._baseline_delta(path, [finding])["new_vulnerabilities"] == [finding.id]


def test_fail_on_score_only_gates_when_sbomqs_ran():
    below = _result(provenance={"sbom_quality": {"score": 42.0}})
    with pytest.raises(SbomqsThresholdExceeded) as exc:
        check_module._enforce_gate(below, None, False, fail_on_score=60)
    assert exc.value.exit_code == 14
    # A requested threshold without a measured score is inconclusive.
    missing = _result(provenance={})
    with pytest.raises(CRAEvidenceError, match="sbomqs did not produce a score") as exc:
        check_module._enforce_gate(missing, None, False, fail_on_score=60)
    assert exc.value.exit_code == 30


def test_score_zero_is_measured_and_keeps_existing_threshold_semantics():
    zero = _result(provenance={"sbom_quality": {"score": 0.0}})
    check_module._enforce_gate(zero, None, False, fail_on_score=0)
    with pytest.raises(SbomqsThresholdExceeded) as exc:
        check_module._enforce_gate(zero, None, False, fail_on_score=1)
    assert exc.value.exit_code == 14


def _current_kev_gate_result(*, findings=None, engine="grype-local", grype_status="present"):
    today = datetime.now(UTC).date().isoformat()
    result = _result(findings=findings, provenance={"engine": engine})
    result.components = [Component(name="pkg", version="1.0", purl="pkg:pypi/pkg@1.0")]
    result.coverage = [
        CoverageSource(
            "cisa-kev", "present", as_of=today, catalog_complete=True
        )
    ]
    if engine == "grype-local":
        result.coverage.append(CoverageSource("grype-db", grype_status, as_of=today))
        result.unassessed_packages = (
            []
            if grype_status == "present"
            else [
                UnassessedPackage(
                    name="pkg", version="1.0", purl="pkg:pypi/pkg@1.0", reason="matcher-error"
                )
            ]
        )
    elif engine == "osv-online":
        result.coverage.append(CoverageSource("osv.dev", "present"))
        result.unassessed_packages = []
    return result


def test_kev_gate_passes_only_with_fresh_complete_sources_and_matching_scope():
    result = _current_kev_gate_result()

    check_module._enforce_gate(result, "known-exploited", False)


def test_kev_gate_can_use_complete_osv_component_queries():
    result = _current_kev_gate_result(engine="osv-online")

    check_module._enforce_gate(result, "known-exploited", False)


def test_kev_gate_rejects_incomplete_osv_matching_coverage():
    result = _current_kev_gate_result(engine="osv-online")
    result.coverage[1].status = "partial"

    with pytest.raises(CRAEvidenceError, match="OSV did not complete queries") as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 30


def test_kev_gate_rejects_zero_assessed_scope():
    result = _current_kev_gate_result()
    result.components = []
    result.coverage[0].status = "unavailable"
    result.coverage[0].catalog_complete = False

    with pytest.raises(CRAEvidenceError, match="no assessed components") as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 30


def test_kev_gate_reports_skipped_physical_only_software_scope():
    result = _current_kev_gate_result(engine="none")
    result.coverage = [
        CoverageSource(
            "cisa-kev",
            "present",
            as_of=datetime.now(UTC).date().isoformat(),
            catalog_complete=True,
        ),
        CoverageSource("software-scope", "skipped", detail="No software components to scan."),
    ]
    result.coverage[0].status = "unavailable"
    result.coverage[0].catalog_complete = False

    with pytest.raises(CRAEvidenceError, match="No software components to scan") as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 30


@pytest.mark.parametrize("exclusion", ["vex", "ignore", "indicative"])
def test_excluded_findings_do_not_require_a_kev_negative_source(exclusion):
    result = _current_kev_gate_result()
    result.coverage[0].status = "unavailable"
    result.coverage[0].catalog_complete = False
    if exclusion == "vex":
        result.suppressions = [{"vuln_id": "CVE-2026-0001"}]
    elif exclusion == "ignore":
        finding = _critical_finding()
        finding.ignored_by_policy = True
        result.findings = [finding]
    else:
        result.indicative_findings = [_critical_finding()]

    check_module._enforce_gate(result, "known-exploited", False)


def test_vex_or_ignore_does_not_hide_partial_matching_coverage():
    result = _current_kev_gate_result(grype_status="partial")
    result.coverage[0].status = "unavailable"
    result.coverage[0].catalog_complete = False
    result.suppressions = [{"vuln_id": "CVE-2026-0001"}]

    with pytest.raises(CRAEvidenceError, match="left one or more packages unassessed") as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 30


def test_kev_gate_is_inconclusive_for_partial_matching_without_a_hit():
    result = _current_kev_gate_result(grype_status="partial")
    result.coverage[0].status = "unavailable"
    result.coverage[0].catalog_complete = False

    with pytest.raises(CRAEvidenceError, match="left one or more packages unassessed") as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 30


@pytest.mark.parametrize("status", ["skipped", "unavailable"])
def test_kev_gate_passes_complete_zero_finding_scan_without_cisa(status):
    result = _current_kev_gate_result()
    result.coverage[0].status = status
    result.coverage[0].catalog_complete = False

    check_module._enforce_gate(result, "known-exploited", False)


def test_kev_gate_is_inconclusive_when_cisa_catalog_is_not_complete():
    result = _current_kev_gate_result(findings=[_critical_finding(known_exploited=False)])
    result.coverage[0].catalog_complete = False

    with pytest.raises(CRAEvidenceError, match="did not establish a complete catalog") as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 30


def test_kev_gate_allows_complete_unaliased_scope_without_cisa_negative():
    finding = Finding(id="GHSA-2026-0001", package="pkg", version="1.0")
    result = _current_kev_gate_result(findings=[finding])
    result.coverage[0].status = "unavailable"
    result.coverage[0].catalog_complete = False

    check_module._enforce_gate(result, "known-exploited", False)

    assert any("outside CISA's CVE-keyed scope" in note for note in result.gate_notes)


def test_kev_gate_mixed_cve_scope_needs_cisa_negative():
    findings = [
        Finding(id="GHSA-2026-0001", package="pkg", version="1.0"),
        Finding(id="CVE-2026-0002", package="pkg", version="1.0"),
    ]
    result = _current_kev_gate_result(findings=findings)
    result.coverage[0].status = "unavailable"
    result.coverage[0].catalog_complete = False

    with pytest.raises(CRAEvidenceError, match="CISA KEV catalog status is unavailable") as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 30


def test_kev_gate_unaliased_scope_still_requires_complete_matching():
    finding = Finding(id="GHSA-2026-0001", package="pkg", version="1.0")
    result = _current_kev_gate_result(findings=[finding], grype_status="partial")
    result.coverage[0].status = "unavailable"
    result.coverage[0].catalog_complete = False

    with pytest.raises(CRAEvidenceError, match="left one or more packages unassessed") as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 30


def test_current_cisa_positive_fails_even_when_matching_is_partial():
    finding = Finding(
        id="CVE-2026-0001",
        package="pkg",
        version="1.0",
        known_exploited=True,
        known_exploited_sources=["cisa-kev"],
    )
    result = _current_kev_gate_result(findings=[finding], grype_status="partial")

    with pytest.raises(check_module.KevGateExceeded) as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 17


def test_qualified_grype_kev_positive_fails_with_partial_scan():
    today = datetime.now(UTC).date().isoformat()
    finding = Finding(
        id="CVE-2026-0001",
        package="pkg",
        version="1.0",
        known_exploited=True,
        known_exploited_sources=["grype-db"],
    )
    result = _current_kev_gate_result(findings=[finding], grype_status="partial")
    grype = result.coverage[1]
    grype.scan_descriptor = {"kev_captured": today, "kev_input": "xxh64:0123456789abcdef"}

    with pytest.raises(check_module.KevGateExceeded) as exc:
        check_module._enforce_gate(result, "known-exploited", False)
    assert exc.value.exit_code == 17


def test_unqualified_grype_positive_does_not_override_qualified_cisa_negative():
    finding = Finding(
        id="CVE-2026-0001",
        package="pkg",
        version="1.0",
        known_exploited=True,
        known_exploited_sources=["grype-db"],
    )
    result = _current_kev_gate_result(findings=[finding])
    result.coverage[1].scan_descriptor = {
        "kev_captured": "2020-01-01",
        "kev_input": "xxh64:0123456789abcdef",
    }

    check_module._enforce_gate(result, "known-exploited", False)


def test_inconclusive_quality_does_not_hide_a_confirmed_severity_failure():
    result = _result(
        findings=[_critical_finding()],
        provenance={"sbom_quality": {}},
    )

    with pytest.raises(VulnerabilityThresholdExceeded) as exc:
        check_module._enforce_gate(result, "critical", False, fail_on_score=60)
    assert exc.value.exit_code == 10


def test_inconclusive_reason_is_present_in_machine_and_text_reports():
    result = _result()
    result.gate_reason = "the CISA KEV catalog is stale or its date is unknown"
    result.gate_notes = ["one finding has no CVE alias"]

    json_report = json.loads(check_module.render(result, "json", exit_code=30))
    text_report = check_module.render(result, "text", exit_code=30)
    sarif_report = json.loads(check_module.render(result, "sarif", exit_code=30))

    assert json_report["gate_reason"] in json_report["exit_note"]
    assert result.gate_reason in text_report
    assert "one finding has no CVE alias" in text_report
    properties = sarif_report["runs"][0]["tool"]["driver"]["properties"]
    assert properties["gateReason"] == result.gate_reason
    assert properties["gateNotes"] == result.gate_notes


def test_sbomqs_dimension_is_never_passed():
    dims = build_dimensions(
        components=[], findings=[], coverage=[], sbom_quality={"score": 42.0, "weakest": ["x 0/1"]}
    )
    quality = [d for d in dims if d["entry_id"].endswith("quality")]
    assert quality
    assert quality[0]["result"] != "Passed"


def test_output_file_writes_machine_output_and_text_summary(monkeypatch, tmp_path):
    res = _result(provenance={"engine": "test"})
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.setattr(check_module, "run_local_check", lambda **kwargs: res)
    emitted = []
    monkeypatch.setattr(
        check_module.click,
        "echo",
        lambda message="", *a, **k: emitted.append((message, k.get("err", False))),
    )
    out = tmp_path / "report.json"
    ctx = check_module.click.Context(
        check_module.check,
        obj={"config": SimpleNamespace(output_format="json"), "verbose": False},
    )
    with ctx:
        check_module.check.callback(
            path=Path("."),
            image=None,
            sbom_file=None,
            baseline=None,
            scan_timeout=300,
            fail_on=None,
            fail_on_new=None,
            deny_license="",
            sbom_quality=False,
            fail_on_score=None,
            strict=False,
            vex_file=None,
            policy_file=None,
            annotations=None,
            annotations_file=None,
            sbom_output=None,
            output_file=out,
            json_output=None,
            sarif_output=None,
            markdown_output=None,
        )
    assert json.loads(out.read_text())["schema_version"] == "craevidence.local_check.v1"
    stdout = [message for message, is_err in emitted if not is_err]
    assert any("Local SBOM Check" in message for message in stdout)


# Integration tests for the check enhancements (wired end-to-end via the
# CliRunner). The scanner is faked so no Grype binary or DB is required, and
# the KEV/EPSS fetches are stubbed to stay offline in tests.
from cra_evidence_cli.local.models import CoverageSource as _Cov  # noqa: E402


class _FakeScanner:
    """Stand-in for GrypeLocalScanner returning canned findings, no subprocess."""

    findings: list = []

    def __init__(self, *args, **kwargs):
        pass

    def is_available(self):
        return True

    def scan_sbom(self, sbom_path):
        return list(type(self).findings), _cov_recent()


def _cov_recent():
    return _Cov("grype-db", "present", as_of="2026-06-10", detail="test")


def _install_fake_scanner(monkeypatch, findings):
    _FakeScanner.findings = findings
    monkeypatch.setattr(check_module, "GrypeLocalScanner", _FakeScanner)
    monkeypatch.setattr(check_module, "get_embedded_syft_version", lambda: None)
    # Keep KEV/EPSS enrichment from touching the network during integration tests.
    monkeypatch.setattr(
        check_module,
        "fetch_kev_catalog",
        lambda: (set(), _Cov("cisa-kev", "present", as_of="2026-06-10")),
    )
    monkeypatch.setattr(
        check_module,
        "fetch_epss_scores",
        lambda cves: ({}, _Cov("first-epss", "present", as_of="2026-06-10")),
    )


def _critical_finding(cve="CVE-2025-9999", known_exploited=None):
    return Finding(
        id=cve,
        package="acme",
        version="1.0.0",
        severity="critical",
        purl="pkg:pypi/acme@1.0.0",
        known_exploited=known_exploited,
    )


def _run_check(args):
    runner = CliRunner()
    return runner.invoke(cli, ["--output", "json", "check", *args])


@pytest.mark.parametrize(
    ("setting", "expected_error"),
    [
        ("missing CA file", "FileNotFoundError"),
        ("malformed PEM", "SSLError"),
        ("regular file as parent", "NotADirectoryError"),
        ("invalid proxy port", "InvalidURL"),
        ("SOCKS proxy without transport", "SOCKS proxy support is unavailable"),
    ],
)
def test_check_reports_feed_client_setup_as_unavailable(
    monkeypatch, tmp_path, setting, expected_error
):
    """A local setup failure must be distinguishable from a failed network request."""
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    ca_bundle = tmp_path / "ca-bundle.pem"
    if setting == "SOCKS proxy without transport":
        import sys

        monkeypatch.setitem(sys.modules, "socksio", None)
        monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:1080")
    elif setting == "invalid proxy port":
        monkeypatch.setenv("HTTPS_PROXY", "http://localhost:badport")
    else:
        if setting != "missing CA file":
            ca_bundle.write_text("not a PEM certificate")
        if setting == "regular file as parent":
            ca_bundle = ca_bundle / "child.pem"
        monkeypatch.setenv("SSL_CERT_FILE", str(ca_bundle))

    def unexpected_request(*args, **kwargs):
        pytest.fail("Feed setup should fail before the first HTTP request")

    monkeypatch.setattr(httpx.Client, "send", unexpected_request)
    monkeypatch.setattr(check_module, "fetch_kev_catalog", enrich.fetch_kev_catalog)
    monkeypatch.setattr(check_module, "fetch_epss_scores", enrich.fetch_epss_scores)
    sbom = tmp_path / "tls-trust-store.json"
    _write_sbom(sbom)

    result = _run_check(["--sbom", str(sbom)])

    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    coverage = {row["source"]: row for row in report["coverage"]}
    for name in ("cisa-kev", "first-epss"):
        assert coverage[name]["status"] == "unavailable"
        assert coverage[name]["detail"] == (
            f"Could not configure the enrichment feed client ({expected_error})"
        )
    assert "cisa-kev" not in report["sources_consulted"]
    assert "first-epss" not in report["sources_consulted"]


@pytest.mark.parametrize("error_type", [RuntimeError, ImportError])
def test_check_does_not_hide_unexpected_enrichment_programming_error(
    monkeypatch, tmp_path, error_type
):
    """Catches broad exception handling that would mislabel a code bug as feed outage."""
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    message = "unexpected enrichment programming error"

    def fail_unexpectedly(*args, **kwargs):
        raise error_type(message)

    monkeypatch.setattr(check_module, "fetch_kev_catalog", enrich.fetch_kev_catalog)
    monkeypatch.setattr(httpx, "Client", fail_unexpectedly)
    sbom = tmp_path / "programming-error.json"
    _write_sbom(sbom)

    result = _run_check(["--sbom", str(sbom)])

    assert isinstance(result.exception, error_type)
    assert str(result.exception) == message


@pytest.mark.parametrize(
    ("timeout_args", "expected_timeout"),
    [([], 300), (["--scan-timeout", "47"], 47)],
)
def test_check_scan_timeout_reaches_grype_subprocess(
    monkeypatch, tmp_path, timeout_args, expected_timeout
):
    """Catch a CLI timeout that is accepted but never reaches Grype's subprocess."""
    from cra_evidence_cli.local import scanner as scanner_module

    identity = EngineIdentity(
        path="/opt/bin/grype",
        version="craevidence-v0.116.1-p3",
        syft_version="1.50.0",
    )
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        if len(cmd) > 1 and cmd[1].startswith("sbom:"):
            return SimpleNamespace(returncode=0, stdout=json.dumps({"matches": []}), stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {"built": "2026-10-26T00:00:00Z", "schemaVersion": "v6", "valid": True}
            ),
            stderr="",
        )

    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.setattr(
        scanner_module,
        "inspect_engine",
        lambda path=None: EngineInspection(identity, ""),
    )
    monkeypatch.setattr(scanner_module.subprocess, "run", fake_run)
    monkeypatch.setattr(check_module, "get_embedded_syft_version", lambda: None)
    monkeypatch.setattr(
        check_module,
        "fetch_kev_catalog",
        lambda: (set(), CoverageSource("cisa-kev", "present", as_of="2026-10-26")),
    )
    monkeypatch.setattr(
        check_module,
        "fetch_epss_scores",
        lambda cves: ({}, CoverageSource("first-epss", "present", as_of="2026-10-26")),
    )
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    result = _run_check(["--sbom", str(sbom), *timeout_args])

    assert result.exit_code == 0, result.output
    scan_calls = [kwargs for cmd, kwargs in calls if len(cmd) > 1 and cmd[1].startswith("sbom:")]
    assert len(scan_calls) == 1
    assert scan_calls[0]["timeout"] == expected_timeout


@pytest.mark.parametrize("invalid_timeout", ["0", "-1"])
def test_check_scan_timeout_rejects_nonpositive_values_before_scan(
    monkeypatch, tmp_path, invalid_timeout
):
    """Catch nonpositive timeout values reaching local scan work."""
    calls = []
    monkeypatch.setattr(check_module, "run_local_check", lambda **kwargs: calls.append(kwargs))
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    result = _run_check(["--sbom", str(sbom), "--scan-timeout", invalid_timeout])

    assert result.exit_code == 2
    assert "--scan-timeout" in result.output
    assert calls == []


@pytest.mark.parametrize("second_response", ["transport-error", "malformed", "empty"])
def test_check_epss_later_batch_failure_preserves_prior_observations(
    monkeypatch, tmp_path, second_response,
):
    """Catches partial application before a later batch fails and clearing unreturned rows."""
    findings = [Finding(
        f"CVE-2026-{index:04d}", "pkg", "1.0", source="grype",
        epss_probability=0.41, epss_cve=f"CVE-2026-{index:04d}",
        epss_date="2026-10-14", epss_source="grype-db",
    ) for index in range(1, 102)]
    monkeypatch.setattr(_FakeScanner, "findings", findings)
    monkeypatch.setattr(check_module, "GrypeLocalScanner", _FakeScanner)
    monkeypatch.setattr(check_module, "get_embedded_syft_version", lambda: None)
    monkeypatch.setattr(check_module, "fetch_kev_catalog", lambda: (
        set(), CoverageSource("cisa-kev", "present", as_of="2026-10-15"),
    ))
    original_client = httpx.Client
    requests = []

    def respond(request):
        requested = request.url.params["cve"].split(",")
        requests.append(requested)
        if len(requests) == 1:
            return httpx.Response(200, json={"data": [
                {"cve": requested[0], "epss": 0.7, "date": "2026-10-15"},
            ]})
        if second_response == "transport-error":
            msg = "unavailable"
            raise httpx.ConnectError(msg, request=request)
        return httpx.Response(200, json={} if second_response == "malformed" else {"data": []})

    def client_factory(*, timeout):
        return original_client(timeout=timeout, transport=httpx.MockTransport(respond))

    monkeypatch.setattr(enrich.httpx, "Client", client_factory)
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    result = _run_check(["--sbom", str(sbom)])

    assert result.exit_code == 0, result.output
    assert list(map(len, requests)) == [100, 1]
    report = json.loads(result.stdout)
    first = report["findings"][0]
    expected = (0.7, "2026-10-15", "first-epss") if second_response == "empty" else (
        0.41, "2026-10-14", "grype-db",
    )
    assert (first["epss_probability"], first["epss_date"], first["epss_source"]) == expected
    assert first["epss_cve"] == "CVE-2026-0001"
    assert first["source"] == "grype"
    for unchanged in report["findings"][1:]:
        assert (unchanged["epss_probability"], unchanged["epss_cve"],
                unchanged["epss_date"], unchanged["epss_source"]) == (
            0.41, unchanged["id"], "2026-10-14", "grype-db",
        )
    coverage = next(row for row in report["coverage"] if row["source"] == "first-epss")
    if second_response == "empty":
        assert coverage["status"] in {"present", "stale"}
        assert coverage["as_of"] == "2026-10-15"
    else:
        assert coverage["status"] == "unavailable"
        assert coverage["as_of"] is None
    assert report["provenance"]["first-epss"]["status"] == coverage["status"]


def test_vex_not_affected_with_justification_suppresses(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    vex = tmp_path / "vex.json"
    vex.write_text(
        json.dumps(
            {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "statements": [
                    {
                        "vulnerability": {"name": "CVE-2025-9999"},
                        "status": "not_affected",
                        "justification": "vulnerable_code_not_in_execute_path",
                    }
                ],
            }
        )
    )
    # Without VEX, --fail-on critical must fail (exit 10).
    res_no_vex = _run_check(["--sbom", str(sbom), "--fail-on", "critical"])
    assert res_no_vex.exit_code == 10
    # With VEX suppression, the finding is gone -> exit 0 and recorded as suppressed.
    res = _run_check(["--sbom", str(sbom), "--fail-on", "critical", "--vex", str(vex)])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["suppressions"][0]["vuln_id"] == "CVE-2025-9999"
    assert payload["summary"]["total"] == 0


def test_vex_not_affected_without_justification_does_not_suppress(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    vex = tmp_path / "vex.json"
    vex.write_text(
        json.dumps(
            {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "statements": [
                    {"vulnerability": {"name": "CVE-2025-9999"}, "status": "not_affected"}
                ],
            }
        )
    )
    res = _run_check(["--sbom", str(sbom), "--fail-on", "critical", "--vex", str(vex)])
    assert res.exit_code == 10  # not suppressed -> gate still fires
    payload = json.loads(res.stdout)
    assert payload["suppressions"] == []


def test_vex_kev_suppression_is_surfaced(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding(known_exploited=True)])
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    vex = tmp_path / "vex.json"
    vex.write_text(
        json.dumps(
            {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "statements": [
                    {
                        "vulnerability": {"name": "CVE-2025-9999"},
                        "status": "not_affected",
                        "justification": "component_not_present",
                    }
                ],
            }
        )
    )
    res = _run_check(["--sbom", str(sbom), "--vex", str(vex)])
    assert res.exit_code == 0
    # KEV conflict surfaced on stderr, never silently hidden.
    assert "known-exploited" in res.stderr
    payload = json.loads(res.stdout)
    assert payload["suppressions"][0]["kev_conflict"] is True


def test_policy_file_supplies_defaults_and_ignored_cve_is_shown(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    runner = CliRunner()
    with runner.isolated_filesystem() as cwd:
        sbom = Path(cwd) / "sbom.json"
        _write_sbom(sbom)
        policy_dir = Path(cwd) / ".cra"
        policy_dir.mkdir()
        (policy_dir / "check.yaml").write_text("fail_on: critical\nignore:\n  - cve-2025-9999\n")
        # Policy fail_on=critical applies, but the CVE is ignored -> gate passes (exit 0),
        # and the finding is still shown + marked ignored.
        res = runner.invoke(cli, ["--output", "json", "check", "--sbom", str(sbom)])
        assert res.exit_code == 0, res.output
        payload = json.loads(res.stdout)
        assert payload["findings"][0]["ignored_by_policy"] is True
        assert payload["summary"]["total"] == 1  # shown, not dropped


def test_policy_file_fail_on_gates_when_not_ignored(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    runner = CliRunner()
    with runner.isolated_filesystem() as cwd:
        sbom = Path(cwd) / "sbom.json"
        _write_sbom(sbom)
        policy_dir = Path(cwd) / ".cra"
        policy_dir.mkdir()
        (policy_dir / "check.yaml").write_text("fail_on: critical\n")
        res = runner.invoke(cli, ["--output", "json", "check", "--sbom", str(sbom)])
        assert res.exit_code == 10  # policy default fail_on=critical fires


def test_explicit_flag_overrides_policy(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    runner = CliRunner()
    with runner.isolated_filesystem() as cwd:
        sbom = Path(cwd) / "sbom.json"
        _write_sbom(sbom)
        policy_dir = Path(cwd) / ".cra"
        policy_dir.mkdir()
        # Policy says fail_on critical, but explicit --fail-on medium also fires on a
        # critical finding; to prove override, set policy known-exploited (no KEV here -> pass)
        # and explicit critical (fires). If override works, exit is 10, not 0.
        (policy_dir / "check.yaml").write_text("fail_on: known-exploited\n")
        res = runner.invoke(
            cli,
            [
                "--output",
                "json",
                "check",
                "--sbom",
                str(sbom),
                "--fail-on",
                "critical",
            ],
        )
        assert res.exit_code == 10  # explicit critical overrode policy known-exploited


def test_sbom_output_copies_generated_sbom(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    # Fake engine generation creates a real SBOM file in its own directory,
    # mirroring the private temp dir the real generator creates.
    gen_dir = tmp_path / "sbom_gen"
    gen_dir.mkdir()
    generated = gen_dir / "sbom.json"
    _write_sbom(generated)
    from cra_evidence_cli.sbom_generator import SBOMGenerationResult

    monkeypatch.setattr(
        check_module,
        "generate_sbom_from_directory",
        lambda *a, **k: SBOMGenerationResult(generated, 1, "cyclonedx", "craevidence-grype"),
    )
    src = tmp_path / "src"
    src.mkdir()
    monkeypatch.chdir(tmp_path)
    out_sbom = Path("artifact_sbom.json")
    sarif_path = tmp_path / "report.sarif"
    res = _run_check([str(src), "--sbom-output", str(out_sbom), "--sarif-output", str(sarif_path)])
    assert res.exit_code == 0, res.output
    assert out_sbom.exists()
    assert json.loads(out_sbom.read_text())["bomFormat"] == "CycloneDX"
    sarif = json.loads(sarif_path.read_text())
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert uri == str(out_sbom)
    # The generated SBOM's temp directory is removed after a successful run.
    assert not gen_dir.exists()


def test_sarif_uses_safe_sbom_uri_when_generated_sbom_is_not_copied(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    gen_dir = tmp_path / "sbom_gen"
    gen_dir.mkdir()
    generated = gen_dir / "sbom.json"
    _write_sbom(generated)
    from cra_evidence_cli.sbom_generator import SBOMGenerationResult

    monkeypatch.setattr(
        check_module,
        "generate_sbom_from_directory",
        lambda *a, **k: SBOMGenerationResult(generated, 1, "cyclonedx", "craevidence-grype"),
    )
    src = tmp_path / "src"
    src.mkdir()
    sarif_path = tmp_path / "report.sarif"
    res = _run_check([str(src), "--sarif-output", str(sarif_path)])

    assert res.exit_code == 0, res.output
    sarif = json.loads(sarif_path.read_text())
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert uri == "sbom.json"
    assert not gen_dir.exists()


def test_directory_without_manifests_gives_clear_error(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [])
    # The engine finds nothing in the directory, yielding no components list.
    gen_dir = tmp_path / "sbom_gen"
    gen_dir.mkdir()
    empty = gen_dir / "sbom.json"
    empty.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}))
    from cra_evidence_cli.sbom_generator import SBOMGenerationResult

    monkeypatch.setattr(
        check_module,
        "generate_sbom_from_directory",
        lambda *a, **k: SBOMGenerationResult(empty, 0, "cyclonedx", "craevidence-grype"),
    )
    src = tmp_path / "src"
    src.mkdir()
    res = _run_check([str(src)])
    assert res.exit_code == 1
    assert "No dependency manifests or SBOM found under" in res.stderr
    assert "requirements.txt" in res.stderr  # the hint lists what check looks for
    assert "Unsupported SBOM format" not in res.stderr
    assert not gen_dir.exists()  # the temp dir is cleaned up on this failure too


def test_malformed_sbom_keeps_unsupported_format_error(monkeypatch, tmp_path):
    from cra_evidence_cli.local.sbom import SBOMParseError, load_sbom

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"name": "not-an-sbom"}))
    with pytest.raises(SBOMParseError, match="Unsupported SBOM format"):
        load_sbom(bad)
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    res = _run_check(["--sbom", str(bad)])
    assert res.exit_code == 1
    assert "Unsupported SBOM format" in res.stderr


def test_output_flag_on_check_subcommand(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [])
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    runner = CliRunner()
    # Subcommand-level flag alone.
    res = runner.invoke(cli, ["check", "--sbom", str(sbom), "--output", "json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["schema_version"] == "craevidence.local_check.v1"
    assert "incomplete vulnerability assessment" not in res.stderr
    # Subcommand-level flag overrides the group-level flag.
    res = runner.invoke(cli, ["--output", "text", "check", "--sbom", str(sbom), "--output", "json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["schema_version"] == "craevidence.local_check.v1"
    # Group-level flag still applies when the subcommand flag is absent.
    res = runner.invoke(cli, ["--output", "json", "check", "--sbom", str(sbom)])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["schema_version"] == "craevidence.local_check.v1"
    # The subcommand flag can switch back to text over a json group default.
    res = runner.invoke(cli, ["--output", "json", "check", "--sbom", str(sbom), "--output", "text"])
    assert res.exit_code == 0, res.output
    assert "Local SBOM Check" in res.stdout


def test_check_strict_help_mentions_incomplete_grype_assessments():
    result = CliRunner().invoke(cli, ["check", "--help"])

    assert result.exit_code == 0
    assert "incomplete Grype assessment" in result.stdout


def test_scan_env_respects_explicit_grype_db_auto_update(monkeypatch, tmp_path):
    from cra_evidence_cli.local import scanner as scanner_module

    envs = []

    def fake_run(cmd, **kwargs):
        envs.append(kwargs.get("env") or {})
        return SimpleNamespace(returncode=0, stdout=json.dumps({"matches": []}), stderr="")

    monkeypatch.setattr(scanner_module.subprocess, "run", fake_run)
    scanner = scanner_module.GrypeLocalScanner()
    scanner._inspection = EngineInspection(
        EngineIdentity(
            path="/opt/bin/grype",
            version="craevidence-v0.116.1-p3",
            syft_version="1.50.0",
        ),
        "",
    )
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    # An explicit user value is never clobbered.
    monkeypatch.setenv("GRYPE_DB_AUTO_UPDATE", "false")
    scanner.scan_sbom(sbom)
    assert envs[0]["GRYPE_DB_AUTO_UPDATE"] == "false"

    # Without an explicit value, auto-update defaults on.
    envs.clear()
    monkeypatch.delenv("GRYPE_DB_AUTO_UPDATE")
    scanner.scan_sbom(sbom)
    assert envs[0]["GRYPE_DB_AUTO_UPDATE"] == "true"


def _install_process_scanner(
    monkeypatch, returncode, stdout, stderr="", db_returncode=0, db_stdout=None
):
    from cra_evidence_cli.local import scanner as scanner_module

    def fake_run(cmd, **kwargs):
        if len(cmd) > 1 and cmd[1] == "db":
            return SimpleNamespace(
                returncode=db_returncode,
                stdout=(
                    db_stdout
                    if db_stdout is not None
                    else json.dumps(
                        {
                            "built": datetime.now(UTC).date().isoformat(),
                            "schemaVersion": "v6",
                            "valid": True,
                        }
                    )
                ),
                stderr="database status failed" if db_returncode else "",
            )
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(scanner_module.subprocess, "run", fake_run)
    scanner = scanner_module.GrypeLocalScanner()
    scanner._inspection = EngineInspection(
        EngineIdentity(
            path="/opt/bin/grype",
            version="craevidence-v0.116.1-p3",
            syft_version="1.50.0",
        ),
        "",
    )
    return scanner


@pytest.mark.parametrize(
    ("failure_kind", "strict", "expected_error", "safe_reason", "private_detail"),
    [
        (
            "missing",
            False,
            FileNotFoundError,
            "Grype scan could not be started",
            "/runner/private/grype",
        ),
        (
            "permission",
            False,
            PermissionError,
            "Grype scan could not be started",
            "/runner/private/grype",
        ),
        (
            "timeout",
            False,
            subprocess.TimeoutExpired,
            "Grype scan timed out",
            "/opt/bin/grype",
        ),
        (
            "timeout",
            True,
            subprocess.TimeoutExpired,
            "Grype scan timed out",
            "/opt/bin/grype",
        ),
    ],
    ids=["missing-executable", "permission-denied", "process-timeout", "strict-process-timeout"],
)
def test_scan_process_failures_fall_back_with_unavailable_coverage(
    monkeypatch, tmp_path, failure_kind, strict, expected_error, safe_reason, private_detail
):
    from cra_evidence_cli.local import scanner as scanner_module

    identity = EngineIdentity(
        path="/opt/bin/grype",
        version="craevidence-v0.116.1-p3",
        syft_version="1.50.0",
    )

    def fail_run(*args, **kwargs):
        if failure_kind == "missing":
            raise FileNotFoundError(2, "No such file or directory", private_detail)
        if failure_kind == "permission":
            raise PermissionError(13, "Permission denied", private_detail)
        raise subprocess.TimeoutExpired(["/opt/bin/grype", "sbom"], timeout=kwargs["timeout"])

    monkeypatch.setattr(scanner_module.subprocess, "run", fail_run)
    monkeypatch.setattr(
        scanner_module,
        "inspect_engine",
        lambda path=None: EngineInspection(identity, ""),
    )
    scanner = scanner_module.GrypeLocalScanner()
    scanner._inspection = EngineInspection(identity, "")
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    with pytest.raises(ScanEngineUnavailable) as exc_info:
        scanner.scan_sbom(sbom)
    assert isinstance(exc_info.value.__cause__, expected_error)
    assert str(exc_info.value) == safe_reason

    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)

    class FakeOSVClient:
        def query_components(self, components):
            return [
                Finding(
                    id="OSV-2026-1",
                    package="acme",
                    version="1.0.0",
                    severity="medium",
                    purl="pkg:pypi/acme@1.0.0",
                )
            ], _Cov("osv.dev", "present")

    monkeypatch.setattr(check_module, "OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        check_module,
        "fetch_kev_catalog",
        lambda: (set(), _Cov("cisa-kev", "present", as_of=datetime.now(UTC).date().isoformat())),
    )
    monkeypatch.setattr(
        check_module,
        "fetch_epss_scores",
        lambda cves: (
            {}, _Cov("first-epss", "present", as_of=datetime.now(UTC).date().isoformat())
        ),
    )

    args = ["--sbom", str(sbom)]
    if failure_kind == "timeout":
        args.extend(["--scan-timeout", "1"])
    if strict:
        args.append("--strict")
    result = _run_check(args)

    assert result.exit_code == (15 if strict else 0), result.output
    payload = json.loads(result.stdout)
    assert payload["provenance"]["engine"] == "osv-online"
    assert payload["provenance"]["grype-db"]["status"] == "unavailable"
    assert payload["provenance"]["osv.dev"]["status"] == "present"
    assert payload["findings"][0]["id"] == "OSV-2026-1"
    vulnerability = next(
        item for item in payload["cra_readiness_signal"]["dimensions"]
        if item["title"] == "Known vulnerability snapshot"
    )
    assert vulnerability["result"] == "Action required"
    if strict:
        assert payload["provenance"]["strict_failure"] == "unknown, stale, or unavailable source"
    assert f"Warning: local matcher failed ({safe_reason})" in result.stderr
    assert "attempting an OSV.dev fallback" in result.stderr
    assert "may use the network and results may differ" in result.stderr
    assert private_detail not in result.stderr


def test_check_keyboard_interrupt_does_not_fall_back_to_osv(monkeypatch, tmp_path):
    """Catch converting a user interruption into an OSV fallback attempt."""
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    osv_calls = []

    class InterruptedScanner:
        def __init__(self, *args, **kwargs):
            pass

        def is_available(self):
            return True

        def scan_sbom(self, sbom_path):
            raise KeyboardInterrupt

    class UnexpectedOSVClient:
        def query_components(self, components):
            osv_calls.append(components)
            message = "user interruption must not start the OSV fallback"
            raise AssertionError(message)

    monkeypatch.setattr(check_module, "GrypeLocalScanner", InterruptedScanner)
    monkeypatch.setattr(check_module, "OSVClient", UnexpectedOSVClient)
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    result = CliRunner().invoke(cli, ["--output", "json", "check", "--sbom", str(sbom)])

    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    assert "Aborted!" in result.stderr
    assert result.stdout == ""
    assert osv_calls == []


def _incomplete_grype_document():
    return {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2025-9999", "severity": "Critical"},
                "artifact": {
                    "name": "acme",
                    "version": "1.0.0",
                    "purl": "pkg:pypi/acme@1.0.0",
                },
                "matchDetails": _direct_match_details("1.0.0"),
            }
        ],
        "assessment": {
            "status": "incomplete",
            "unassessablePackages": [
                {
                    "package": {
                        "name": "broken-package",
                        "version": "2.0",
                        "purl": "pkg:pypi/broken-package@2.0",
                    },
                    "matcher": "python",
                    "reasonCode": "version-comparison-error",
                }
            ],
        },
    }


def test_exit_one_actionable_incomplete_grype_report_keeps_findings_and_reason_detail(
    monkeypatch, tmp_path
):
    scanner = _install_process_scanner(monkeypatch, 1, json.dumps(_incomplete_grype_document()))
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    findings, coverage = scanner.scan_sbom(sbom)

    assert findings[0].id == "CVE-2025-9999"
    assert findings[0].package == "acme"
    assert findings[0].purl == "pkg:pypi/acme@1.0.0"
    assert coverage.source == "grype-db"
    assert coverage.status == "partial"
    assert "pkg:pypi/broken-package@2.0" in coverage.detail
    assert "python" in coverage.detail
    assert "version-comparison-error" in coverage.detail


def test_partial_assessment_keeps_both_assessment_and_metadata_failure(monkeypatch, tmp_path):
    scanner = _install_process_scanner(
        monkeypatch, 1, json.dumps(_incomplete_grype_document()), db_returncode=1
    )

    findings, coverage = scanner.scan_sbom(tmp_path / "sbom.json")

    assert findings[0].id == "CVE-2025-9999"
    assert coverage.status == "partial"
    assert "version-comparison-error" in coverage.detail
    assert "database metadata unavailable" in coverage.detail
    assert "freshness cannot be verified" in coverage.detail


def test_exit_one_keeps_the_identity_and_reason_of_each_unassessed_package(monkeypatch, tmp_path):
    document = _incomplete_grype_document()
    document["assessment"]["unassessablePackages"].append(
        {
            "package": {"name": "another-package", "version": "3.0"},
            "matcher": "go-module-matcher",
            "reasonCode": "unknown-package-version",
        }
    )
    scanner = _install_process_scanner(monkeypatch, 1, json.dumps(document))

    _, coverage = scanner.scan_sbom(tmp_path / "sbom.json")

    assert coverage.unassessed_packages == [
        UnassessedPackage(
            "broken-package",
            "2.0",
            "pkg:pypi/broken-package@2.0",
            "version-comparison-error",
            "python",
        ),
        UnassessedPackage(
            "another-package", "3.0", None, "unknown-package-version", "go-module-matcher"
        ),
    ]
    assert "unassessed_packages" not in coverage.to_dict()


def test_complete_scan_has_no_unassessed_packages(monkeypatch, tmp_path):
    scanner = _install_process_scanner(monkeypatch, 0, json.dumps({"matches": []}))

    _, coverage = scanner.scan_sbom(tmp_path / "sbom.json")

    assert coverage.status == "present"
    assert coverage.unassessed_packages == []


@pytest.mark.parametrize(
    ("db_returncode", "db_stdout"),
    [(1, '{"built":"2026-10-27"}'), (0, "null"), (0, "[]"), (0, "not-json")],
)
def test_db_metadata_failure_keeps_matching_findings_and_reports_unavailable(
    monkeypatch, tmp_path, db_returncode, db_stdout
):
    document = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2026-0001", "severity": "High"},
                "artifact": {"name": "pkg", "version": "1.0"},
                "matchDetails": _direct_match_details("1.0"),
            }
        ]
    }
    scanner = _install_process_scanner(
        monkeypatch,
        0,
        json.dumps(document),
        db_returncode=db_returncode,
        db_stdout=db_stdout,
    )

    findings, coverage = scanner.scan_sbom(tmp_path / "sbom.json")

    assert [finding.id for finding in findings] == ["CVE-2026-0001"]
    assert coverage.status == "unavailable"
    assert coverage.as_of is None
    assert "freshness cannot be verified" in coverage.detail


@pytest.mark.parametrize("built", [None, 42, "invalid", "2999-01-01"])
def test_unverifiable_db_date_keeps_findings_and_reports_unknown(monkeypatch, tmp_path, built):
    scanner = _install_process_scanner(
        monkeypatch,
        0,
        json.dumps({"matches": [{
            "vulnerability": {"id": "CVE-2026-0001", "severity": "High"},
            "artifact": {"name": "pkg", "version": "1.0"},
            "matchDetails": _direct_match_details("1.0"),
        }]}),
        db_stdout=json.dumps({"built": built}),
    )

    findings, coverage = scanner.scan_sbom(tmp_path / "sbom.json")

    assert [finding.id for finding in findings] == ["CVE-2026-0001"]
    assert coverage.status == "unknown"
    assert coverage.as_of is None


def test_db_metadata_process_failure_does_not_swallow_unexpected_exception(monkeypatch):
    from cra_evidence_cli.local import scanner as scanner_module

    scanner = _install_process_scanner(monkeypatch, 0, '{"matches":[]}')

    def fail_run(*args, **kwargs):
        message = "unexpected process wrapper failure"
        raise RuntimeError(message)

    monkeypatch.setattr(scanner_module.subprocess, "run", fail_run)

    with pytest.raises(RuntimeError, match="unexpected process wrapper failure"):
        scanner.get_db_metadata()


@pytest.mark.parametrize(
    ("stdout", "expected_message"),
    [
        ("", "matcher failure"),
        ("not-json", "scanner returned output that could not be parsed"),
        (
            json.dumps({"matches": []}),
            "scanner did not return an actionable incomplete assessment",
        ),
        (
            json.dumps({"matches": [], "assessment": {"status": "complete"}}),
            "scanner did not return an actionable incomplete assessment",
        ),
        (
            json.dumps({**_incomplete_grype_document(), "matches": {}}),
            "scanner returned malformed match data",
        ),
        (
            json.dumps({**_incomplete_grype_document(), "matches": [None]}),
            "scanner returned malformed match data",
        ),
        (
            json.dumps(
                {"matches": [], "assessment": {"status": "incomplete", "unassessablePackages": []}}
            ),
            "scanner did not return an actionable incomplete assessment",
        ),
        (
            json.dumps(
                {
                    "matches": [],
                    "assessment": {
                        "status": "incomplete",
                        "unassessablePackages": [
                            {"package": {}, "matcher": "python", "reasonCode": "matcher-panic"}
                        ],
                    },
                }
            ),
            "scanner did not return an actionable incomplete assessment",
        ),
        (
            json.dumps(
                {
                    "matches": [],
                    "assessment": {
                        "status": "incomplete",
                        "unassessablePackages": [
                            {"package": {"name": "broken"}, "reasonCode": "matcher-panic"}
                        ],
                    },
                }
            ),
            "scanner did not return an actionable incomplete assessment",
        ),
        (
            json.dumps(
                {
                    "matches": [],
                    "assessment": {
                        "status": "incomplete",
                        "unassessablePackages": [
                            {"package": {"name": "broken"}, "matcher": "python"}
                        ],
                    },
                }
            ),
            "scanner did not return an actionable incomplete assessment",
        ),
    ],
    ids=[
        "empty-output",
        "malformed-json",
        "missing-assessment",
        "complete-assessment",
        "invalid-matches-shape",
        "invalid-match-entry",
        "empty-unassessable-list",
        "missing-package-identity",
        "missing-matcher",
        "missing-reason-code",
    ],
)
def test_exit_one_without_actionable_incomplete_assessment_is_rejected(
    monkeypatch, tmp_path, stdout, expected_message
):
    scanner = _install_process_scanner(monkeypatch, 1, stdout, "matcher failure")
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    with pytest.raises(ScanEngineUnavailable, match=expected_message):
        scanner.scan_sbom(sbom)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("identity", ""),
        ("identity", " \t\n"),
        ("matcher", ""),
        ("matcher", " \t"),
        ("reason", ""),
        ("reason", "\n "),
    ],
)
def test_exit_one_rejects_blank_or_whitespace_assessment_fields(
    monkeypatch, tmp_path, field, value
):
    document = _incomplete_grype_document()
    package = document["assessment"]["unassessablePackages"][0]
    if field == "identity":
        package["package"]["name"] = value
        package["package"]["purl"] = value
    elif field == "matcher":
        package["matcher"] = value
    else:
        package["reasonCode"] = value
    scanner = _install_process_scanner(monkeypatch, 1, json.dumps(document))

    with pytest.raises(
        ScanEngineUnavailable,
        match="scanner did not return an actionable incomplete assessment",
    ):
        scanner.scan_sbom(tmp_path / "sbom.json")


def test_exit_one_reports_each_unassessable_package(monkeypatch, tmp_path):
    document = _incomplete_grype_document()
    document["assessment"]["unassessablePackages"].append(
        {
            "package": {"name": "another-package", "version": "3.0"},
            "matcher": "go-module-matcher",
            "reasonCode": "version-comparison-error",
        }
    )
    scanner = _install_process_scanner(monkeypatch, 1, json.dumps(document))

    _, coverage = scanner.scan_sbom(tmp_path / "sbom.json")

    assert coverage.status == "partial"
    assert "pkg:pypi/broken-package@2.0 (python: version-comparison-error)" in coverage.detail
    assert "another-package@3.0 (go-module-matcher: version-comparison-error)" in coverage.detail


def test_exit_one_uses_name_and_version_when_package_has_no_purl(monkeypatch, tmp_path):
    document = _incomplete_grype_document()
    del document["assessment"]["unassessablePackages"][0]["package"]["purl"]
    scanner = _install_process_scanner(monkeypatch, 1, json.dumps(document))

    _, coverage = scanner.scan_sbom(tmp_path / "sbom.json")

    assert coverage.status == "partial"
    assert "broken-package@2.0 (python: version-comparison-error)" in coverage.detail


@pytest.mark.parametrize(
    ("stderr", "expected_message"),
    [("database startup detail\n", "database startup detail"), (" \t\n", "Grype scan failed")],
)
def test_exit_one_whitespace_stdout_preserves_stderr_or_uses_generic_error(
    monkeypatch, tmp_path, stderr, expected_message
):
    scanner = _install_process_scanner(monkeypatch, 1, " \t\n", stderr)

    with pytest.raises(ScanEngineUnavailable, match=expected_message):
        scanner.scan_sbom(tmp_path / "sbom.json")


def test_exit_zero_grype_report_with_assessment_is_rejected(monkeypatch, tmp_path):
    scanner = _install_process_scanner(monkeypatch, 0, json.dumps(_incomplete_grype_document()))
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    with pytest.raises(
        ScanEngineUnavailable,
        match="scanner returned an assessment with a successful exit",
    ):
        scanner.scan_sbom(sbom)


def test_exit_zero_null_assessment_is_absent(monkeypatch, tmp_path):
    scanner = _install_process_scanner(
        monkeypatch, 0, json.dumps({"matches": [], "assessment": None})
    )
    findings, coverage = scanner.scan_sbom(tmp_path / "sbom.json")

    assert findings == []
    assert coverage.status == "present"


def test_exit_one_incomplete_with_no_findings_still_reports_partial(monkeypatch, tmp_path):
    document = _incomplete_grype_document()
    document["matches"] = []
    scanner = _install_process_scanner(monkeypatch, 1, json.dumps(document))

    findings, coverage = scanner.scan_sbom(tmp_path / "sbom.json")

    assert findings == []
    assert coverage.status == "partial"
    assert "broken-package" in coverage.detail


def test_exit_101_grype_db_rejection_remains_a_failure(monkeypatch, tmp_path):
    scanner = _install_process_scanner(monkeypatch, 101, "{}", "database rejected")
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    with pytest.raises(ScanEngineUnavailable, match="database rejected"):
        scanner.scan_sbom(sbom)


def test_exit_two_grype_failure_preserves_stderr(monkeypatch, tmp_path):
    scanner = _install_process_scanner(monkeypatch, 2, "{}", "database rejected")

    with pytest.raises(ScanEngineUnavailable, match="database rejected"):
        scanner.scan_sbom(tmp_path / "sbom.json")


def test_nested_malformed_grype_match_is_reported_without_traceback(monkeypatch, tmp_path):
    scanner = _install_process_scanner(
        monkeypatch,
        0,
        json.dumps({"matches": [{"vulnerability": ["invalid"], "artifact": {}}]}),
    )

    with pytest.raises(ScanEngineUnavailable, match="scanner returned malformed match data"):
        scanner.scan_sbom(tmp_path / "sbom.json")


def test_sbom_output_noop_when_sbom_supplied(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [])
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    out_sbom = tmp_path / "artifact_sbom.json"
    res = _run_check(["--sbom", str(sbom), "--sbom-output", str(out_sbom)])
    assert res.exit_code == 0
    assert not out_sbom.exists()
    assert "--sbom-output ignored" in res.stderr


def test_grype_failure_falls_back_to_osv(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.setattr(check_module, "get_embedded_syft_version", lambda: None)

    class FailingScanner:
        def __init__(self, timeout=300):
            self.timeout = timeout

        def is_available(self):
            return True

        def scan_sbom(self, sbom_path):
            msg = "local database unavailable"
            raise ScanEngineUnavailable(msg)

    class FakeOSVClient:
        def query_components(self, components):
            return [], _Cov("osv.dev", "present")

    monkeypatch.setattr(check_module, "GrypeLocalScanner", FailingScanner)
    monkeypatch.setattr(check_module, "OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        check_module,
        "fetch_kev_catalog",
        lambda: (set(), _Cov("cisa-kev", "present", as_of="2026-06-10")),
    )
    monkeypatch.setattr(
        check_module,
        "fetch_epss_scores",
        lambda cves: ({}, _Cov("first-epss", "present", as_of="2026-06-10")),
    )

    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    res = _run_check(["--sbom", str(sbom)])

    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["provenance"]["engine"] == "osv-online"
    assert payload["provenance"]["osv.dev"]["status"] == "present"
    assert payload["provenance"]["grype-db"]["status"] == "unavailable"
    assert any(
        source["source"] == "grype-db" and source["status"] == "unavailable"
        for source in payload["coverage"]
    )
    assert any(
        source["source"] == "osv.dev" and source["status"] == "present"
        for source in payload["coverage"]
    )
    # The switch to the network fallback is announced on stderr with the reason.
    assert "Warning: local matcher failed (local database unavailable)" in res.stderr
    assert "attempting an OSV.dev fallback" in res.stderr
    assert "may use the network and results may differ" in res.stderr


@pytest.mark.parametrize(
    ("strict", "fail_on", "expected_exit_code"),
    [(False, None, 0), (True, None, 15), (False, "critical", 10), (True, "critical", 15)],
)
def test_grype_partial_report_keeps_findings_without_osv_fallback(
    monkeypatch, tmp_path, strict, fail_on, expected_exit_code
):
    from datetime import UTC, datetime

    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.setattr(check_module, "get_embedded_syft_version", lambda: None)
    finding = _critical_finding("CVE-2025-9999")
    osv_calls = []
    today = datetime.now(UTC).date().isoformat()

    class PartialScanner:
        def __init__(self, timeout=300):
            self.timeout = timeout

        def is_available(self):
            return True

        def scan_sbom(self, sbom_path):
            return [finding], _Cov(
                "grype-db",
                "partial",
                detail=(
                    "Incomplete vulnerability assessment: broken-package@2.0 "
                    "(python: version-comparison-error)"
                ),
            )

    class ShouldNotRunOSV:
        def query_components(self, components):
            osv_calls.append(components)
            message = "valid incomplete Grype output must not use OSV fallback"
            raise AssertionError(message)

    monkeypatch.setattr(check_module, "GrypeLocalScanner", PartialScanner)
    monkeypatch.setattr(check_module, "OSVClient", ShouldNotRunOSV)
    monkeypatch.setattr(
        check_module,
        "fetch_kev_catalog",
        lambda: (set(), _Cov("cisa-kev", "present", as_of=today)),
    )
    monkeypatch.setattr(
        check_module,
        "fetch_epss_scores",
        lambda cves: ({}, _Cov("first-epss", "present", as_of=today)),
    )

    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    args = ["--sbom", str(sbom)]
    if fail_on:
        args.extend(["--fail-on", fail_on])
    if strict:
        args.insert(0, "--strict")
    result = _run_check(args)

    assert result.exit_code == expected_exit_code, result.output
    assert osv_calls == []
    warning = (
        "Warning: the vulnerability assessment is incomplete; "
        "valid findings are retained."
    )
    assert result.stderr.count(warning) == 1
    assert "broken-package" not in result.stderr
    report = json.loads(result.stdout)
    assert report["findings"][0]["id"] == "CVE-2025-9999"
    assert report["coverage"][0]["source"] == "grype-db"
    assert report["coverage"][0]["status"] == "partial"
    assert all(source["status"] == "present" for source in report["coverage"][1:])
    if strict:
        assert report["provenance"]["strict_failure"] == "incomplete vulnerability assessment"
    else:
        assert "strict_failure" not in report["provenance"]
    assert "version-comparison-error" in report["coverage"][0]["detail"]
    dimension = next(
        item
        for item in report["cra_readiness_signal"]["dimensions"]
        if item["title"] == "Known vulnerability snapshot"
    )
    assert dimension["result"] == "Unknown - incomplete vulnerability assessment"


def test_absent_engine_is_announced_but_not_reported_as_a_failure(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.setattr(check_module, "get_embedded_syft_version", lambda: None)

    class NoGrype:
        def __init__(self, timeout=300):
            self.timeout = timeout

        def is_available(self):
            return False

        def unavailable_reason(self):
            return "the CRA Evidence engine is not installed"

    class FakeOSVClient:
        def query_components(self, components):
            return [], _Cov("osv.dev", "present")

    monkeypatch.setattr(check_module, "GrypeLocalScanner", NoGrype)
    monkeypatch.setattr(check_module, "OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        check_module,
        "fetch_kev_catalog",
        lambda: (set(), _Cov("cisa-kev", "present", as_of="2026-06-10")),
    )
    monkeypatch.setattr(
        check_module,
        "fetch_epss_scores",
        lambda cves: ({}, _Cov("first-epss", "present", as_of="2026-06-10")),
    )

    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    res = _run_check(["--sbom", str(sbom)])

    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["provenance"]["engine"] == "osv-online"
    # The downgrade is announced with its reason...
    assert "Warning: local matcher unavailable" in res.stderr
    assert "the CRA Evidence engine is not installed" in res.stderr
    # ...but a never-installed engine is not reported as a failure.
    assert "Local matcher failed" not in res.stderr


def test_syft_provenance_comes_from_verified_engine(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [])
    monkeypatch.setattr(check_module, "get_embedded_syft_version", lambda: "1.50.0")
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)

    result = _run_check(["--sbom", str(sbom)])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["provenance"]["syft_version"] == "1.50.0"


def test_annotations_github_emits_workflow_commands(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    res = _run_check(["--sbom", str(sbom), "--annotations", "github"])
    assert res.exit_code == 0
    assert "::error" in res.output
    assert "title=CVE-2025-9999" in res.output


def test_annotations_gitlab_writes_report(monkeypatch, tmp_path):
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    runner = CliRunner()
    with runner.isolated_filesystem() as cwd:
        sbom = Path(cwd) / "sbom.json"
        _write_sbom(sbom)
        res = runner.invoke(
            cli,
            [
                "--output",
                "json",
                "check",
                "--sbom",
                str(sbom),
                "--annotations",
                "gitlab",
            ],
        )
        assert res.exit_code == 0, res.output
        report = Path(cwd) / "gl-code-quality-report.json"
        assert report.exists()
        entries = json.loads(report.read_text())
        assert entries[0]["severity"] == "blocker"  # critical -> blocker


def test_vex_product_scope_is_precise(tmp_path):
    """A product-scoped VEX statement must not match a different package by prefix."""
    from cra_evidence_cli.local import vex as vex_mod

    def _doc(product):
        path = tmp_path / "v.json"
        path.write_text(
            json.dumps(
                {
                    "@context": "openvex",
                    "statements": [
                        {
                            "vulnerability": {"name": "CVE-1"},
                            "status": "not_affected",
                            "justification": "x",
                            "products": [{"@id": product}],
                        }
                    ],
                }
            )
        )
        return vex_mod.load_vex(path)

    def _suppressed(product, purl):
        f = Finding(id="CVE-1", package="p", version="1", severity="high", purl=purl)
        return len(vex_mod.apply_vex([f], _doc(product))[1]) == 1

    assert _suppressed("pkg:pypi/acme", "pkg:pypi/acme-evil@1") is False
    assert _suppressed("pkg:pypi/acme", "pkg:pypi/acme@1.0.0") is True  # versionless -> any version
    assert _suppressed("pkg:pypi/acme@1.0.0", "pkg:pypi/acme@2.0.0") is False  # version-specific
    assert _suppressed("pkg:pypi/acme@1.0.0", "pkg:pypi/acme@1.0.0") is True


def test_annotation_failure_does_not_mask_gate(monkeypatch, tmp_path):
    """A failing annotation write must not change the exit code or hide the gate."""
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    res = _run_check(
        [
            "--sbom",
            str(sbom),
            "--fail-on",
            "critical",
            "--annotations",
            "gitlab",
            "--annotations-file",
            str(tmp_path / "missing_dir" / "r.json"),
        ]
    )
    assert res.exit_code == 10  # the gate wins, not the IO error (exit 1)
    assert "failed to emit gitlab annotations" in res.stderr


# --- engine rejection must never downgrade to OSV.dev silently -------------
#
# Each scenario drives the REAL engine.inspect_engine so the warning text cannot
# drift from the real rejection reason, then drives the REAL GrypeLocalScanner
# so check.py's fallback branch is exercised, not a stub of it.


def _rejection_reason(monkeypatch, which_result, run_result):
    """Return the reason engine.inspect_engine actually produces."""
    from cra_evidence_cli import engine as engine_module

    monkeypatch.setattr(engine_module.shutil, "which", lambda _: which_result)
    if run_result is not None:
        monkeypatch.setattr(engine_module.subprocess, "run", run_result)
    inspection = engine_module.inspect_engine()
    assert inspection.identity is None, "scenario must be rejected"
    return inspection.reason


def _stock_grype_run(*args, **kwargs):
    from types import SimpleNamespace

    return SimpleNamespace(
        returncode=0,
        stdout=json.dumps({"application": "grype", "version": "0.116.1"}),
        stderr="",
    )


def _old_fork_run(*args, **kwargs):
    from types import SimpleNamespace

    command = args[0]
    if command[1:] == ["version", "--output", "json"]:
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {
                    "application": "grype",
                    "version": "craevidence-v0.116.1-p1",
                    "syftVersion": "v1.50.0",
                }
            ),
            stderr="",
        )
    return SimpleNamespace(returncode=0, stdout="Usage:\n  grype [IMAGE] [flags]\n", stderr="")


@pytest.mark.parametrize(
    ("scenario", "which_result", "run_result", "expected_reason"),
    [
        ("missing engine", None, None, "the CRA Evidence engine is not installed"),
        (
            "stock grype",
            "/usr/local/bin/grype",
            _stock_grype_run,
            "stock or unstamped Grype is not a supported engine",
        ),
        (
            "old fork without sbom",
            "/usr/local/bin/grype",
            _old_fork_run,
            (
                "the installed CRA Evidence engine does not support the required "
                "SBOM generation options"
            ),
        ),
    ],
)
def test_rejected_engine_warns_before_osv_fallback(
    monkeypatch, tmp_path, scenario, which_result, run_result, expected_reason
):
    from cra_evidence_cli import engine as engine_module
    from cra_evidence_cli.local import scanner as scanner_module

    reason = _rejection_reason(monkeypatch, which_result, run_result)
    assert reason == expected_reason, scenario

    # check.py builds a real GrypeLocalScanner; give it the real inspection.
    monkeypatch.setattr(
        scanner_module,
        "inspect_engine",
        lambda path=None: engine_module.EngineInspection(None, reason),
    )

    class FakeOSVClient:
        def query_components(self, components):
            return [], _Cov("osv.dev", "present")

    monkeypatch.setattr(check_module, "OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        check_module,
        "fetch_kev_catalog",
        lambda: (set(), _Cov("cisa-kev", "present", as_of="2026-06-10")),
    )
    monkeypatch.setattr(
        check_module,
        "fetch_epss_scores",
        lambda cves: ({}, _Cov("first-epss", "present", as_of="2026-06-10")),
    )

    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    res = _run_check(["--sbom", str(sbom)])

    assert res.exit_code == 0, res.output
    # The downgrade is announced, and it names the real reason.
    assert "Warning: local matcher unavailable" in res.stderr, scenario
    assert reason in res.stderr, scenario
    assert "attempting an OSV.dev fallback" in res.stderr, scenario
    assert "may use the network and results may differ" in res.stderr, scenario
    # And OSV.dev really is what produced the result.
    payload = json.loads(res.stdout)
    assert payload["provenance"]["engine"] == "osv-online", scenario
    assert payload["provenance"]["osv.dev"]["status"] == "present", scenario


# Identifier field presence gives context that a zero-finding result alone lacks.


def _write_mixed_purl_sbom(path: Path) -> None:
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {"type": "library", "name": "internal-lib", "version": "1.0"},
                    {
                        "type": "library",
                        "name": "jinja2",
                        "version": "3.1.3",
                        "purl": "pkg:pypi/jinja2@3.1.3",
                    },
                ],
            }
        )
    )


def _write_fully_identified_sbom(path: Path) -> None:
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "type": "library",
                        "name": "jinja2",
                        "version": "3.1.3",
                        "purl": "pkg:pypi/jinja2@3.1.3",
                    },
                    {
                        "type": "library",
                        "name": "click",
                        "version": "8.1.7",
                        "purl": "pkg:pypi/click@8.1.7",
                    },
                ],
            }
        )
    )


def test_identifier_coverage_computed_from_components() -> None:
    """The pure measurement is field presence, independent of which engine ran."""
    mixed = identifier_coverage(
        [
            Component(name="internal-lib", version="1.0", purl=None),
            Component(name="jinja2", version="3.1.3", purl="pkg:pypi/jinja2@3.1.3"),
        ]
    )
    assert mixed == {
        "total_components": 2,
        "components_with_identifier_field": 1,
        "all_components_have_identifier_field": False,
        "note": mixed["note"],
    }
    assert "does not mean those components are clean" in mixed["note"]

    complete = identifier_coverage(
        [Component(name="jinja2", version="3.1.3", purl="pkg:pypi/jinja2@3.1.3")]
    )
    assert complete["all_components_have_identifier_field"] is True
    assert complete["components_with_identifier_field"] == complete["total_components"] == 1
    assert "does not mean the components are safe" in complete["note"]

    assert identifier_coverage([]) is None


def test_identifier_coverage_counts_a_declared_cpe_without_a_purl() -> None:
    """A component can carry a CPE with no PURL; its identifier field is present.

    The field-presence metric counts either field without claiming the CPE is
    usable for matching.
    """
    coverage = identifier_coverage(
        [
            Component(name="no-identifier", version="1.0", purl=None, cpe=None),
            Component(
                name="legacy-cpe-only",
                version="2.0",
                purl=None,
                cpe="cpe:2.3:a:vendor:legacy-cpe-only:2.0:*:*:*:*:*:*:*",
            ),
        ]
    )
    assert coverage["total_components"] == 2
    assert coverage["components_with_identifier_field"] == 1
    assert coverage["all_components_have_identifier_field"] is False


def test_identifier_coverage_counts_generic_purl_as_presence_not_matchability() -> None:
    coverage = identifier_coverage(
        [
            Component(
                name="firmware.bin",
                version="1.0",
                purl="pkg:generic/example/firmware.bin@1.0",
            )
        ]
    )

    assert coverage["components_with_identifier_field"] == 1
    assert coverage["all_components_have_identifier_field"] is True
    assert "does not validate PURL types" in coverage["note"]
    assert "does not establish that the selected scanner could use every value" in coverage["note"]


def test_identifier_field_presence_requires_strings_and_counts_each_component_once() -> None:
    coverage = identifier_coverage(
        [
            Component(name="whitespace", purl="  ", cpe="\t"),
            Component(name="non-string", purl=123, cpe=False),
            Component(
                name="both-fields",
                purl="pkg:npm/both-fields@1.0.0",
                cpe="cpe:2.3:a:example:both-fields:1.0.0:*:*:*:*:*:*:*",
            ),
        ]
    )

    assert coverage["total_components"] == 3
    assert coverage["components_with_identifier_field"] == 1
    assert coverage["all_components_have_identifier_field"] is False
    assert "non-blank PURL or CPE string" in coverage["note"]


def test_check_zero_findings_reports_identifier_coverage_for_mixed_sbom(monkeypatch, tmp_path):
    """A zero-finding result on a partly-unidentified SBOM must say so, not just '0'."""
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [])
    sbom = tmp_path / "sbom.json"
    _write_mixed_purl_sbom(sbom)

    result = _run_check(["--sbom", str(sbom)])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["summary"]["total"] == 0
    coverage = payload["identifier_coverage"]
    assert coverage["total_components"] == 2
    assert coverage["components_with_identifier_field"] == 1
    assert coverage["all_components_have_identifier_field"] is False
    assert "does not mean those components are clean" in coverage["note"]


def test_check_incomplete_coverage_note_bounds_the_grype_generation_claim(monkeypatch, tmp_path):
    """The rendered note must not claim Grype always generates a CPE candidate.

    The engine has explicit no-generation paths (for example a model package,
    or a component with no candidate product to build a CPE from), so the
    note a customer reads has to say "may generate", not "generates".
    """
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [])
    sbom = tmp_path / "sbom.json"
    _write_mixed_purl_sbom(sbom)

    result = _run_check(["--sbom", str(sbom)])

    assert result.exit_code == 0, result.output
    note = json.loads(result.stdout)["identifier_coverage"]["note"]
    assert "may generate CPE candidates" in note
    assert "path generates CPE candidates" not in note


def test_check_zero_findings_full_field_presence_never_claims_a_pass(monkeypatch, tmp_path):
    """Full identifier field presence on a zero-finding run must not read as clean."""
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [])
    sbom = tmp_path / "sbom.json"
    _write_fully_identified_sbom(sbom)

    result = _run_check(["--sbom", str(sbom)])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["summary"]["total"] == 0
    coverage = payload["identifier_coverage"]
    assert coverage["total_components"] == 2
    assert coverage["components_with_identifier_field"] == 2
    assert coverage["all_components_have_identifier_field"] is True
    assert "does not mean the components are safe" in coverage["note"]
    assert "(clean)" not in result.stdout


def test_check_gate_exit_code_unaffected_by_identifier_coverage(monkeypatch, tmp_path):
    """Adding identifier-coverage reporting must not change gate evaluation or exit codes."""
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    sbom = tmp_path / "sbom.json"
    _write_mixed_purl_sbom(sbom)

    passing = _run_check(["--sbom", str(sbom)])
    assert passing.exit_code == 0, passing.output

    failing = _run_check(["--sbom", str(sbom), "--fail-on", "critical"])
    assert failing.exit_code == 10, failing.output
    payload = json.loads(failing.stdout)
    # The gate outcome is unchanged; coverage is additive reporting only.
    assert payload["identifier_coverage"]["all_components_have_identifier_field"] is False


@pytest.mark.parametrize(
    ("extra", "expected_exit", "score_calls", "source_status"),
    [
        ([], 0, 0, "present"),
        (["--fail-on", "critical"], 10, 0, "present"),
        (["--strict"], 0, 0, "present"),
        (["--strict"], 15, 0, "unavailable"),
        (["--deny-license", "MIT"], 16, 0, "present"),
        (["--sbom-quality"], 0, 2, "present"),
        (["--fail-on-score", "60"], 14, 2, "present"),
    ],
)
@pytest.mark.parametrize("graph_state", ["reported", "uninterpretable"])
def test_sbom_observations_preserve_existing_reports_and_gates(
    monkeypatch, tmp_path, extra, expected_exit, score_calls, source_status, graph_state
):
    """Catches new scoring, strictness, finding changes or discarded raw version states."""
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    _install_fake_scanner(monkeypatch, [_critical_finding()])
    # Source freshness has separate tests; fixed fixture dates must not decide these gates.
    monkeypatch.setattr(check_module, "mark_stale_sources", lambda coverage: None)
    monkeypatch.setattr(
        check_module, "fetch_kev_catalog",
        lambda: (set(), CoverageSource("cisa-kev", source_status)),
    )
    calls = []

    def score(path):
        calls.append(path)
        return SimpleNamespace(score_out_of_100=42.0, num_components=1, worst_features=[])

    monkeypatch.setattr(check_module, "run_sbomqs", score)
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps({
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [{"SPDXID": "SPDXRef-A", "name": "acme", "licenseDeclared": "MIT"}],
        "relationships": [{
            "spdxElementId": "SPDXRef-A",
            "relatedSpdxElement": "SPDXRef-B" if graph_state == "reported" else None,
        }],
    }))
    reported = _run_check(["--sbom", str(sbom), *extra])
    monkeypatch.setattr(check_module, "read_sbom_observations", lambda raw, components: None)
    monkeypatch.setattr(check_module, "read_sbom_graph_observations", lambda raw: None)
    unchanged = _run_check(["--sbom", str(sbom), *extra])

    assert reported.exit_code == unchanged.exit_code == expected_exit
    first, second = json.loads(reported.stdout), json.loads(unchanged.stdout)
    observations = first.pop("sbom_observations")
    assert second.pop("sbom_observations") is None
    graph = first.pop("sbom_graph_observations")
    assert second.pop("sbom_graph_observations") is None
    assert graph["status"] == graph_state
    if graph_state == "reported":
        assert graph["unresolved_local_relationship_endpoints"] == {
            "count": 1, "locations": ["/relationships/0/relatedSpdxElement"], "omitted": 0
        }
    else:
        assert graph["unresolved_local_relationship_endpoints"] is None
        assert graph["limitation"] == {
            "code": "null", "location": "/relationships/0/relatedSpdxElement"
        }
    assert first == second
    assert observations["version_fields"]["absent"] == {
        "count": 1, "locations": ["/packages/0/versionInfo"], "omitted": 0
    }
    assert observations["identifier_fields"]["without_nonblank_identifier"]["count"] == 1
    assert reported.stderr == unchanged.stderr
    assert len(calls) == score_calls


def test_physical_only_sbom_avoids_scanner_and_all_external_enrichment(monkeypatch, tmp_path):
    """Catch physical-only entries triggering package scans or enrichment requests."""
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)

    class UnexpectedScanner:
        def __init__(self, *args, **kwargs):
            pass

        def is_available(self):
            pytest.fail("a physical-only SBOM must not start the package scanner")

    class UnexpectedOSVClient:
        def query_components(self, components):
            pytest.fail("a physical-only SBOM must not start OSV fallback")

    def unexpected_enrichment(*args, **kwargs):
        pytest.fail("no external vulnerability enrichment is needed without assessed software")

    monkeypatch.setattr(check_module, "GrypeLocalScanner", UnexpectedScanner)
    monkeypatch.setattr(check_module, "OSVClient", UnexpectedOSVClient)
    monkeypatch.setattr(check_module, "fetch_kev_catalog", unexpected_enrichment)
    monkeypatch.setattr(check_module, "fetch_epss_scores", unexpected_enrichment)
    sbom = tmp_path / "hardware-only.json"
    sbom.write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{
            "type": "device",
            "name": "controller",
            "version": "1.0",
            "purl": "pkg:generic/controller@1.0",
        }],
    }))

    result = _run_check(["--sbom", str(sbom)])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["provenance"]["engine"] == "none"
    assert payload["sources_consulted"] == []
    assert payload["components"]["items"][0]["type"] == "device"
    coverage = {item["source"]: item["status"] for item in payload["coverage"]}
    assert coverage["software-scope"] == "skipped"
    assert coverage["grype-db"] == "skipped"
    assert coverage["osv.dev"] == "skipped"
    assert coverage["cisa-kev"] == "skipped"
    assert coverage["first-epss"] == "skipped"
    dimension = next(
        item for item in payload["cra_readiness_signal"]["dimensions"]
        if item["title"] == "Known vulnerability snapshot"
    )
    assert dimension["result"].startswith("Unknown")
    assert "No vulnerability source assessed" in dimension["message"]
