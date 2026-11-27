"""Network behavior of `check` as documented in README.md.

`check` never contacts CRA Evidence, even with an API key and URL configured, and
it still requests CISA KEV and FIRST EPSS enrichment when Grype database updates
are turned off with GRYPE_DB_AUTO_UPDATE=false.
"""

import hashlib
import json
import os

import httpx
import pytest
from click.testing import CliRunner

from cra_evidence_cli import client as client_module
from cra_evidence_cli.cli import cli
from cra_evidence_cli.commands import check as check_module
from cra_evidence_cli.local.models import CoverageSource, Finding

CRA_EVIDENCE_URL = "https://cra-evidence.example.test"
_NETWORK_DISABLED = "network disabled in this test"


class _FakeScanner:
    def __init__(self, *args, **kwargs):
        pass

    def is_available(self):
        return True

    def scan_sbom(self, sbom_path):
        finding = Finding(
            id="CVE-2025-9999",
            package="acme",
            version="1.0.0",
            severity="high",
            purl="pkg:pypi/acme@1.0.0",
        )
        return [finding], CoverageSource("grype-db", "present", as_of="2026-06-10")


def _write_sbom(path):
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "type": "library",
                        "name": "acme",
                        "version": "1.0.0",
                        "purl": "pkg:pypi/acme@1.0.0",
                    }
                ],
            }
        )
    )


def _record_network(monkeypatch):
    requests = []
    clients = []

    def record_send(self, request, *args, **kwargs):
        requests.append(str(request.url))
        raise httpx.ConnectError(_NETWORK_DISABLED, request=request)

    async def record_async_send(self, request, *args, **kwargs):
        requests.append(str(request.url))
        raise httpx.ConnectError(_NETWORK_DISABLED, request=request)

    original_init = client_module.CRAEvidenceClient.__init__

    def record_client(self, *args, **kwargs):
        clients.append((args, kwargs))
        original_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.Client, "send", record_send)
    monkeypatch.setattr(httpx.AsyncClient, "send", record_async_send)
    monkeypatch.setattr(client_module.CRAEvidenceClient, "__init__", record_client)
    return requests, clients


def _install_scanner_and_enrichment(monkeypatch):
    calls = {"kev": 0, "epss": 0}

    def fake_kev():
        calls["kev"] += 1
        return set(), CoverageSource("cisa-kev", "present", as_of="2026-06-10")

    def fake_epss(cves):
        calls["epss"] += 1
        return {}, CoverageSource("first-epss", "present", as_of="2026-06-10")

    monkeypatch.setattr(check_module, "GrypeLocalScanner", _FakeScanner)
    monkeypatch.setattr(check_module, "get_embedded_syft_version", lambda: None)
    monkeypatch.setattr(check_module, "fetch_kev_catalog", fake_kev)
    monkeypatch.setattr(check_module, "fetch_epss_scores", fake_epss)
    return calls


def _run_check(tmp_path):
    sbom = tmp_path / "sbom.json"
    _write_sbom(sbom)
    return CliRunner().invoke(cli, ["--output", "json", "check", "--sbom", str(sbom)])


def test_check_never_contacts_cra_evidence(monkeypatch, tmp_path):
    """Fails if `check` builds an API client or sends any request to the configured service."""
    monkeypatch.setenv("CRA_EVIDENCE_API_KEY", "cra_test_key")
    monkeypatch.setenv("CRA_EVIDENCE_URL", CRA_EVIDENCE_URL)
    _install_scanner_and_enrichment(monkeypatch)
    requests, clients = _record_network(monkeypatch)

    result = _run_check(tmp_path)

    assert json.loads(result.output)["schema_version"] == "craevidence.local_check.v1"
    assert clients == []
    assert not [url for url in requests if url.startswith(CRA_EVIDENCE_URL)]


def test_check_requests_kev_and_epss_with_grype_updates_off(monkeypatch, tmp_path):
    """Fails if turning off Grype database updates also skips KEV or EPSS enrichment."""
    monkeypatch.delenv("CRA_EVIDENCE_API_KEY", raising=False)
    monkeypatch.setenv("GRYPE_DB_AUTO_UPDATE", "false")
    calls = _install_scanner_and_enrichment(monkeypatch)
    _record_network(monkeypatch)

    result = _run_check(tmp_path)

    assert json.loads(result.output)["schema_version"] == "craevidence.local_check.v1"
    assert calls == {"kev": 1, "epss": 1}

def test_receipt_uses_same_bytes_as_parser_matcher_and_vex(monkeypatch, tmp_path):
    _install_scanner_and_enrichment(monkeypatch)
    sbom = tmp_path / "supplier.json"
    _write_sbom(sbom)
    original = sbom.read_bytes()
    vex = tmp_path / "status.json"
    vex_bytes = b'{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}'
    vex.write_bytes(vex_bytes)
    consumed = []

    def scan(self, snapshot):
        sbom.write_bytes(b'{"components":[]}')
        vex.write_text("invalid replacement")
        consumed.append(snapshot)
        assert snapshot.read_bytes() == original
        return [], CoverageSource("grype-db", "present")

    monkeypatch.setattr(_FakeScanner, "scan_sbom", scan)
    run = CliRunner().invoke(
        cli, ["--output", "json", "check", "--sbom", str(sbom), "--vex", str(vex)]
    )
    assert run.exit_code == 0, run.output
    report = json.loads(run.stdout)
    receipt = report["provenance"]
    assert report["components"]["count"] == 1
    assert receipt["sbom_path"] == str(sbom)
    assert report["target"]["value"] == str(sbom)
    assert receipt["sbom_sha256"] == hashlib.sha256(original).hexdigest()
    assert receipt["vex_sha256"] == hashlib.sha256(vex_bytes).hexdigest()
    assert receipt["sbom_format"] == "CycloneDX"
    assert receipt["sbom_spec_version"] == "1.5"
    assert len(consumed) == 1
    assert consumed[0] != sbom
    assert not consumed[0].exists()


@pytest.mark.parametrize("input_kind", ["sbom", "vex", "baseline", "policy"])
@pytest.mark.parametrize(
    "output_kind",
    [
        "report",
        "json",
        "sarif",
        "markdown",
        "gitlab",
        "gitlab-default",
        "github-summary",
    ],
)
def test_check_rejects_report_path_aliasing_any_input(
    monkeypatch, tmp_path, input_kind, output_kind
):
    """Catches a report or annotation write replacing SBOM, VEX, baseline, or policy input."""
    monkeypatch.chdir(tmp_path)
    sbom = tmp_path / "source-sbom.json"
    _write_sbom(sbom)
    output = (
        tmp_path / "gl-code-quality-report.json"
        if output_kind == "gitlab-default"
        else tmp_path / "shared-input.json"
    )
    if input_kind == "sbom":
        _write_sbom(output)
        sbom = output
    elif input_kind == "vex":
        output.write_text(
            '{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}'
        )
    elif input_kind == "baseline":
        output.write_text("{}")
    else:
        output.write_text("fail_on: high\n")

    input_options = {
        "vex": ["--vex", str(output)],
        "baseline": ["--baseline", str(output)],
        "policy": ["--policy-file", str(output)],
    }.get(input_kind, [])
    output_options = {
        "report": ["--output-file", str(output)],
        "json": ["--json-output", str(output)],
        "sarif": ["--sarif-output", str(output)],
        "markdown": ["--markdown-output", str(output)],
        "gitlab": ["--annotations", "gitlab", "--annotations-file", str(output)],
        "gitlab-default": ["--annotations", "gitlab"],
        "github-summary": ["--annotations", "github"],
    }[output_kind]
    environment = (
        {"GITHUB_STEP_SUMMARY": str(output)}
        if output_kind == "github-summary"
        else None
    )
    before = output.read_bytes()

    class ForbiddenScanner:
        def __init__(self, *args, **kwargs):
            msg = "input/output collision must be rejected before scanning"
            raise AssertionError(msg)

    monkeypatch.setattr(check_module, "GrypeLocalScanner", ForbiddenScanner)
    result = CliRunner().invoke(
        cli,
        ["--output", "json", "check", "--sbom", str(sbom), *input_options, *output_options],
        env=environment,
    )

    assert result.exit_code == 2, result.output
    assert "output must not overwrite" in result.output
    assert output.read_bytes() == before


@pytest.mark.parametrize("alias_kind", ["symlink", "hardlink"])
def test_check_rejects_output_alias_of_sbom(monkeypatch, tmp_path, alias_kind):
    """Catches output writes through filesystem aliases that spelling checks miss."""
    sbom = tmp_path / "source-sbom.json"
    _write_sbom(sbom)
    alias = tmp_path / "report.json"
    try:
        if alias_kind == "symlink":
            alias.symlink_to(sbom)
        else:
            os.link(sbom, alias)
    except OSError as exc:
        pytest.skip(f"filesystem does not support {alias_kind}: {exc}")
    before = sbom.read_bytes()

    class ForbiddenScanner:
        def __init__(self, *args, **kwargs):
            msg = "input/output alias must be rejected before scanning"
            raise AssertionError(msg)

    monkeypatch.setattr(check_module, "GrypeLocalScanner", ForbiddenScanner)
    result = CliRunner().invoke(
        cli,
        ["--output", "json", "check", "--sbom", str(sbom), "--json-output", str(alias)],
    )

    assert result.exit_code == 2, result.output
    assert "output must not overwrite the SBOM input" in result.output
    assert sbom.read_bytes() == before


@pytest.mark.parametrize("alias_kind", ["symlink", "hardlink"])
def test_output_validation_allows_aliases_between_inputs(tmp_path, alias_kind):
    """Catches an overbroad guard that rejects shared inputs despite no output write."""
    from cra_evidence_cli.commands.check import _validate_output_destinations

    source = tmp_path / "source.json"
    source.write_text("{}")
    alias = tmp_path / "input-alias.json"
    if alias_kind == "symlink":
        alias.symlink_to(source)
    else:
        os.link(source, alias)
    report = tmp_path / "report.json"

    _validate_output_destinations(
        [("JSON report", report)], [("SBOM", source), ("VEX", alias)]
    )


def test_check_protects_auto_discovered_policy_from_report_output(monkeypatch, tmp_path):
    """Catches collision checks that omit the policy selected from the working directory."""
    monkeypatch.chdir(tmp_path)
    policy = tmp_path / ".cra" / "check.yaml"
    policy.parent.mkdir()
    policy.write_text("fail_on: high\n")
    before = policy.read_bytes()
    sbom = tmp_path / "source-sbom.json"
    _write_sbom(sbom)

    class ForbiddenScanner:
        def __init__(self, *args, **kwargs):
            msg = "policy/output collision must be rejected before scanning"
            raise AssertionError(msg)

    monkeypatch.setattr(check_module, "GrypeLocalScanner", ForbiddenScanner)
    result = CliRunner().invoke(
        cli,
        ["--output", "json", "check", "--sbom", str(sbom), "--json-output", str(policy)],
    )

    assert result.exit_code == 2, result.output
    assert "output must not overwrite the policy input" in result.output
    assert policy.read_bytes() == before


def test_matcher_receipt_uses_only_scan_descriptor():
    from cra_evidence_cli.local.scanner import _scan_descriptor

    status = {
        "valid": True,
        "schemaVersion": "v6.1.0",
        "built": "2026-11-18T12:00:00Z",
        "path": "/private/cache",
        "from": "https://example.test/private",
    }
    descriptor = {"name": "grype", "version": "craevidence-test", "db": {"status": status}}
    assert _scan_descriptor({"descriptor": descriptor}) == {
        "version": "craevidence-test",
        "db_schema_version": "v6.1.0",
        "db_built": "2026-11-18T12:00:00Z",
    }
    captured = "2026-11-18T10:30:00Z"
    provider = {"captured": captured, "input": "xxh64:0123456789abcdef"}
    descriptor["db"]["providers"] = {"kev": provider}
    receipt = _scan_descriptor({"descriptor": descriptor})
    assert receipt["kev_captured"] == captured
    assert receipt["kev_input"] == provider["input"]
    provider["input"] = ""
    assert "kev_captured" not in _scan_descriptor({"descriptor": descriptor})
    status["valid"] = False
    assert _scan_descriptor({"descriptor": descriptor}) == {"version": "craevidence-test"}
    assert _scan_descriptor({}) is None


def test_invalid_sbom_reports_supplied_filename(tmp_path):
    source = tmp_path / "supplier.json"
    source.write_text("{")
    run = CliRunner().invoke(cli, ["check", "--sbom", str(source)])
    assert run.exit_code != 0
    assert str(source) in run.stderr
    assert "cra-evidence-check-" not in run.stderr


def test_mixed_bom_reaches_native_matcher_unchanged(monkeypatch, tmp_path):
    """Catches reporting hardware filtered out when the native engine gets the whole BOM."""
    _install_scanner_and_enrichment(monkeypatch)
    source = tmp_path / "mixed.cdx.json"
    _write_sbom(source)
    document = json.loads(source.read_text())
    document["components"].append({"type": "device", "name": "board", "version": "1"})
    source.write_text(json.dumps(document))
    matched = []

    def scan(self, sbom):
        matched.append(sbom.read_bytes())
        return [], CoverageSource("grype-db", "present")

    monkeypatch.setattr(_FakeScanner, "scan_sbom", scan)
    result = CliRunner().invoke(cli, ["--output", "json", "check", "--sbom", str(source)])
    assert result.exit_code == 0, result.output
    assert matched == [source.read_bytes()]
    report = json.loads(result.stdout)
    assert report["components"]["count"] == 2
    messages = [row["message"] for row in report["cra_readiness_signal"]["dimensions"]]
    assert any("includes 1 context-only component" in msg for msg in messages)
