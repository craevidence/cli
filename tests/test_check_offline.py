"""Offline `check` refuses network-backed inputs and preserves missing evidence."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from cra_evidence_cli.cli import cli
from cra_evidence_cli.commands import check as check_module
from cra_evidence_cli.engine import EngineIdentity, EngineInspection
from cra_evidence_cli.exceptions import (
    CRAEvidenceError,
    KevGateExceeded,
)
from cra_evidence_cli.local.models import Component, CoverageSource, Finding, LocalCheckResult
from cra_evidence_cli.local.scanner import GrypeLocalScanner


def _sbom(path: Path) -> Path:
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
        ),
        encoding="utf-8",
    )
    return path


class _Scanner:
    def __init__(self, *args, offline=False, **kwargs):
        self.offline = offline
        self.cache_dir = None
        self.identity = SimpleNamespace(syft_version="1.50.0")

    def is_available(self):
        return True

    def scan_sbom(self, sbom_path):
        today = datetime.now(UTC).date().isoformat()
        return [], CoverageSource("grype-db", "present", as_of=today)


def _invoke(sbom_path: Path, *options: str):
    return CliRunner().invoke(
        cli,
        ["--output", "json", "check", "--offline", "--sbom", str(sbom_path), *options],
    )


def test_offline_uses_supplied_json_without_fallback_or_enrichment(monkeypatch, tmp_path):
    """Catches offline mode reaching OSV, KEV, EPSS, sbomqs, or the account API."""
    sbom_path = _sbom(tmp_path / "supplied.json")
    monkeypatch.setattr(check_module, "GrypeLocalScanner", _Scanner)
    monkeypatch.setattr(check_module, "get_embedded_syft_version", lambda **kwargs: None)

    def forbidden(*args, **kwargs):
        msg = "offline check attempted an online source"
        raise AssertionError(msg)

    monkeypatch.setattr(check_module, "fetch_kev_catalog", forbidden)
    monkeypatch.setattr(check_module, "fetch_epss_scores", forbidden)
    monkeypatch.setattr(check_module.OSVClient, "query_components", forbidden)
    monkeypatch.setattr(check_module, "run_sbomqs", forbidden)

    result = _invoke(sbom_path)

    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["target"] == {"type": "sbom", "value": str(sbom_path)}
    assert report["provenance"]["offline"] is True
    assert report["sources_consulted"] == ["grype"]
    for source_name in ("cisa-kev", "first-epss"):
        source = next(item for item in report["coverage"] if item["source"] == source_name)
        assert source["status"] == "skipped"
        assert source["reason"] == "offline"
        assert report["provenance"][source_name]["reason"] == "offline"


@pytest.mark.parametrize(
    "args",
    [
        ["--sbom-quality"],
        ["--fail-on-score", "70"],
        ["--sbom-output", "copy.json"],
    ],
)
def test_offline_rejects_quality_or_generation_options(monkeypatch, tmp_path, args):
    """Catches silently running an unverified scorer or pretending to generate a BOM."""
    sbom_path = _sbom(tmp_path / "supplied.json")
    monkeypatch.setattr(
        check_module,
        "run_local_check",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("scan must not start")),
    )

    result = _invoke(sbom_path, *args)

    assert result.exit_code == 2
    assert "--offline" in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["--offline"],
        ["--offline", "--image", "example.test/image:1"],
        ["--offline", "source-directory"],
    ],
)
def test_offline_rejects_generation_inputs_before_starting(monkeypatch, tmp_path, args):
    """Catches source or image generation running before offline input validation."""
    monkeypatch.setattr(
        check_module,
        "run_local_check",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("generation must not start")),
    )
    result = CliRunner().invoke(cli, ["--output", "json", "check", *args])
    assert result.exit_code == 2
    assert "--sbom" in result.output


def test_policy_cannot_enable_sbomqs_in_offline_mode(monkeypatch, tmp_path):
    """Catches policy defaults bypassing the offline scorer refusal."""
    sbom_path = _sbom(tmp_path / "supplied.json")
    policy = tmp_path / "check.yaml"
    policy.write_text("sbom_quality: true\n", encoding="utf-8")
    monkeypatch.setattr(
        check_module,
        "run_local_check",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("scan must not start")),
    )

    result = CliRunner().invoke(
        cli,
        [
            "--output",
            "json",
            "check",
            "--offline",
            "--sbom",
            str(sbom_path),
            "--policy-file",
            str(policy),
        ],
    )

    assert result.exit_code == 2
    assert "sbomqs" in result.output


def test_offline_engine_unavailability_does_not_fall_back_to_osv(monkeypatch, tmp_path):
    """Catches an engine-missing path silently sending package identifiers to OSV."""
    sbom_path = _sbom(tmp_path / "supplied.json")

    class MissingScanner:
        def __init__(self, *args, **kwargs):
            pass

        def is_available(self):
            return False

        def unavailable_reason(self):
            return "no supported local engine"

    monkeypatch.setattr(check_module, "GrypeLocalScanner", MissingScanner)
    monkeypatch.setattr(
        check_module.OSVClient,
        "query_components",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("OSV fallback")),
    )

    result = _invoke(sbom_path)

    assert result.exit_code == 15
    assert "Offline matching is unavailable" in result.output


@pytest.mark.parametrize(
    ("finding", "expected_exit"),
    [
        (
            Finding(
                "CVE-2025-0001",
                "acme",
                "1.0",
                "high",
                aliases={"CVE-2025-0001"},
                known_exploited=True,
                known_exploited_sources=["grype-db"],
            ),
            17,
        ),
        (Finding("CVE-2025-0001", "acme", "1.0", "high", aliases={"CVE-2025-0001"}), 30),
        (
            Finding(
                "CVE-2025-0001",
                "acme",
                "1.0",
                "high",
                aliases={"CVE-2025-0001"},
                known_exploited=False,
            ),
            30,
        ),
        (Finding("GHSA-no-cve", "acme", "1.0", "high"), 0),
    ],
)
def test_offline_kev_gate_distinguishes_hit_unknown_and_out_of_scope(finding, expected_exit):
    """Catches treating an unknown local KEV result as a qualified negative."""
    result = LocalCheckResult(
        target="fixture.json",
        target_type="sbom",
        sbom_path=Path("fixture.json"),
        components=[Component(name="acme", version="1.0")],
        findings=[finding],
        dimensions=[],
        coverage=[
            CoverageSource(
                "grype-db",
                "present",
                scan_descriptor={
                    "kev_captured": datetime.now(UTC).isoformat(),
                    "kev_input": "xxh64:0123456789abcdef",
                },
            ),
            CoverageSource("cisa-kev", "skipped", reason="offline"),
            CoverageSource("first-epss", "skipped", reason="offline"),
        ],
        provenance={"offline": True, "engine": "grype-local"},
        unassessed_packages=[],
        attributions=[],
        sources_consulted=["grype"],
    )

    if expected_exit == 17:
        with pytest.raises(KevGateExceeded) as exc_info:
            check_module._enforce_gate(result, "known-exploited", False)
        assert exc_info.value.exit_code == expected_exit
    elif expected_exit == 30:
        with pytest.raises(CRAEvidenceError) as exc_info:
            check_module._enforce_gate(result, "known-exploited", False)
        assert exc_info.value.exit_code == expected_exit
    else:
        check_module._enforce_gate(result, "known-exploited", False)


def test_strict_offline_ignores_intentional_enrichment_omissions():
    """Catches strict mode treating a deliberate offline omission as a failed fetch."""
    result = LocalCheckResult(
        target="fixture.json",
        target_type="sbom",
        sbom_path=Path("fixture.json"),
        components=[],
        findings=[],
        dimensions=[],
        coverage=[
            CoverageSource("grype-db", "present"),
            CoverageSource("cisa-kev", "skipped", reason="offline"),
            CoverageSource("first-epss", "skipped", reason="offline"),
        ],
        provenance={"offline": True},
        attributions=[],
        sources_consulted=["grype"],
    )

    check_module._enforce_gate(result, None, True)


def test_offline_engine_probes_override_ambient_config(monkeypatch, tmp_path):
    """Catches version/help probes honoring CWD, home, or GRYPE_CONFIG overrides."""
    from cra_evidence_cli import engine

    ambient_config = tmp_path / "ambient.yaml"
    ambient_config.write_text('{"check-for-app-update": true}\n', encoding="utf-8")
    monkeypatch.setenv("GRYPE_CONFIG", str(ambient_config))
    monkeypatch.setenv("GRYPE_DB_AUTO_UPDATE", "true")
    monkeypatch.setenv("GRYPE_DB_VALIDATE_AGE", "false")
    monkeypatch.setenv("GRYPE_CHECK_FOR_APP_UPDATE", "true")
    monkeypatch.setenv("GRYPE_EXTERNAL_SOURCES_ENABLE", "true")
    monkeypatch.setenv("GRYPE_ONLY_FIXED", "true")
    monkeypatch.setenv("GRYPE_IGNORE", "CVE-2099-0001")
    monkeypatch.setenv("SYFT_CHECK_FOR_APP_UPDATE", "true")
    seen = []

    def fake_run(command, **kwargs):
        env = kwargs["env"]
        assert command[1] == "-c"
        config_path = Path(command[2])
        config = json.loads(config_path.read_text(encoding="utf-8"))
        seen.append((command, env.copy(), config))
        assert "GRYPE_CONFIG" not in env
        assert "GRYPE_ONLY_FIXED" not in env
        assert "GRYPE_IGNORE" not in env
        assert "SYFT_CHECK_FOR_APP_UPDATE" not in env
        if command[3:] == ["version", "--output", "json"]:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "application": "grype",
                        "version": "craevidence-vX.Y.Z-test",
                        "syftVersion": "v1.50.0",
                    }
                ),
                stderr="",
            )
        return SimpleNamespace(
            returncode=0,
            stdout="Usage:\n  grype sbom SOURCE [flags]\n\nFlags:\n  --offline\n",
            stderr="",
        )

    monkeypatch.setattr(engine.shutil, "which", lambda _: "/opt/grype")
    monkeypatch.setattr(engine.subprocess, "run", fake_run)

    inspected = engine.inspect_engine(offline=True, cache_dir="/cache/offline")

    assert inspected.identity is not None
    assert [command[3:] for command, _, _ in seen] == [
        ["version", "--output", "json"],
        ["sbom", "--help"],
    ]
    for _, env, config in seen:
        assert env["HOME"] != str(ambient_config.parent)
        assert not any(
            key.startswith(("GRYPE_", "SYFT_")) and key != "GRYPE_DB_CACHE_DIR" for key in env
        )
        assert env["GRYPE_DB_CACHE_DIR"] == "/cache/offline"
        assert config["db"]["auto-update"] is False
        assert config["db"]["cache-dir"] == "/cache/offline"
        assert config["db"]["validate-age"] is True
        assert config["db"]["max-allowed-built-age"] == "120h"
        assert config["check-for-app-update"] is False
        assert config["external-sources"]["enable"] is False


def test_offline_scanner_uses_isolated_config_for_scan_and_db_status(monkeypatch, tmp_path):
    """Catches the actual scan or DB status probe inheriting an online Grype config."""
    sbom_path = _sbom(tmp_path / "supplied.json")
    scanner = GrypeLocalScanner(cache_dir="/cache/offline", offline=True)
    scanner._inspection = EngineInspection(
        EngineIdentity("/opt/grype", "craevidence-vX.Y.Z-test", "1.50.0"), ""
    )
    seen = []

    def fake_run(command, **kwargs):
        env = kwargs["env"]
        assert command[1] == "-c"
        config_path = Path(command[2])
        assert config_path.is_file()
        config = json.loads(config_path.read_text(encoding="utf-8"))
        seen.append((command, env.copy(), config))
        if command[3:6] == ["db", "status", "--output"]:
            output = {"valid": True, "built": datetime.now(UTC).isoformat(), "schemaVersion": "6"}
        else:
            output = {"matches": []}
        return SimpleNamespace(returncode=0, stdout=json.dumps(output), stderr="")

    monkeypatch.setattr("cra_evidence_cli.local.scanner.subprocess.run", fake_run)
    findings, coverage = scanner.scan_sbom(sbom_path)

    assert findings == []
    assert coverage.source == "grype-db"
    assert len(seen) == 2
    assert seen[0][0][3].startswith("sbom:")
    assert seen[1][0][3:6] == ["db", "status", "--output"]
    for _, env, config in seen:
        assert "GRYPE_CONFIG" not in env
        assert "GRYPE_DB_AUTO_UPDATE" not in env
        assert "GRYPE_CHECK_FOR_APP_UPDATE" not in env
        assert "GRYPE_EXTERNAL_SOURCES_ENABLE" not in env
        assert config["db"]["cache-dir"] == "/cache/offline"
        assert config["external-sources"]["enable"] is False


def test_offline_cache_selection_preserves_provisioned_and_native_cache(tmp_path, monkeypatch):
    """Catches losing the real cache when Grype gets a private home."""
    from cra_evidence_cli.engine import grype_environment

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "native"))
    monkeypatch.delenv("GRYPE_DB_CACHE_DIR", raising=False)
    with grype_environment(offline=True) as (_, env):
        assert env["GRYPE_DB_CACHE_DIR"] == str(tmp_path / "native" / "grype" / "db")

    prepared = tmp_path / ".cache" / "grype" / "db" / "6" / "vulnerability.db"
    prepared.parent.mkdir(parents=True)
    prepared.touch()
    with grype_environment(offline=True) as (_, env):
        assert env["GRYPE_DB_CACHE_DIR"] == str(prepared.parent.parent)
