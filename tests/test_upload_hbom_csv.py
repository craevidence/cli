"""CLI tests for `upload-hbom` --file / --csv inputs."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest
from click.testing import CliRunner

from cra_evidence_cli.cli import cli
from cra_evidence_cli.client import CRAEvidenceClient

BASE_ENV = {
    "CRA_EVIDENCE_API_KEY": "test_key_123",
    "CRA_EVIDENCE_URL": "http://localhost:8000",
}


def _invoke(args, files=None):
    runner = CliRunner()
    with patch(
        "cra_evidence_cli.commands.upload.CRAEvidenceClient"
    ) as mock_client_cls, patch(
        "cra_evidence_cli.commands.upload.asyncio.run"
    ) as mock_run:
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client
        mock_run.return_value = {
            "artifact_id": "hbom-123",
            "artifact_type": "hbom",
            "product": {"name": "test", "created": False},
            "version": {"number": "1.0", "created": False},
            "component_count": 2,
        }
        with runner.isolated_filesystem():
            for name, content in (files or {}).items():
                Path(name).write_text(content, encoding="utf-8")
            result = runner.invoke(
                cli, ["upload-hbom", *args, "--no-ci-detect"], env=BASE_ENV
            )
        return result, mock_client


def test_file_and_csv_are_mutually_exclusive():
    result, _ = _invoke(
        ["--product", "p", "--version", "1.0", "--file", "h.json", "--csv", "p.csv"],
        files={"h.json": "{}", "p.csv": "name\nX\n"},
    )
    assert result.exit_code != 0
    assert "exactly one" in result.output.lower()


def test_neither_file_nor_csv_is_rejected():
    result, _ = _invoke(["--product", "p", "--version", "1.0"])
    assert result.exit_code != 0
    assert "exactly one" in result.output.lower()


def test_csv_path_is_passed_to_client():
    result, mock_client = _invoke(
        ["--product", "p", "--version", "1.0", "--csv", "parts.csv"],
        files={"parts.csv": "name,component_type\nESP32,processor\n"},
    )
    assert result.exit_code == 0, result.output
    mock_client.upload_hbom.assert_called_once()
    kwargs = mock_client.upload_hbom.call_args.kwargs
    assert Path(kwargs["file_path"]).name == "parts.csv"
    assert "Hardware components" in result.stdout
    assert "Packages" not in result.stdout
    assert "hbom-123" in result.stdout


def test_file_path_is_passed_to_client():
    result, mock_client = _invoke(
        ["--product", "p", "--version", "1.0", "--file", "hbom.json"],
        files={"hbom.json": "{}"},
    )
    assert result.exit_code == 0, result.output
    mock_client.upload_hbom.assert_called_once()
    kwargs = mock_client.upload_hbom.call_args.kwargs
    assert Path(kwargs["file_path"]).name == "hbom.json"


def test_csv_help_points_to_real_schema_sources():
    runner = CliRunner()
    result = runner.invoke(cli, ["upload-hbom", "--help"])

    assert result.exit_code == 0
    # The help must not advertise a template invocation that does not exist
    assert "--csv template" not in result.output
    # It points at real sources for the column schema instead
    assert "name column is required" in result.output
    assert "docs/account-commands.md" in result.output


@pytest.mark.parametrize(
    ("option", "filename", "message"),
    [
        ("--csv", "parts.json", "Expected a .csv filename"),
        ("--csv", "parts", "Expected a .csv filename"),
        ("--file", "parts.md", "Expected a .json or .csv filename"),
    ],
)
def test_bad_filename_is_rejected_before_upload(option, filename, message):
    result, client = _invoke(
        ["--product", "p", "--version", "1.0", option, filename], files={filename: "parts"}
    )
    assert result.exit_code == 2
    assert message in result.output
    client.upload_hbom.assert_not_called()


@pytest.mark.parametrize(("option", "name"), [("--file", "board.json"), ("--csv", "parts.csv")])
def test_directory_with_valid_suffix_is_rejected_before_upload(option, name, tmp_path):
    directory = tmp_path / name
    directory.mkdir()
    result, client = _invoke(["--product", "p", "--version", "1.0", option, str(directory)])
    assert result.exit_code == 2
    assert option in result.output
    assert "is a directory" in " ".join(result.output.lower().split())
    client.upload_hbom.assert_not_called()


def test_file_option_keeps_csv_upload_for_ci_wrappers():
    result, client = _invoke(
        ["--product", "p", "--version", "1.0", "--file", "parts.CSV"],
        files={"parts.CSV": "name\nController\n"},
    )
    assert result.exit_code == 0, result.output
    assert client.upload_hbom.call_args.kwargs["file_path"].name == "parts.CSV"


def _upload_with_response(response, output):
    runner = CliRunner()
    transport = httpx.MockTransport(lambda request: response)
    with runner.isolated_filesystem(), patch.object(
        CRAEvidenceClient, "_http_client", return_value=httpx.AsyncClient(transport=transport)
    ):
        Path("parts.csv").write_text("name\nController\n", encoding="utf-8")
        return runner.invoke(
            cli,
            [
                "--output", output, "upload-hbom", "--product", "p", "--version", "1.0",
                "--csv", "parts.csv", "--no-ci-detect",
            ],
            env=BASE_ENV,
        )


def test_successful_json_keeps_upload_response():
    payload = {
        "artifact_id": "hbom-123", "artifact_type": "hbom", "component_count": 0,
        "warnings": ["Firmware version missing"],
    }
    result = _upload_with_response(httpx.Response(201, json=payload), "json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == payload


@pytest.mark.parametrize("output", ["text", "json"])
def test_invalid_csv_prints_row_errors_and_request_id_on_existing_stream(output):
    summary = "HBOM CSV has at least 2 problems; additional errors were omitted."
    error = {
        "code": "hbom_csv_invalid", "message": summary,
        "details": {
            "row_errors": [
                {"row": 0, "column": None, "message": "Missing name column"},
                {"row": 2, "column": "manufacturer", "message": "Unknown [vendor]"},
            ],
            "row_errors_truncated": True,
        },
    }
    response = httpx.Response(400, json={"error": error}, headers={"X-Request-ID": "req-7"})
    result = _upload_with_response(response, output)
    assert result.exit_code == 3
    assert summary in result.stdout
    assert "Header: Missing name column" in result.stdout
    assert "Data row 2, column manufacturer: Unknown [vendor]" in result.stdout
    assert result.stdout.lower().count("errors were omitted") == 1
    assert "Request ID: req-7" in result.stdout
    assert result.stderr == ""


def test_malformed_csv_diagnostics_keep_valid_rows_and_explain_omissions_once():
    error = {
        "code": "hbom_csv_invalid",
        "message": "Invalid parts CSV",
        "details": {
            "row_errors": [
                {"row": -1, "message": "Unknown row"},
                {"row": 1, "message": "Missing part name"},
                {"row": 2, "message": None},
            ],
            "row_errors_truncated": True,
        },
    }
    result = _upload_with_response(httpx.Response(400, json={"error": error}), "text")
    assert result.exit_code == 3
    assert "Data row 1: Missing part name" in result.stdout
    assert result.stdout.count("Check the HBOM CSV template") == 1
    assert result.stdout.count("Additional row errors were omitted") == 1


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text="<html>Gateway page</html>"),
        httpx.Response(200, json=[]),
        httpx.Response(201, json={"artifact_id": " "}),
    ],
)
def test_success_without_artifact_identity_is_unconfirmed(response):
    result = _upload_with_response(response, "text")
    assert result.exit_code == 3
    assert "missing an artifact ID" in result.stdout
    assert "before retrying" in result.stdout
    assert "Upload complete" not in result.stdout
