"""Supplier BOM validation through the public CLI."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from click.testing import CliRunner

from cra_evidence_cli.cli import cli


def invoke_local(tmp_path, document, *, output="json", options=(), env=None):
    sbom = tmp_path / "supplier.json"
    content = document if isinstance(document, str) else json.dumps(document)
    sbom.write_text(content, encoding="utf-8")
    return CliRunner().invoke(
        cli,
        ["--output", output, *options, "validate-local", "--sbom", str(sbom)],
        env=env,
        color=True,
    )


def test_cyclonedx_15_accepts_a_wheel_with_a_bundled_library(tmp_path):
    # Modeled on the PEP 770 demo wheel in cdxgen/cdxgen at dba99159, test/data/pep770-repotest.
    root_purl = "pkg:pypi/example-wheel@1.0.0"
    bundled_purl = "pkg:pypi/example-library@2.3.4"
    result = invoke_local(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "library",
                    "name": "example-wheel",
                    "version": "1.0.0",
                    "purl": root_purl,
                    "bom-ref": root_purl,
                }
            },
            "components": [
                {
                    "type": "library",
                    "name": "example-library",
                    "version": "2.3.4",
                    "purl": bundled_purl,
                    "bom-ref": bundled_purl,
                }
            ],
            "dependencies": [{"ref": root_purl, "dependsOn": [bundled_purl]}],
        },
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "valid"
    assert payload["format"] == "cyclonedx"
    assert payload["spec_version"] == "1.5"


@pytest.mark.parametrize(
    ("second_value", "status", "exit_code"),
    [(True, "valid", 0), (1.0, "invalid", 1)],
    ids=["boolean-differs-from-number", "equal-numbers-in-reordered-objects"],
)
def test_component_uniqueness_follows_json_value_equality(
    tmp_path, second_value, status, exit_code
):
    # CycloneDX 1.5 allows extra members on property objects and requires unique components.
    first = {"type": "library", "name": "example", "properties": [{"name": "flag", "x-value": 1}]}
    second = {
        "properties": [{"x-value": second_value, "name": "flag"}],
        "name": "example",
        "type": "library",
    }
    result = invoke_local(
        tmp_path, {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [first, second]}
    )

    assert result.exit_code == exit_code, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == status
    if status == "invalid":
        assert payload["error"]["path"] == "/components/1"
        assert "duplicate" in payload["error"]["message"].lower()


def test_cyclonedx_16_uses_packaged_license_list_without_loading_account_or_network(tmp_path):
    document = {
        "$schema": "https://schemas.invalid/untrusted.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "library", "name": "example", "licenses": [{"license": {"id": "MIT"}}]}
        ],
    }
    env = {
        "CRA_EVIDENCE_URL": "https://account.invalid",
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://issuer.invalid/token",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture",
    }
    with (
        patch("cra_evidence_cli.cli.load_config", side_effect=AssertionError) as account_config,
        patch("socket.getaddrinfo", side_effect=AssertionError) as dns,
        patch("socket.socket.connect", side_effect=AssertionError) as connect,
    ):
        result = invoke_local(tmp_path, document, options=["--oidc"], env=env)

    account_config.assert_not_called()
    dns.assert_not_called()
    connect.assert_not_called()
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "valid"
    assert payload["format"] == "cyclonedx"
    assert payload["spec_version"] == "1.6"


@pytest.mark.parametrize(
    ("url", "valid"),
    [
        ("https://example.invalid/packages/a_B-2.0/~docs", True),
        ("http://example.invalid", True),
        ("//[2001:db8::1]/p", True),
        ("https://user@[::1]:443/release", True),
        ("http://[::ffff:192.0.2.1]/", True),
        ("//[::ffff:192.0.2.01]/", False),
        ("//[2001:::1]/", False),
        ("https://example.invalid/[::1]", False),
        ("//[fe80::1%25eth0]/", False),
        ("//[fe80::1%eth0]/", False),
        ("https://例え.invalid/製品", True),
        ("https://example.invalid/\U0001f600", True),
        ("https://example.invalid/\U00010000\U000dfffd\U000e1000\U000efffd", True),
        ("https://example.invalid/?q=\U000f0000\U000ffffd\U00100000\U0010fffd", True),
        ("http\U0001f600://example.invalid", False),
        ("https://example.invalid/\U0001fffe", False),
        ("https://example.invalid/?q=\U0010ffff", False),
        ("https://example.invalid/\U000e0fff", False),
        ("https://example.invalid/\U000f0001", False),
        ("https://example.invalid/#\U00100001", False),
        ("../release%20notes?part=2#history", True),
        ("https://example.invalid/product\n", False),
        ("https://example.invalid/bad%2Z", False),
        ("https://example.invalid/製 品", False),
    ],
)
def test_external_reference_urls_preserve_iri_syntax(tmp_path, url, valid):
    result = invoke_local(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "externalReferences": [{"type": "website", "url": url}],
        },
    )

    assert result.exit_code == (0 if valid else 1), result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == ("valid" if valid else "invalid")
    if not valid:
        assert payload["error"]["path"] == "/externalReferences/0/url"


def test_http_url_does_not_satisfy_a_date_time_format(tmp_path):
    result = invoke_local(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {"timestamp": "https://example.invalid/release"},
        },
    )

    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout)["error"]["path"] == "/metadata/timestamp"


def test_cyclonedx_17_accepts_a_field_introduced_in_that_version(tmp_path):
    result = invoke_local(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "components": [{"type": "library", "name": "example", "isExternal": False}],
        },
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "valid"
    assert payload["format"] == "cyclonedx"
    assert payload["spec_version"] == "1.7"


@pytest.mark.parametrize(
    ("score", "expected_exit"),
    [("1.0", 0), ("1.00000000000000001", 1)],
    ids=["exact-maximum", "above-maximum"],
)
def test_conformance_score_preserves_the_supplied_precision(tmp_path, score, expected_exit):
    document = (
        '{"bomFormat":"CycloneDX","specVersion":"1.7","version":1.0,'
        '"declarations":{"attestations":[{"map":[{"conformance":{"score":' + score + "}}]}]}}"
    )
    result = invoke_local(tmp_path, document)

    assert result.exit_code == expected_exit, result.output
    payload = json.loads(result.stdout)
    if expected_exit:
        assert payload["error"]["path"] == "/declarations/attestations/0/map/0/conformance/score"


def test_bundled_license_reference_rejects_an_unlisted_identifier(tmp_path):
    result = invoke_local(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "library",
                    "name": "example",
                    "licenses": [{"license": {"id": "NotAnSPDXIdentifier"}}],
                }
            ],
        },
    )

    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "invalid"
    assert payload["error"]["path"].startswith("/components/0/licenses")


@pytest.mark.parametrize("omit_id", [False, True], ids=["valid-empty-inventory", "missing-id"])
def test_spdx_23_requires_document_identity_even_without_packages(tmp_path, omit_id):
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "supplier",
        "documentNamespace": "https://example.org/spdx/supplier-1",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: example"]},
    }
    if omit_id:
        del document["SPDXID"]
    result = invoke_local(tmp_path, document)
    assert result.exit_code == (1 if omit_id else 0), result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == ("invalid" if omit_id else "valid")
    if omit_id:
        assert payload["error"]["path"] == "/SPDXID"
    assert payload["format"] == "spdx"
    assert payload["spec_version"] == "2.3"


@pytest.mark.parametrize(
    ("fields", "pointer"),
    [
        (
            {"components": [{"type": "library", "name": "x", "isExternal": False}]},
            "/components/0/isExternal",
        ),
        ({"metadata": {"timestamp": "yesterday"}}, "/metadata/timestamp"),
        (
            {"externalReferences": [{"type": "website", "url": "bad url with spaces"}]},
            "/externalReferences/0/url",
        ),
    ],
    ids=["feature-from-newer-schema", "bad-timestamp", "bad-url"],
)
def test_cyclonedx_16_enforces_its_own_fields_and_formats(tmp_path, fields, pointer):
    result = invoke_local(tmp_path, {"bomFormat": "CycloneDX", "specVersion": "1.6", **fields})
    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout)["error"]["path"] == pointer


def test_invalid_second_component_reports_its_field_not_just_the_document(tmp_path):
    result = invoke_local(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "components": [
                {"type": "library", "name": "valid"},
                {"type": "unknown-kind", "name": "broken"},
            ],
        },
    )

    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "invalid"
    assert payload["error"]["path"] == "/components/1/type"
    assert payload["error"]["message"]


def test_malformed_json_reports_the_line_to_fix(tmp_path):
    result = invoke_local(tmp_path, '{\n"bomFormat": }')

    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "invalid"
    assert "line 2" in payload["error"]["message"].lower()


@pytest.mark.parametrize(
    "raw",
    [
        '{"bomFormat":"CycloneDX","specVersion":"9.9","specVersion":"1.7"}',
        (
            '{"bomFormat":"CycloneDX","specVersion":"1.7","components":'
            '[{"type":"library","name":"first","name":"last"}]}'
        ),
    ],
    ids=["version", "nested-component-name"],
)
def test_duplicate_members_cannot_be_hidden_by_last_value_wins(tmp_path, raw):
    result = invoke_local(tmp_path, raw)

    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "invalid"
    assert "duplicate" in payload["error"]["message"].lower()


def test_mixed_family_identity_cannot_select_a_schema_by_marker_order(tmp_path):
    result = invoke_local(
        tmp_path,
        {"bomFormat": "CycloneDX", "specVersion": "1.7", "spdxVersion": "SPDX-2.3"},
    )

    payload = json.loads(result.stdout)
    assert (payload["status"], result.exit_code) == ("unsupported", 2)
    assert payload["format"] is None
    assert payload["error"]["message"]


@pytest.mark.parametrize(
    "document",
    [
        {"bomFormat": "CycloneDX", "specVersion": "1.4"},
        {"spdxVersion": "SPDX-2.2", "SPDXID": "SPDXRef-DOCUMENT"},
    ],
)
def test_unsupported_version_does_not_fall_back_to_a_packaged_schema(tmp_path, document):
    result = invoke_local(tmp_path, document)

    assert result.exit_code == 2, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "unsupported"
    assert payload["error"]["message"]


def test_plain_text_diagnostic_never_emits_supplier_terminal_controls(tmp_path):
    result = invoke_local(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "example", "bad/field~\x1b[2J": True}],
        },
        output="text",
    )

    assert result.exit_code == 1, result.output
    assert "/components/0/bad~1field~0" in result.stdout
    assert "\x1b[2J" not in result.stdout


@pytest.mark.skipif(not Path("/dev/null").is_char_device(), reason="requires a character device")
def test_local_validation_requires_a_regular_file():
    result = CliRunner().invoke(cli, ["--output", "json", "validate-local", "--sbom", "/dev/null"])

    assert result.exit_code == 2, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "unavailable"
    assert "regular file" in payload["error"]["message"].lower()


def test_oversize_file_is_unavailable_before_attempting_to_parse_json(tmp_path):
    oversized = tmp_path / "oversized.json"
    with oversized.open("wb") as stream:
        stream.truncate(150 * 1024 * 1024 + 1)
    result = CliRunner().invoke(
        cli, ["--output", "json", "validate-local", "--sbom", str(oversized)]
    )

    assert result.exit_code == 2, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "unavailable"
    assert "150 MiB" in payload["error"]["message"]


def test_missing_file_returns_a_machine_readable_unavailable_result(tmp_path):
    result = CliRunner().invoke(
        cli, ["--output", "json", "validate-local", "--sbom", str(tmp_path / "missing.json")]
    )

    assert result.exit_code == 2
    assert json.loads(result.stdout)["status"] == "unavailable"


def test_json_stays_parseable_with_a_utf8_bom_and_a_color_terminal(tmp_path):
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6"}
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(document), encoding="utf-8-sig")
    result = CliRunner().invoke(
        cli,
        ["--output", "json", "validate-local", "--sbom", str(path)],
        color=True,
        env={"FORCE_COLOR": "1"},
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["status"] == "valid"


@pytest.mark.parametrize("output", ["sarif", "markdown"])
def test_local_validation_rejects_output_modes_it_cannot_render(tmp_path, output):
    result = invoke_local(tmp_path, {"bomFormat": "CycloneDX", "specVersion": "1.5"}, output=output)

    assert result.exit_code == 2, result.output
    assert "text" in result.output
    assert "json" in result.output


def test_account_validation_without_a_key_fails_before_any_submission(tmp_path, monkeypatch):
    sbom = tmp_path / "supplier.json"
    sbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.5"}', encoding="utf-8")
    monkeypatch.setattr("cra_evidence_cli.config.get_config_file_path", lambda: tmp_path / "unused")
    with patch.object(httpx.AsyncClient, "send", side_effect=AssertionError) as send:
        result = CliRunner().invoke(
            cli, ["validate", "--sbom", str(sbom)], env={"CRA_EVIDENCE_API_KEY": None}
        )

    send.assert_not_called()
    assert result.exit_code == 6, result.output
    assert "API key is required" in result.output


def test_account_validation_still_posts_the_file_and_returns_the_server_response(
    tmp_path, monkeypatch
):
    sbom = tmp_path / "supplier.json"
    sbom.write_bytes(b'{"name":"supplier-specific"}')
    response_payload = {"valid": True, "warnings": ["Account-specific validation result."]}
    captured = []

    async def capture_request(_client, request, **_kwargs):
        captured.append((request, await request.aread()))
        return httpx.Response(200, json=response_payload, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", capture_request)
    monkeypatch.setattr("cra_evidence_cli.config.get_config_file_path", lambda: tmp_path / "unused")
    result = CliRunner().invoke(
        cli,
        ["--output", "json", "validate", "--sbom", str(sbom)],
        env={"CRA_EVIDENCE_API_KEY": "fixture", "CRA_EVIDENCE_URL": "https://api.craevidence.com"},
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == response_payload
    [(request, body)] = captured
    assert request.method == "POST"
    assert str(request.url) == "https://api.craevidence.com/api/v1/sboms/validate"
    assert request.headers["Authorization"] == "Bearer fixture"
    assert request.headers["content-type"].startswith("multipart/form-data;")
    assert b'name="file"; filename="supplier.json"' in body
    assert sbom.read_bytes() in body
