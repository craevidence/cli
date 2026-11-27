"""Unit tests for cra_evidence_cli.local.eol.

All network calls are mocked. No live HTTP requests are made.
"""

from __future__ import annotations

import json
from datetime import date

import httpx
import pytest

from cra_evidence_cli.commands.eol import _render_sarif
from cra_evidence_cli.local.eol import (
    EolFinding,
    EolLookupError,
    EolReport,
    evaluate_components,
    fetch_cycles,
    fetch_products,
    slug_candidates,
)
from cra_evidence_cli.local.models import Component

# Fixtures / helpers

PAST_DATE = "2000-01-01"
FUTURE_DATE = "2100-01-01"

# A minimal cycle list for "python": one clearly-past-EOL cycle and one
# far-future cycle.
PYTHON_CYCLES = [
    {"cycle": "3.7", "eol": PAST_DATE, "latest": "3.7.17"},
    {"cycle": "3.99", "eol": FUTURE_DATE, "latest": "3.99.0"},
]


def _make_component(
    name: str, version: str | None = None, purl: str | None = None
) -> Component:
    return Component(name=name, version=version, purl=purl)


def test_spring_security_uses_its_own_cycles_before_the_framework_prefix(monkeypatch):
    """Catches using Spring Framework support dates for Spring Security."""
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **_: {"spring-security", "spring-framework"},
    )
    requested = []

    def cycles(product, **_):
        requested.append(product)
        return [{"cycle": "6.1", "eol": product == "spring-security"}]

    monkeypatch.setattr("cra_evidence_cli.local.eol.fetch_cycles", cycles)
    report = evaluate_components(
        [
            _make_component(
                "spring-security-core",
                "6.1.0",
                "pkg:maven/org.springframework.security/spring-security-core@6.1.0",
            ),
            _make_component(
                "spring-core", "6.1.0", "pkg:maven/org.springframework/spring-core@6.1.0"
            ),
        ],
        today=date(2026, 1, 1),
    )
    assert requested == ["spring-security", "spring-framework"]
    assert [(row.product, row.is_eol) for row in report.findings] == [
        ("spring-security", True),
        ("spring-framework", False),
    ]


def test_eol_sarif_encodes_sbom_filesystem_path():
    report = EolReport(
        findings=[
            EolFinding(
                component="python",
                version="3.7.17",
                product="python",
                cycle="3.7",
                eol_date=PAST_DATE,
                is_eol=True,
            )
        ]
    )

    data = json.loads(_render_sarif(report, "build/package #50%.json"))
    uri = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]

    assert uri == "build/package%20%2350%25.json"


# Core evaluation tests


def test_eol_count_and_past_eol_finding(monkeypatch):
    """A component matching a past-EOL cycle is flagged; a future-EOL is not."""
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **kwargs: {"python"},
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: PYTHON_CYCLES,
    )

    components = [
        _make_component("python", "3.7.17"),   # matches cycle 3.7 -> past EOL
        _make_component("python", "3.99.0"),   # matches cycle 3.99 -> future EOL
        _make_component("leftpad", "1.0.0"),   # not in endoflife.date
    ]

    report = evaluate_components(components, today=date(2026, 1, 1))

    assert report.total_components == 3
    assert report.recognized == 2
    assert report.eol_count == 1

    eol_findings = [f for f in report.findings if f.is_eol]
    assert len(eol_findings) == 1
    assert eol_findings[0].component == "python"
    assert eol_findings[0].version == "3.7.17"
    assert eol_findings[0].is_eol is True
    assert eol_findings[0].cycle == "3.7"
    assert eol_findings[0].eol_date == PAST_DATE

    future_findings = [f for f in report.findings if f.version == "3.99.0"]
    assert len(future_findings) == 1
    assert future_findings[0].is_eol is False

    leftpad_findings = [f for f in report.findings if f.component == "leftpad"]
    assert leftpad_findings == []


def test_unrecognized_component_produces_no_finding(monkeypatch):
    """Components whose slug is not in the product set produce no findings."""
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **kwargs: {"python"},
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: PYTHON_CYCLES,
    )

    components = [_make_component("leftpad", "1.0.0")]
    report = evaluate_components(components, today=date(2026, 1, 1))

    assert report.total_components == 1
    assert report.recognized == 0
    assert report.eol_count == 0
    assert report.findings == []
    assert report.lookup_status == "available"


def test_purl_namespace_maps_to_endoflife_slug(monkeypatch):
    """A Maven namespace can map a component artifact to the product slug."""
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **kwargs: {"log4j"},
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: [{"cycle": "2", "eol": FUTURE_DATE}],
    )

    component = _make_component(
        "log4j-core",
        "2.20.0",
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.20.0",
    )
    report = evaluate_components([component], today=date(2026, 1, 1))

    assert report.recognized == 1
    assert report.findings[0].product == "log4j"


def test_slug_candidates_strip_common_suffix():
    component = _make_component("ignored", purl="pkg:maven/com.acme/example-core@1.0.0")

    candidates = slug_candidates(component)

    assert "example-core" in candidates
    assert "example" in candidates


def test_recognized_but_unmatched_cycle(monkeypatch):
    """A component in endoflife.date whose version does not match any cycle
    still generates a finding with cycle=None and is_eol=False."""
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **kwargs: {"python"},
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: PYTHON_CYCLES,
    )

    components = [_make_component("python", "99.99.99")]
    report = evaluate_components(components, today=date(2026, 1, 1))

    assert report.recognized == 1
    assert report.eol_count == 0
    assert report.lookup_status == "available"
    assert len(report.findings) == 1
    assert report.findings[0].cycle is None
    assert report.findings[0].is_eol is False


def test_empty_cycles_are_available_and_mean_no_matching_cycle(monkeypatch):
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products", lambda **kwargs: {"python"}
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles", lambda product, **kwargs: []
    )

    report = evaluate_components([_make_component("python", "99.99.0")])

    assert report.lookup_status == "available"
    assert report.unavailable_products == []
    assert report.findings[0].lookup_available is True
    assert report.findings[0].status == "unknown"


# Boolean eol field


def test_boolean_true_eol_yields_is_eol_true(monkeypatch):
    """A cycle with eol=True yields is_eol=True regardless of date."""
    cycles = [{"cycle": "1.0", "eol": True, "latest": "1.0.0"}]

    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **kwargs: {"mylib"},
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: cycles,
    )

    components = [_make_component("mylib", "1.0.5")]
    report = evaluate_components(components, today=date(2026, 1, 1))

    assert report.eol_count == 1
    assert report.findings[0].is_eol is True
    assert report.findings[0].eol_date is None


def test_boolean_false_eol_yields_is_eol_false(monkeypatch):
    """A cycle with eol=False yields is_eol=False."""
    cycles = [{"cycle": "2.0", "eol": False, "latest": "2.0.0"}]

    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **kwargs: {"mylib"},
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: cycles,
    )

    components = [_make_component("mylib", "2.0.1")]
    report = evaluate_components(components, today=date(2026, 1, 1))

    assert report.eol_count == 0
    assert report.findings[0].is_eol is False


# to_dict serialization


def test_eol_report_to_dict_keys(monkeypatch):
    """EolReport.to_dict() contains all expected keys."""
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **kwargs: {"python"},
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: PYTHON_CYCLES,
    )

    components = [_make_component("python", "3.7.0")]
    report = evaluate_components(components, today=date(2026, 1, 1))
    d = report.to_dict()

    assert "total_components" in d
    assert "recognized" in d
    assert "eol_count" in d
    assert "findings" in d
    assert isinstance(d["findings"], list)
    assert d["findings"][0]["is_eol"] is True


def test_eol_finding_to_dict_keys(monkeypatch):
    """EolFinding.to_dict() contains all expected keys."""
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **kwargs: {"python"},
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: PYTHON_CYCLES,
    )

    components = [_make_component("python", "3.7.1")]
    report = evaluate_components(components, today=date(2026, 1, 1))
    fd = report.findings[0].to_dict()

    for key in ("component", "version", "product", "cycle", "eol_date", "is_eol"):
        assert key in fd, f"Missing key: {key}"


# Per-product network error handling


# Support-period status (active / security-only / eol / unknown)

# Cycles exercising every support state. eol/support dates are far past/future
# so the classification holds regardless of the real "today" passed in.
_SUPPORT_CYCLES = [
    {"cycle": "10", "eol": FUTURE_DATE, "support": FUTURE_DATE, "lts": False},  # active
    {"cycle": "20", "eol": FUTURE_DATE, "support": PAST_DATE, "lts": True},     # security-only
    {"cycle": "30", "eol": PAST_DATE, "support": PAST_DATE},                    # eol
    {"cycle": "40", "eol": False, "eoas": FUTURE_DATE, "support": PAST_DATE},   # eoas -> active
    {"cycle": "50", "eol": False},                                              # unknown
]


def _eval_support(monkeypatch):
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products", lambda **kwargs: {"demo"}
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: _SUPPORT_CYCLES,
    )
    components = [_make_component("demo", f"{c}.5") for c in ("10", "20", "30", "40", "50")]
    report = evaluate_components(components, today=date(2026, 1, 1))
    return {f.cycle: f for f in report.findings}, report


def test_active_support_status(monkeypatch):
    """A cycle whose active support ends in the future is classified 'active'."""
    by_cycle, report = _eval_support(monkeypatch)
    assert by_cycle["10"].status == "active"
    assert by_cycle["10"].is_supported is True
    assert by_cycle["10"].support_date == FUTURE_DATE
    assert report.active_count == 2  # cycles 10 and 40


def test_security_only_status(monkeypatch):
    """Active support ended but not yet EOL is classified 'security-only'."""
    by_cycle, report = _eval_support(monkeypatch)
    assert by_cycle["20"].status == "security-only"
    assert by_cycle["20"].is_supported is False
    assert by_cycle["20"].support_date == PAST_DATE
    assert by_cycle["20"].is_eol is False
    assert report.security_only_count == 1


def test_eol_status_takes_precedence_over_support(monkeypatch):
    """A past-EOL cycle is classified 'eol' even though support is also past."""
    by_cycle, _ = _eval_support(monkeypatch)
    assert by_cycle["30"].status == "eol"
    assert by_cycle["30"].is_eol is True


def test_eoas_field_preferred_over_support(monkeypatch):
    """When both eoas and support are present, eoas (newer schema) wins."""
    by_cycle, _ = _eval_support(monkeypatch)
    # support is PAST_DATE but eoas is FUTURE_DATE -> still in active support.
    assert by_cycle["40"].status == "active"
    assert by_cycle["40"].is_supported is True


def test_unknown_status_when_no_support_data(monkeypatch):
    """No support/eoas field and a non-EOL cycle is classified 'unknown'."""
    by_cycle, report = _eval_support(monkeypatch)
    assert by_cycle["50"].status == "unknown"
    assert by_cycle["50"].is_supported is None
    assert by_cycle["50"].support_date is None
    assert report.unknown_count == 1


def test_lts_field_surfaced(monkeypatch):
    """The raw endoflife.date lts field is carried onto the finding."""
    by_cycle, _ = _eval_support(monkeypatch)
    assert by_cycle["20"].lts is True
    assert by_cycle["10"].lts is False


def test_to_dict_includes_support_fields(monkeypatch):
    """Finding and report serialization expose the new support-period fields."""
    by_cycle, report = _eval_support(monkeypatch)
    fd = by_cycle["20"].to_dict()
    for key in ("support_date", "is_supported", "lts", "status"):
        assert key in fd, f"Missing finding key: {key}"
    rd = report.to_dict()
    for key in ("active_count", "security_only_count", "unknown_count"):
        assert key in rd, f"Missing report key: {key}"


def test_per_product_network_error_skips_component(monkeypatch):
    """A known cycle lookup failure stays distinct while successful rows survive."""
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products",
        lambda **kwargs: {"python", "brokenlib"},
    )

    def _fetch_cycles(product, **kwargs):
        if product == "brokenlib":
            raise EolLookupError
        return PYTHON_CYCLES

    monkeypatch.setattr("cra_evidence_cli.local.eol.fetch_cycles", _fetch_cycles)

    components = [
        _make_component("python", "3.7.17"),
        _make_component("brokenlib", "1.2.3"),
    ]
    report = evaluate_components(components, today=date(2026, 1, 1))

    assert report.total_components == 2
    assert report.eol_count == 1
    assert report.lookup_status == "partial"
    assert report.unavailable_products == ["brokenlib"]
    python_findings = [f for f in report.findings if f.component == "python"]
    assert python_findings[0].is_eol is True
    broken_finding = next(f for f in report.findings if f.component == "brokenlib")
    assert broken_finding.status == "unknown"
    assert broken_finding.lookup_available is False
    assert report.unknown_count == 1


def test_all_cycle_lookups_unavailable_are_not_successful_no_match(monkeypatch):
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_products", lambda **kwargs: {"python"}
    )
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: (_ for _ in ()).throw(EolLookupError()),
    )

    report = evaluate_components([_make_component("python", "99.99.0")])

    assert report.lookup_status == "unavailable"
    assert report.unavailable_products == ["python"]
    assert report.findings[0].lookup_available is False
    assert report.unknown_count == 1


def test_unexpected_cycle_failure_propagates(monkeypatch):
    monkeypatch.setattr("cra_evidence_cli.local.eol.fetch_products", lambda **kwargs: {"python"})
    monkeypatch.setattr(
        "cra_evidence_cli.local.eol.fetch_cycles",
        lambda product, **kwargs: (_ for _ in ()).throw(RuntimeError("bug")),
    )

    with pytest.raises(RuntimeError, match="bug"):
        evaluate_components([_make_component("python", "3.7.17")])


@pytest.mark.parametrize(
    ("fetch", "response_data"),
    [
        (fetch_products, {"python": True}),
        (fetch_cycles, [{"not-cycle": "3.7"}]),
        (fetch_cycles, [None]),
    ],
)
def test_invalid_consumed_feed_shapes_raise_typed_lookup_error(monkeypatch, fetch, response_data):
    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return response_data

    class Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def get(self, url):
            return Response()

    monkeypatch.setattr("cra_evidence_cli.local.eol.httpx.Client", Client)

    with pytest.raises(EolLookupError):
        fetch("python") if fetch is fetch_cycles else fetch()


@pytest.mark.parametrize(("fetch", "args"), [(fetch_products, ()), (fetch_cycles, ("python",))])
@pytest.mark.parametrize(
    "setup",
    [
        "missing CA file",
        "malformed CA",
        "invalid proxy port",
        "SOCKS proxy without transport",
    ],
)
def test_feed_client_setup_failures_become_typed_lookup_error(
    monkeypatch, tmp_path, fetch, args, setup
):
    """Catches EOL lookups bypassing the shared CA and proxy-aware feed client."""
    if setup == "SOCKS proxy without transport":
        import sys

        monkeypatch.setitem(sys.modules, "socksio", None)
        monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:1080")
    elif setup == "invalid proxy port":
        monkeypatch.setenv("HTTPS_PROXY", "http://localhost:badport")
    else:
        ca_bundle = tmp_path / "ca-bundle.pem"
        if setup == "malformed CA":
            ca_bundle.write_text("not a PEM certificate")
        monkeypatch.setenv("SSL_CERT_FILE", str(ca_bundle))

    with pytest.raises(EolLookupError):
        fetch(*args)


@pytest.mark.parametrize(("fetch", "args"), [(fetch_products, ()), (fetch_cycles, ("python",))])
def test_unexpected_feed_client_setup_error_propagates(monkeypatch, fetch, args):
    """Catches broad setup-error handling that would hide a programming bug."""

    def fail_unexpectedly(**kwargs):
        message = "unexpected EOL client setup error"
        raise RuntimeError(message)

    monkeypatch.setattr("cra_evidence_cli.local.eol.httpx.Client", fail_unexpectedly)

    with pytest.raises(RuntimeError, match="unexpected EOL client setup error"):
        fetch(*args)


@pytest.mark.parametrize(
    "failure",
    [httpx.ConnectError("offline"), json.JSONDecodeError("invalid", "", 0)],
)
def test_known_http_and_json_failures_become_typed_lookup_error(monkeypatch, failure):
    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            raise failure

    class Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def get(self, url):
            if isinstance(failure, httpx.HTTPError):
                raise failure
            return Response()

    monkeypatch.setattr("cra_evidence_cli.local.eol.httpx.Client", Client)

    with pytest.raises(EolLookupError):
        fetch_products()
