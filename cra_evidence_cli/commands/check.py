"""No-key local security check command."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

import click
import httpx
from click.core import ParameterSource
from rich.console import Console

from cra_evidence_cli.exceptions import (
    CRAEvidenceError,
    KevGateExceeded,
    LicensePolicyExceeded,
    SbomqsThresholdExceeded,
    ScanEngineUnavailable,
    VulnerabilityThresholdExceeded,
)
from cra_evidence_cli.local.annotations import (
    github_annotations,
    github_step_summary,
    gitlab_codequality,
    resolve_mode,
)
from cra_evidence_cli.local.enrich import (
    apply_cve_alias_enrichment,
    feed_freshness_status,
    fetch_epss_scores,
    fetch_kev_catalog,
)
from cra_evidence_cli.local.inventory_coverage import (
    STATUS_REPORTED,
    STATUS_UNINTERPRETABLE,
    declared_unresolved_summary,
    only_dependency_graph_gaps,
    read_inventory_coverage,
)
from cra_evidence_cli.local.models import (
    CoverageSource,
    LocalCheckResult,
    UnassessedPackage,
    components_for_vulnerability_review,
    identifier_coverage,
    partition_by_applicability,
)
from cra_evidence_cli.local.osv import OSVClient, OSVClientError
from cra_evidence_cli.local.policy import ignored_set, load_policy
from cra_evidence_cli.local.report import print_text_report, render
from cra_evidence_cli.local.sbom import (
    SBOMParseError,
    load_sbom,
    read_sbom_graph_observations,
    read_sbom_observations,
)
from cra_evidence_cli.local.scanner import GrypeLocalScanner
from cra_evidence_cli.local.signal import assert_no_cra_pass, build_dimensions, mark_stale_sources
from cra_evidence_cli.local.version_applicability import POLICY as APPLICABILITY_POLICY
from cra_evidence_cli.local.vex import VexParseError, apply_vex, load_vex
from cra_evidence_cli.sbom_generator import (
    SBOMGenerationError,
    SBOMGenerationResult,
    cleanup_generated_sbom,
    generate_sbom_from_directory,
    generate_sbom_from_image,
    get_embedded_syft_version,
)
from cra_evidence_cli.sbomqs_check import run_sbomqs

console = Console()


def _split_csv(value: str | None) -> list[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def _validate_output_destinations(
    destinations: list[tuple[str, Path]], inputs: list[tuple[str, Path]] | None = None
) -> None:
    if not destinations:
        return
    resolved_paths: dict[Path, str] = {}
    file_ids: dict[tuple[int, int], str] = {}
    input_paths: dict[Path, str] = {}
    input_file_ids: dict[tuple[int, int], str] = {}
    for name, path in inputs or []:
        try:
            resolved = path.resolve(strict=False)
        except (OSError, RuntimeError):
            msg = f"Could not resolve the {name} input path."
            raise click.UsageError(msg) from None
        input_paths.setdefault(resolved, name)
        try:
            stat_result = path.stat()
        except FileNotFoundError:
            stat_result = None
        except OSError:
            msg = f"Could not inspect the {name} input path."
            raise click.UsageError(msg) from None
        if stat_result is not None:
            input_file_ids.setdefault((stat_result.st_dev, stat_result.st_ino), name)

    for name, path in destinations:
        try:
            resolved = path.resolve(strict=False)
        except (OSError, RuntimeError):
            msg = f"Could not resolve the {name} output path."
            raise click.UsageError(msg) from None

        previous = resolved_paths.get(resolved)
        if previous is not None:
            msg = f"The {previous} and {name} outputs must use different paths."
            raise click.UsageError(msg)
        for previous_path, previous_name in resolved_paths.items():
            if resolved in previous_path.parents or previous_path in resolved.parents:
                msg = (
                    f"The {previous_name} and {name} output paths must not contain one another."
                )
                raise click.UsageError(msg)
        input_name = input_paths.get(resolved)
        if input_name is not None:
            msg = f"The {name} output must not overwrite the {input_name} input."
            raise click.UsageError(msg)

        try:
            stat_result = path.stat()
        except FileNotFoundError:
            stat_result = None
        except OSError:
            msg = f"Could not inspect the {name} output path."
            raise click.UsageError(msg) from None

        if stat_result is not None:
            identity = (stat_result.st_dev, stat_result.st_ino)
            previous = file_ids.get(identity)
            if previous is not None:
                msg = f"The {previous} and {name} outputs must use different files."
                raise click.UsageError(msg)
            input_name = input_file_ids.get(identity)
            if input_name is not None:
                msg = f"The {name} output must not overwrite the {input_name} input."
                raise click.UsageError(msg)
            file_ids[identity] = name
        resolved_paths[resolved] = name


@click.command("check")
@click.argument("path", required=False, type=click.Path(path_type=Path), default=Path("."))
@click.option("--image", help="Container image reference to scan.")
@click.option("--sbom", "sbom_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--offline",
    is_flag=True,
    help="Use only a supplied JSON SBOM and the local Grype database; make no network requests.",
)
@click.option("--baseline", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--scan-timeout",
    type=click.IntRange(min=1),
    default=300,
    show_default=True,
    help="Maximum seconds for the local Grype matching subprocess.",
)
@click.option(
    "--fail-on",
    type=click.Choice(["critical", "high", "medium", "known-exploited"], case_sensitive=False),
)
@click.option(
    "--fail-on-new",
    type=click.Choice(["critical", "high", "medium", "any"], case_sensitive=False),
    help="With --baseline: fail only on vulnerabilities introduced since the baseline.",
)
@click.option(
    "--deny-license",
    default="",
    help="Comma-separated SPDX license IDs to fail on (exit 16), e.g. AGPL-3.0-only,GPL-3.0-only.",
)
@click.option(
    "--sbom-quality",
    is_flag=True,
    help="Score the SBOM with sbomqs (BSI TR-03183-2 v2) when the binary is installed.",
)
@click.option(
    "--fail-on-score",
    type=click.IntRange(0, 100),
    help="Fail (exit 14) if the sbomqs quality score is below N. Implies --sbom-quality.",
)
@click.option(
    "--strict",
    is_flag=True,
    help="Fail on unknown, stale, or unavailable sources, or an incomplete Grype assessment.",
)
@click.option(
    "--vex",
    "vex_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="OpenVEX/CSAF document; suppress not_affected (with justification)/fixed "
    "findings before gates.",
)
@click.option(
    "--policy-file",
    "policy_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Policy file of defaults (default: auto-load .cra/check.yaml). "
    "Explicit flags override it.",
)
@click.option(
    "--annotations",
    type=click.Choice(["github", "gitlab", "auto"], case_sensitive=False),
    help="Emit PR/MR inline annotations (output formatting only; does not change exit codes).",
)
@click.option(
    "--annotations-file",
    "annotations_file",
    type=click.Path(dir_okay=False, path_type=Path),
    help="GitLab Code Quality report path (default gl-code-quality-report.json).",
)
@click.option(
    "--sbom-output",
    "sbom_output",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Also write a copy of the generated SBOM here (no-op when --sbom is supplied).",
)
@click.option(
    "--output",
    "output_opt",
    type=click.Choice(["text", "json", "sarif", "markdown"], case_sensitive=False),
    help="Report format for this run; overrides the group-level --output.",
)
@click.option(
    "--output-file",
    "-o",
    "output_file",
    type=click.Path(dir_okay=False, path_type=Path),
    help=(
        "Write the machine-readable report to this file; the human summary still prints to stdout."
    ),
)
@click.option(
    "--json-output",
    "json_output",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Also write the JSON report to this path, regardless of --output (one scan, many files).",
)
@click.option(
    "--sarif-output",
    "sarif_output",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Also write the SARIF report to this path, regardless of --output.",
)
@click.option(
    "--markdown-output",
    "markdown_output",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Also write the Markdown report to this path, regardless of --output.",
)
@click.option(
    "-v",
    "--verbose",
    "verbose_opt",
    is_flag=True,
    help="Show reviewed dimensions, the coverage denominator, and what the "
    "snapshot cannot tell you. The default output is concise.",
)
@click.pass_context
def check(
    ctx: click.Context,
    path: Path,
    image: str | None,
    sbom_file: Path | None,
    baseline: Path | None,
    scan_timeout: int,
    fail_on: str | None,
    fail_on_new: str | None,
    deny_license: str,
    sbom_quality: bool,
    fail_on_score: int | None,
    strict: bool,
    vex_file: Path | None,
    policy_file: Path | None,
    annotations: str | None,
    annotations_file: Path | None,
    sbom_output: Path | None,
    output_file: Path | None,
    json_output: Path | None,
    sarif_output: Path | None,
    markdown_output: Path | None,
    output_opt: str | None = None,
    verbose_opt: bool = False,
    offline: bool = False,
) -> None:
    """Run a client-side security check without an API key."""
    # Only a PATH the user actually typed on the command line counts as an input
    # mode; the default "." (or a directly-invoked callback) does not.
    explicit_path = ctx.get_parameter_source("path") == ParameterSource.COMMANDLINE
    if sum(1 for item in (bool(image), bool(sbom_file), explicit_path) if item) > 1:
        msg = "Use only one input mode: PATH, --image, or --sbom."
        raise click.UsageError(msg)
    if offline and (sbom_file is None or image is not None or explicit_path):
        msg = "--offline requires --sbom; it does not generate SBOMs or fetch images."
        raise click.UsageError(msg)
    if offline and sbom_output is not None:
        msg = "--offline does not support --sbom-output because it does not generate an SBOM."
        raise click.UsageError(msg)

    # Policy file supplies defaults; explicit CLI flags (and env vars) override it.
    policy = load_policy(policy_file)
    fail_on = _effective(ctx, "fail_on", fail_on, policy.fail_on if policy else None)
    fail_on_new = _effective(
        ctx, "fail_on_new", fail_on_new, policy.fail_on_new if policy else None
    )
    fail_on_score = _effective(
        ctx, "fail_on_score", fail_on_score, policy.fail_on_score if policy else None
    )
    sbom_quality = _effective(
        ctx, "sbom_quality", sbom_quality, policy.sbom_quality if policy else None
    )
    if _source_is_default(ctx, "deny_license") and policy and policy.deny_license:
        deny_license_list = list(policy.deny_license)
    else:
        deny_license_list = _split_csv(deny_license)
    if vex_file is None and policy and policy.vex:
        vex_file = Path(policy.vex)
        if not vex_file.exists():
            msg = f"Policy 'vex' path does not exist: {vex_file} (from {policy.source_path})"
            raise click.UsageError(msg)
    ignore_ids = ignored_set(policy)

    if fail_on_new and not baseline:
        msg = "--fail-on-new requires --baseline."
        raise click.UsageError(msg)
    sbom_quality = bool(sbom_quality) or fail_on_score is not None
    if offline and sbom_quality:
        msg = (
            "--offline does not support sbomqs; remove --sbom-quality/--fail-on-score "
            "or run online."
        )
        raise click.UsageError(msg)

    verbose = verbose_opt or bool(ctx.obj.get("verbose"))
    # The subcommand-level --output wins over the group-level one.
    output_format = output_opt or ctx.obj["config"].output_format

    destinations = [
        (name, value)
        for name, value in (
            ("report", output_file),
            ("JSON report", json_output),
            ("SARIF report", sarif_output),
            ("Markdown report", markdown_output),
        )
        if value is not None
    ]
    if sbom_output is not None and sbom_file is None:
        destinations.append(("generated SBOM", sbom_output))
    annotation_mode = resolve_mode(annotations) if annotations else "none"
    if annotation_mode == "gitlab":
        destinations.append(
            ("GitLab annotation report", annotations_file or Path("gl-code-quality-report.json"))
        )
    elif annotation_mode == "github":
        step_summary = os.getenv("GITHUB_STEP_SUMMARY")
        if step_summary:
            destinations.append(("GitHub step summary", Path(step_summary)))
    inputs = [
        (name, source)
        for name, source in (
            ("SBOM", sbom_file),
            ("VEX", vex_file),
            ("baseline", baseline),
            ("policy", policy.source_path if policy else None),
        )
        if source is not None
    ]
    _validate_output_destinations(destinations, inputs)

    try:
        result = run_local_check(
            target_path=path,
            image=image,
            sbom_file=sbom_file,
            baseline=baseline,
            scan_timeout=scan_timeout,
            strict=strict,
            sbom_quality=sbom_quality,
            verbose=verbose,
            vex_file=vex_file,
            ignore_ids=ignore_ids,
            sbom_output=sbom_output,
            offline=offline,
        )
    except (SBOMGenerationError, SBOMParseError, OSVClientError, ScanEngineUnavailable) as exc:
        if isinstance(exc, ScanEngineUnavailable):
            click.echo(f"Error: {exc}", err=True)
            sys.exit(exc.exit_code)
        raise click.ClickException(str(exc)) from exc
    except VexParseError as exc:
        msg = f"VEX parse error: {exc}"
        raise click.ClickException(msg) from exc

    # Surface KEV findings suppressed by VEX loudly - never let VEX hide an exploited vuln.
    for record in result.suppressions:
        if record.get("kev_conflict"):
            click.echo(
                f"Warning: VEX suppressed a known-exploited (KEV) finding: {record['vuln_id']} "
                f"({record['status']})",
                err=True,
            )

    # Evaluate the gate before rendering: the reports state the actual exit
    # code, so a failing run must not carry the exit-0 wording. _enforce_gate
    # only raises; the exit itself happens after every report is written.
    gate_error: CRAEvidenceError | None = None
    try:
        _enforce_gate(
            result,
            fail_on,
            strict,
            deny_license=deny_license_list,
            fail_on_new=fail_on_new,
            fail_on_score=fail_on_score,
        )
    except CRAEvidenceError as exc:
        gate_error = exc
    exit_code = gate_error.exit_code if gate_error is not None else 0
    if gate_error is not None and exit_code == 30:
        result.gate_reason = str(gate_error)

    machine = render(result, output_format, verbose=verbose, exit_code=exit_code)
    if output_file is not None:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text(machine)
        click.echo(render(result, "text", verbose=verbose, exit_code=exit_code))
        click.echo(f"Wrote {output_format} report to {output_file}", err=True)
    elif output_format == "text" and console.is_terminal:
        print_text_report(console, result, verbose=verbose, exit_code=exit_code)
    else:
        click.echo(machine)

    _write_reports(
        result,
        json_output=json_output,
        sarif_output=sarif_output,
        markdown_output=markdown_output,
        verbose=verbose,
        exit_code=exit_code,
    )

    if annotations:
        # Annotations are output formatting only: a failure here (e.g. an
        # unwritable report path) must never change the exit code or mask a
        # vulnerability gate. Swallow and warn; the gate outcome decides the exit.
        try:
            _emit_annotations(result, annotations, annotations_file)
        except Exception as exc:  # noqa: BLE001
            click.echo(f"Warning: failed to emit {annotations} annotations: {exc}", err=True)

    if gate_error is not None:
        click.echo(f"Error: {gate_error}", err=True)
        sys.exit(exit_code)


def _source_is_default(ctx: click.Context, name: str) -> bool:
    return ctx.get_parameter_source(name) == ParameterSource.DEFAULT


def _effective(ctx: click.Context, name: str, cli_value: Any, policy_value: Any) -> Any:
    """Explicit CLI/env value wins; otherwise fall back to the policy value."""
    if _source_is_default(ctx, name) and policy_value is not None:
        return policy_value
    return cli_value


def _emit_annotations(result: LocalCheckResult, choice: str, annotations_file: Path | None) -> None:
    import os

    mode = resolve_mode(choice)
    if mode == "github":
        commands = github_annotations(result)
        if commands:
            click.echo(commands)
        step_summary_path = os.getenv("GITHUB_STEP_SUMMARY")
        if step_summary_path:
            with open(step_summary_path, "a", encoding="utf-8") as handle:
                handle.write(github_step_summary(result) + "\n")
    elif mode == "gitlab":
        report = gitlab_codequality(result)
        target = annotations_file or Path("gl-code-quality-report.json")
        # CI side-output: unlike the report artifacts it does not create missing
        # parent dirs. A write failure here is caught and warned by the caller so
        # it can never mask a vulnerability gate.
        target.write_text(json.dumps(report, indent=2))
        click.echo(f"Wrote GitLab Code Quality report to {target}", err=True)
    else:
        click.echo(
            "No CI provider detected for --annotations auto; skipping annotations.", err=True
        )


def _write_reports(
    result: LocalCheckResult,
    *,
    json_output: Path | None,
    sarif_output: Path | None,
    markdown_output: Path | None,
    verbose: bool = False,
    exit_code: int = 0,
) -> None:
    """Write extra report files in fixed formats, independent of --output.

    A single scan can yield several artifacts in one pass (for example SARIF for
    code scanning plus JSON for archival), so a job no longer has to re-run the
    check once per format. Files are written before the process exits so a
    failing gate still leaves the artifacts on disk.
    """
    for output_path, report_format in (
        (json_output, "json"),
        (sarif_output, "sarif"),
        (markdown_output, "markdown"),
    ):
        if output_path is None:
            continue
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            render(result, report_format, verbose=verbose, exit_code=exit_code),
            encoding="utf-8",
        )
        click.echo(f"Wrote {report_format} report to {output_path}", err=True)


def _snapshot_input(source: Path, destination: Path) -> str:
    digest = hashlib.sha256()
    with source.open("rb") as input_file, destination.open("xb") as snapshot:
        while chunk := input_file.read(1024 * 1024):
            snapshot.write(chunk)
            digest.update(chunk)
    return digest.hexdigest()


def run_local_check(
    target_path: Path,
    image: str | None,
    sbom_file: Path | None,
    baseline: Path | None,
    strict: bool,
    sbom_quality: bool = False,
    verbose: bool = False,
    vex_file: Path | None = None,
    ignore_ids: set[str] | None = None,
    sbom_output: Path | None = None,
    scan_timeout: int = 300,
    offline: bool = False,
) -> LocalCheckResult:
    generated_sbom = None
    target_type = "directory"
    target = str(target_path)
    if offline and (sbom_file is None or image is not None):
        msg = "--offline requires a supplied JSON SBOM; generation and image fetching are disabled."
        raise SBOMGenerationError(msg)
    if sbom_file:
        sbom_path = sbom_file
        target_type = "sbom"
        target = str(sbom_file)
    elif image:
        generated_sbom = generate_sbom_from_image(image, verbose=verbose)
        sbom_path = generated_sbom.file_path
        target_type = "image"
        target = image
    else:
        generated_sbom = generate_sbom_from_directory(str(target_path), verbose=verbose)
        sbom_path = generated_sbom.file_path

    try:
        try:
            snapshots = tempfile.TemporaryDirectory(prefix="cra-evidence-check-")
        except OSError as exc:
            msg = f"Could not create the private scan directory: {exc}"
            raise SBOMParseError(msg) from exc
        with snapshots as private:
            sbom_snapshot = Path(private) / "sbom.json"
            try:
                sbom_digest = _snapshot_input(sbom_path, sbom_snapshot)
            except OSError as exc:
                message = f"Could not copy {sbom_path} to temporary storage: {exc.strerror or exc}"
                raise SBOMParseError(message) from exc
            vex_snapshot = None
            if vex_file is not None:
                vex_snapshot = Path(private) / "vex.json"
                try:
                    vex_digest = _snapshot_input(vex_file, vex_snapshot)
                except OSError as exc:
                    message = f"Could not copy {vex_file}: {exc.strerror or exc}"
                    raise VexParseError(message) from exc
            result = _run_local_check_on_sbom(
                sbom_path=sbom_snapshot,
                original_path=sbom_path,
                generated_sbom=generated_sbom,
                target=target,
                target_type=target_type,
                target_path=target_path,
                baseline=baseline,
                strict=strict,
                sbom_quality=sbom_quality,
                vex_file=vex_snapshot,
                ignore_ids=ignore_ids,
                sbom_output=sbom_output,
                scan_timeout=scan_timeout,
                offline=offline,
            )
            result.sbom_path = sbom_path
            result.provenance["sbom_path"] = str(sbom_path)
            result.provenance["sbom_sha256"] = sbom_digest
            if vex_snapshot is not None:
                result.provenance["vex_sha256"] = vex_digest
            return result
    finally:
        # Generated SBOMs live in a private temporary directory; remove it once
        # the check is done (success or failure) so runs do not accumulate
        # temp directories. User-supplied --sbom files are never touched.
        if generated_sbom is not None:
            cleanup_generated_sbom(generated_sbom.file_path)


def _run_local_check_on_sbom(
    *,
    sbom_path: Path,
    original_path: Path | None = None,
    generated_sbom: SBOMGenerationResult | None,
    target: str,
    target_type: str,
    target_path: Path,
    baseline: Path | None,
    strict: bool,
    sbom_quality: bool,
    vex_file: Path | None,
    ignore_ids: set[str] | None,
    sbom_output: Path | None,
    scan_timeout: int = 300,
    offline: bool = False,
) -> LocalCheckResult:
    if offline and sbom_quality:
        msg = "--offline does not support sbomqs."
        raise SBOMGenerationError(msg)
    if generated_sbom is not None and target_type == "directory":
        if generated_sbom.component_count == 0:
            declared = _generated_declared_unresolved(sbom_path)
            if declared is not None:
                msg = (
                    f"No packages were resolved under {target_path}. {declared} "
                    "Pass an SBOM with --sbom or an image with --image to check "
                    "the installed packages instead."
                )
                raise SBOMGenerationError(msg)
            msg = (
                f"No dependency manifests or SBOM found under {target_path}. "
                "check looks for package manifests and lockfiles (for example "
                "requirements.txt, poetry.lock, package-lock.json, go.mod, "
                "pom.xml, Cargo.lock, Gemfile.lock) and installed-package "
                "metadata. Point check at a project directory, or pass an SBOM "
                "with --sbom or an image with --image."
            )
            raise SBOMGenerationError(msg)

    # Keep a copy of the generated SBOM as a CI artifact (no-op for user-supplied --sbom).
    if sbom_output is not None:
        if generated_sbom is None:
            click.echo(
                "--sbom-output ignored: the SBOM was supplied with --sbom, not generated.",
                err=True,
            )
        else:
            sbom_output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(sbom_path, sbom_output)
            click.echo(f"Wrote generated SBOM copy to {sbom_output}", err=True)

    components, raw_sbom = load_sbom(sbom_path, display_path=original_path)
    id_coverage = identifier_coverage(components)
    observations = read_sbom_observations(raw_sbom, components)
    graph_observations = read_sbom_graph_observations(raw_sbom)
    inventory = read_inventory_coverage(raw_sbom)
    if inventory.status == STATUS_UNINTERPRETABLE:
        click.echo(
            "Warning: the SBOM inventory coverage statement could not be interpreted "
            f"({inventory.detail}); it is not shown.",
            err=True,
        )
    elif inventory.status == STATUS_REPORTED and inventory.total:
        detail = (
            "; dependency targets are ambiguous or missing. Package entries are retained "
            "and no dependency edges were guessed."
            if only_dependency_graph_gaps(inventory.counts)
            else " for files whose packages may be missing from the SBOM; the vulnerability "
            "counts do not cover them."
        )
        click.echo(
            f"Warning: the SBOM generator reported {inventory.total} coverage-gap entries{detail}",
            err=True,
        )
    coverage: list[CoverageSource] = []
    sources_consulted: set[str] = set()
    assessment_components = components_for_vulnerability_review(components)
    scanner_options = {"offline": True} if offline else {}
    scanner = GrypeLocalScanner(timeout=scan_timeout, **scanner_options)
    findings = []
    unassessed: list[UnassessedPackage] = []
    measured_unassessed: list[UnassessedPackage] | None = None
    engine = "none"
    if not assessment_components:
        detail = (
            "Only inventory components were supplied. No software components were assessed."
            if components else "The SBOM has no component entries."
        )
        coverage.extend(
            [
                CoverageSource("software-scope", "skipped", detail=detail),
                CoverageSource("grype-db", "skipped", detail=detail),
                CoverageSource("osv.dev", "skipped", detail=detail),
                CoverageSource(
                    "cisa-kev", "skipped", detail="No vulnerability assessment was run."
                ),
                CoverageSource(
                    "first-epss", "skipped", detail="No vulnerability assessment was run."
                ),
            ]
        )
    elif scanner.is_available():
        try:
            findings, source = scanner.scan_sbom(sbom_path)
            coverage.append(source)
            unassessed = source.unassessed_packages
            measured_unassessed = unassessed
            sources_consulted.add("grype")
            engine = "grype-local"
            if source.status == "partial":
                click.echo(
                    "Warning: the vulnerability assessment is incomplete; "
                    "valid findings are retained.",
                    err=True,
                )
            if any(package.malformed_detail for package in unassessed):
                click.echo(
                    "Warning: the scan engine returned malformed details for packages it "
                    "could not check; those details are not shown.",
                    err=True,
                )
        except ScanEngineUnavailable as exc:
            detail = str(exc).replace(str(sbom_path), str(original_path or sbom_path))
            reason = (detail.splitlines() or ["no detail"])[0][:200]
            if offline:
                raise ScanEngineUnavailable(reason) from exc
            click.echo(
                f"Warning: local matcher failed ({reason}); attempting an OSV.dev "
                "fallback. This may use the network and results may differ.",
                err=True,
            )
            coverage.append(CoverageSource("grype-db", "unavailable", detail=detail))
            findings, source = OSVClient().query_components(components)
            coverage.append(source)
            if source.status != "skipped":
                sources_consulted.add("osv.dev")
                engine = "osv-online"
    else:
        if offline:
            reason = (scanner.unavailable_reason().splitlines() or ["no detail"])[0][:200]
            msg = f"Offline matching is unavailable ({reason}); use a supported local engine."
            raise ScanEngineUnavailable(msg)
        # Never downgrade silently. Stock Grype, an unstamped build and an older
        # CRA Evidence engine without SBOM generation are all rejected as product
        # engines, and a user who has one of those installed would otherwise see
        # no reason why the local matcher was skipped.
        reason = (scanner.unavailable_reason().splitlines() or ["no detail"])[0][:200]
        click.echo(
            f"Warning: local matcher unavailable ({reason}); attempting an OSV.dev "
            "fallback. This may use the network and results may differ.",
            err=True,
        )
        findings, source = OSVClient().query_components(components)
        coverage.append(source)
        if source.status != "skipped":
            sources_consulted.add("osv.dev")
            engine = "osv-online"

    if assessment_components and engine == "none":
        detail = "No vulnerability source assessed a software component."
        coverage.extend(
            [
                CoverageSource("software-scope", "skipped", detail=detail),
                CoverageSource(
                    "cisa-kev", "skipped", detail="No vulnerability assessment was run."
                ),
                CoverageSource(
                    "first-epss", "skipped", detail="No vulnerability assessment was run."
                ),
            ]
        )

    # Indicative candidates rest on a missing or contradictory component version.
    # They are set aside before enrichment and every gate, so they are never
    # counted or flagged as exploited.
    findings, indicative_findings = partition_by_applicability(findings)

    cves = set().union(*(finding.cve_aliases for finding in findings)) if findings else set()
    if engine == "grype-local":
        for finding in findings:
            if (
                finding.known_exploited is True
                and "grype-db" not in finding.known_exploited_sources
            ):
                finding.known_exploited_sources.append("grype-db")
    grype_kev_findings = [
        finding for finding in findings if "grype-db" in finding.known_exploited_sources
    ]
    gate_notes: list[str] = []
    if offline and engine != "none":
        coverage.extend(
            [
                CoverageSource(
                    "cisa-kev",
                    "skipped",
                    detail="Not queried in offline mode.",
                    reason="offline",
                ),
                CoverageSource(
                    "first-epss",
                    "skipped",
                    detail="Not queried in offline mode.",
                    reason="offline",
                ),
            ]
        )
    elif engine != "none":
        try:
            kev_cves, kev_source = fetch_kev_catalog()
            complete = (
                kev_source.catalog_complete is True
                and feed_freshness_status(kev_source.as_of, 7) == "fresh"
            )
            apply_cve_alias_enrichment(findings, kev_cves=kev_cves, complete_kev=complete)
            cisa_missing = sorted(
                {
                    cve
                    for finding in grype_kev_findings
                    if finding.cve_aliases.isdisjoint(kev_cves)
                    for cve in finding.cve_aliases
                    if cve not in kev_cves
                }
            )
            if cisa_missing:
                shown = ", ".join(cisa_missing[:5]) + ("…" if len(cisa_missing) > 5 else "")
                gate_notes.append(
                    f"Grype reported KEV for {len(cisa_missing)} CVE alias(es) absent from the "
                    f"retrieved CISA catalog (as of {kev_source.as_of or 'unknown'}): {shown}. "
                    "The finding retains the Grype observation. Only a positive from a qualified "
                    "source triggers the KEV gate."
                )
            coverage.append(kev_source)
            sources_consulted.add("cisa-kev")
        except (httpx.HTTPError, ValueError) as exc:
            coverage.append(CoverageSource("cisa-kev", "unavailable", detail=str(exc)))
        try:
            epss_scores, epss_source = fetch_epss_scores(cves)
            apply_cve_alias_enrichment(findings, epss_scores=epss_scores)
            coverage.append(epss_source)
            sources_consulted.add("first-epss")
        except (httpx.HTTPError, ValueError) as exc:
            coverage.append(CoverageSource("first-epss", "unavailable", detail=str(exc)))

    # VEX suppression - runs after KEV/EPSS enrichment so kev_conflict is accurate,
    # and before gating. Suppressed findings are recorded, not silently dropped.
    suppressions: list[dict[str, Any]] = []
    if vex_file is not None:
        kept, records = apply_vex(findings, load_vex(vex_file))
        findings = kept
        suppressions = [record.to_dict() for record in records]

    # Policy ignore-list: tag (never drop) so the finding is still shown but not gated.
    if ignore_ids:
        wanted = {item.upper() for item in ignore_ids}
        for finding in findings:
            ids = {finding.id.upper()} | finding.cve_aliases
            if ids & wanted:
                finding.ignored_by_policy = True

    quality = None
    if sbom_quality:
        try:
            qs = run_sbomqs(sbom_path)
            quality = {
                "score": round(qs.score_out_of_100, 1),
                "components": qs.num_components,
                "weakest": [
                    f"{f.feature} {f.score:.0f}/{f.max_score:.0f}" for f in qs.worst_features
                ],
            }
            sources_consulted.add("sbomqs")
        except CRAEvidenceError as exc:
            detail = str(exc).replace(str(sbom_path), str(original_path or sbom_path))
            coverage.append(CoverageSource("sbomqs", "unavailable", detail=detail))

    mark_stale_sources(coverage)
    dimensions = build_dimensions(
        components,
        findings,
        coverage,
        sbom_quality=quality,
        indicative_count=len(indicative_findings),
    )
    assert_no_cra_pass(dimensions)
    syft_version = None
    if engine != "none":
        syft_version = (
            scanner.identity.syft_version
            if offline
            else get_embedded_syft_version()
        )
    provenance = {
        "engine": engine,
        "syft_version": _format_syft_version(syft_version),
        "sbom_path": str(sbom_path),
    }
    cyclonedx = isinstance(raw_sbom.get("components"), list)
    provenance["sbom_format"] = "CycloneDX" if cyclonedx else "SPDX"
    spec_version = raw_sbom.get("specVersion" if cyclonedx else "spdxVersion")
    if isinstance(spec_version, str) and spec_version.strip():
        provenance["sbom_spec_version"] = spec_version
    if offline:
        provenance["offline"] = True
    if generated_sbom is not None and sbom_output is not None:
        provenance["sbom_output"] = str(sbom_output)
    if engine == "grype-local":
        provenance["version_applicability_policy"] = APPLICABILITY_POLICY
    if quality is not None:
        provenance["sbom_quality"] = quality
    for source in coverage:
        provenance[source.source] = {"status": source.status, "as_of": source.as_of}
        if source.scan_descriptor is not None:
            provenance["matcher"] = source.scan_descriptor
        if source.reason is not None:
            provenance[source.source]["reason"] = source.reason
    result = LocalCheckResult(
        target=target,
        target_type=target_type,
        sbom_path=sbom_path,
        components=components,
        findings=findings,
        dimensions=dimensions,
        coverage=coverage,
        provenance=provenance,
        attributions=_attributions(sources_consulted),
        sources_consulted=sorted(sources_consulted),
        baseline=(
            _baseline_delta(baseline, findings, indicative_findings, unassessed)
            if baseline
            else None
        ),
        suppressions=suppressions,
        identifier_coverage=id_coverage,
        indicative_findings=indicative_findings,
        unassessed_packages=measured_unassessed,
        inventory_coverage=inventory,
        sbom_observations=observations,
        sbom_graph_observations=graph_observations,
        gate_notes=gate_notes,
    )
    if strict and any(
        source.source == "software-scope" and source.status == "skipped"
        for source in coverage
    ):
        result.provenance["strict_failure"] = "no software components were assessed"
    if strict and any(
        source.status in {"stale", "unavailable"}
        or (source.source in {"grype-db", "cisa-kev", "first-epss"} and source.status == "unknown")
        for source in coverage
    ):
        result.provenance["strict_failure"] = "unknown, stale, or unavailable source"
    if strict and any(
        source.source == "grype-db" and source.status == "partial" for source in coverage
    ):
        result.provenance["strict_failure"] = "incomplete vulnerability assessment"
    return result


def _generated_declared_unresolved(path: Path) -> str | None:
    """The generator's own list of unresolved manifests in an SBOM without packages."""
    try:
        data = json.loads(path.read_text())
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return declared_unresolved_summary(read_inventory_coverage(data))


SEVERITY_CODES = {"critical": 10, "high": 11, "medium": 12}


def _enforce_gate(
    result: LocalCheckResult,
    fail_on: str | None,
    strict: bool,
    deny_license: list[str] | None = None,
    fail_on_new: str | None = None,
    fail_on_score: int | None = None,
) -> None:
    if strict and any(
        source.source == "software-scope" and source.status == "skipped"
        for source in result.coverage
    ):
        msg = "Strict mode failed because no software components were assessed"
        raise ScanEngineUnavailable(msg)
    if strict and any(
        source.source == "grype-db" and source.status == "partial" for source in result.coverage
    ):
        msg = "Strict mode failed because the local vulnerability assessment is incomplete"
        raise ScanEngineUnavailable(msg)
    if strict and any(
        source.status in {"stale", "unavailable"}
        or (source.source in {"grype-db", "cisa-kev", "first-epss"} and source.status == "unknown")
        for source in result.coverage
    ):
        msg = "Strict mode failed because a consulted source is unknown, stale, or unavailable"
        raise ScanEngineUnavailable(msg)

    # Policy-ignored findings are shown in the report but excluded from every gate below.
    gated_findings = [f for f in result.findings if not f.ignored_by_policy]
    if fail_on and fail_on.lower() == "known-exploited":
        unaliased = [finding.id for finding in gated_findings if not finding.cve_aliases]
        if unaliased:
            shown = ", ".join(unaliased[:5]) + ("…" if len(unaliased) > 5 else "")
            result.gate_notes.append(
                f"{len(unaliased)} finding(s) have no CVE alias and are outside CISA's "
                f"CVE-keyed scope; they do not alone make this gate inconclusive: {shown}."
            )
        ignored_count = sum(1 for finding in result.findings if finding.ignored_by_policy)
        if ignored_count or result.suppressions or result.indicative_findings:
            result.gate_notes.append(
                "KEV gate exclusions: "
                f"policy ignored={ignored_count}, VEX suppressed={len(result.suppressions)}, "
                f"indicative={len(result.indicative_findings)}."
            )

    # License policy (exit 16) - reads the per-component licenses already parsed from the SBOM.
    if deny_license:
        denied = {item.upper() for item in deny_license}
        violations = sorted(
            {
                f"{component.name}:{lic}"
                for component in result.components
                for lic in component.licenses
                if lic.upper() in denied
            }
        )
        if violations:
            shown = ", ".join(violations[:5]) + ("…" if len(violations) > 5 else "")
            msg = f"{len(violations)} component license(s) match the deny policy: {shown}"
            raise LicensePolicyExceeded(msg)

    inconclusive_reasons: list[str] = []

    # SBOM quality (exit 14) - only when sbomqs actually ran.
    if fail_on_score is not None:
        quality = result.provenance.get("sbom_quality") or {}
        score = quality.get("score")
        if score is None:
            inconclusive_reasons.append(
                "sbomqs did not produce a score for the requested SBOM quality threshold"
            )
        elif score < fail_on_score:
            raise SbomqsThresholdExceeded(float(score), float(fail_on_score))

    # Severity / known-exploited gate (exit 10/11/12/17).
    if fail_on:
        fail_on = fail_on.lower()
        if fail_on == "known-exploited":
            qualified_hits = _qualified_kev_hits(result, gated_findings)
            if qualified_hits:
                raise KevGateExceeded(qualified_hits)
            kev_reason = _kev_negative_reason(
                result, require_cisa=any(f.cve_aliases for f in gated_findings)
            )
            if kev_reason:
                inconclusive_reasons.append(kev_reason)
        elif fail_on in SEVERITY_CODES:
            count = _count_at_or_above(gated_findings, fail_on)
            if count:
                raise VulnerabilityThresholdExceeded(fail_on, count, SEVERITY_CODES[fail_on])

    # "No new findings" ratchet (exit 10/11/12) - only the vulns introduced since the baseline.
    if fail_on_new and result.baseline:
        occurrences = result.baseline["new_occurrences"]
        new_findings = [
            finding for finding in gated_findings if _baseline_occurrence(finding) in occurrences
        ]
        level = fail_on_new.lower()
        if level == "any":
            if new_findings:
                msg = "new"
                raise VulnerabilityThresholdExceeded(msg, len(new_findings), 12)
        else:
            count = _count_at_or_above(new_findings, level)
            if count:
                msg = f"new {level}"
                raise VulnerabilityThresholdExceeded(msg, count, SEVERITY_CODES[level])

    if inconclusive_reasons:
        message = "The requested checks are inconclusive: " + "; ".join(
            inconclusive_reasons
        ) + "."
        raise CRAEvidenceError(message, exit_code=30)


def _qualified_kev_hits(result: LocalCheckResult, findings: list[Any]) -> int:
    sources = {source.source: source for source in result.coverage}
    grype = sources.get("grype-db")
    grype_descriptor = grype.scan_descriptor if grype else None
    captured = grype_descriptor.get("kev_captured") if isinstance(grype_descriptor, dict) else None
    input_digest = grype_descriptor.get("kev_input") if isinstance(grype_descriptor, dict) else None
    grype_positive_is_fresh = (
        isinstance(input_digest, str)
        and bool(input_digest)
        and feed_freshness_status(captured, 7) == "fresh"
    )
    cisa = sources.get("cisa-kev")
    cisa_positive_is_fresh = bool(
        cisa and cisa.status == "present" and feed_freshness_status(cisa.as_of, 7) == "fresh"
    )
    return sum(
        1
        for finding in findings
        if finding.known_exploited is True
        and (
            ("grype-db" in finding.known_exploited_sources and grype_positive_is_fresh)
            or ("cisa-kev" in finding.known_exploited_sources and cisa_positive_is_fresh)
        )
    )


def _kev_negative_reason(
    result: LocalCheckResult, *, require_cisa: bool = True
) -> str | None:
    sources = {source.source: source for source in result.coverage}
    cisa = sources.get("cisa-kev")
    if not require_cisa:
        cisa_reason = ""
    elif cisa is None:
        cisa_reason = "the CISA KEV catalog was unavailable"
    elif cisa.status != "present":
        cisa_reason = f"the CISA KEV catalog status is {cisa.status}"
    elif feed_freshness_status(cisa.as_of, 7) != "fresh":
        cisa_reason = "the CISA KEV catalog is stale or its date is unknown"
    elif cisa.catalog_complete is not True:
        cisa_reason = "the CISA KEV response did not establish a complete catalog"
    else:
        cisa_reason = ""

    engine = result.provenance.get("engine")
    software_scope = sources.get("software-scope")
    if software_scope is not None and software_scope.status == "skipped":
        match_reason = software_scope.detail or "the software assessment scope was skipped"
    elif not result.components:
        match_reason = "the SBOM has no assessed components"
    elif engine == "grype-local":
        grype = sources.get("grype-db")
        if result.unassessed_packages is None or result.unassessed_packages:
            match_reason = "local Grype left one or more packages unassessed"
        elif grype is None or grype.status != "present":
            match_reason = "local Grype matching coverage is not current and complete"
        else:
            match_reason = ""
    elif engine == "osv-online":
        osv = sources.get("osv.dev")
        if osv is None or osv.status != "present":
            match_reason = "OSV did not complete queries for the full software scope"
        else:
            match_reason = ""
    else:
        match_reason = "no supported complete vulnerability matching scope was established"

    reasons = [reason for reason in (cisa_reason, match_reason) if reason]
    if not reasons:
        return None
    return "a negative cannot be established because " + " and ".join(reasons)


def _count_at_or_above(findings: list[Any], severity: str) -> int:
    ranks = {"critical": 4, "high": 3, "medium": 2}
    threshold = ranks[severity]
    return sum(1 for finding in findings if finding.severity_rank >= threshold)


def _format_syft_version(version: str | None) -> str:
    if version is None:
        return "unavailable"
    return version


def _baseline_delta(
    path: Path | None,
    findings: list[Any],
    indicative: list[Any] | None = None,
    unassessed: list[UnassessedPackage] | None = None,
) -> dict[str, Any] | None:
    if not path:
        return None
    try:
        data = json.loads(path.read_text())
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        msg = f"Cannot read baseline report: {exc}"
        raise click.ClickException(msg) from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        msg = "Baseline report must contain a findings array."
        raise click.ClickException(msg)
    previous = data["findings"]
    for item in previous:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("id"), str)
            or not item["id"].strip()
        ):
            msg = "Each baseline finding must have a nonempty string id."
            raise click.ClickException(msg)
        for field in ("aliases", "cve_aliases"):
            values = item.get(field, [])
            if not isinstance(values, list) or any(
                not isinstance(value, str) or not value.strip() for value in values
            ):
                msg = f"Baseline {field} must be an array of nonempty strings."
                raise click.ClickException(msg)
        if any(field in item for field in ("package", "version", "purl")):
            if (
                not isinstance(item.get("package"), str)
                or not item["package"].strip()
                or "version" not in item
                or (item["version"] is not None and not isinstance(item["version"], str))
                or (item.get("purl") is not None and not isinstance(item["purl"], str))
                or (item.get("purl") is not None and not item["purl"].strip())
            ):
                msg = "Baseline finding has an invalid package identity."
                raise click.ClickException(msg)
    new_findings = [
        finding
        for finding in findings
        if not any(_baseline_matches(finding, item) for item in previous)
    ]
    absent = [
        item
        for item in previous
        if not any(_baseline_matches(finding, item) for finding in findings)
    ]
    # A vulnerability the baseline confirmed that is now only an indicative
    # candidate has not been fixed; its version can no longer be confirmed.
    reclassified = [
        item
        for item in absent
        if any(_baseline_matches(finding, item) for finding in indicative or [])
    ]
    # A package the engine could not assess contributes no findings, so a
    # baseline vulnerability on it is unknown, not fixed.
    not_reassessed: dict[str, set[str]] = {}
    removed = []
    for item in absent:
        if item in reclassified:
            continue
        reasons = {
            package.reason
            for package in unassessed or []
            if _same_package(package.name, package.version, package.purl, item)
        }
        if reasons:
            not_reassessed.setdefault(item["id"], set()).update(reasons)
        else:
            removed.append(item)
    # The lists are by vulnerability ID. An ID the baseline listed on several
    # packages is reported as removed only when no occurrence is unresolved.
    reclassified_ids = {item["id"] for item in reclassified}
    removed_ids = {item["id"] for item in removed} - reclassified_ids - set(not_reassessed)
    return {
        "new_vulnerabilities": sorted({finding.id for finding in new_findings}),
        "removed_vulnerabilities": sorted(removed_ids),
        "reclassified_vulnerabilities": sorted(reclassified_ids),
        "not_reassessed_vulnerabilities": sorted(not_reassessed),
        "not_reassessed_reasons": {
            key: sorted(not_reassessed[key]) for key in sorted(not_reassessed)
        },
        "new_occurrences": [_baseline_occurrence(finding) for finding in new_findings],
    }


def _baseline_occurrence(finding: Any) -> dict[str, Any]:
    return {
        "id": finding.id,
        "package": finding.package,
        "version": finding.version,
        "purl": finding.purl,
    }


def _baseline_matches(finding: Any, item: dict[str, Any]) -> bool:
    if "package" not in item:
        return finding.id.upper() == item["id"].upper()
    if not _same_package(finding.package, finding.version, finding.purl, item):
        return False
    current_ids = {value.upper() for value in (finding.id, *finding.aliases, *finding.cve_aliases)}
    previous_ids = {
        value.upper()
        for value in (item["id"], *item.get("aliases", []), *item.get("cve_aliases", []))
    }
    return bool(current_ids & previous_ids)


def _same_package(name: Any, version: Any, purl: Any, item: dict[str, Any]) -> bool:
    if "package" not in item or name != item["package"] or version != item["version"]:
        return False
    return not (purl and item.get("purl") and purl != item["purl"])


def _attributions(sources: set[str]) -> list[str]:
    lines = []
    if "grype" in sources:
        lines.append("Grype and Syft are Apache-2.0 projects from Anchore.")
        lines.append("EPSS and CISA KEV data may be included through the Grype vulnerability DB.")
    if "osv.dev" in sources:
        lines.append("OSV.dev records retain their originating database licenses and attribution.")
    if "cisa-kev" in sources:
        lines.append(
            "CISA Known Exploited Vulnerabilities catalog is consulted as CC0 data; "
            "no seal/logo used."
        )
    if "first-epss" in sources:
        lines.append("EPSS scores are provided by FIRST and require attribution when rendered.")
    return lines or ["No external vulnerability source was consulted."]


if __name__ == "__main__":
    sys.exit(check())
