"""
Validate command for SBOM files.
"""

import asyncio
import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.markup import escape

from cra_evidence_cli.client import CRAEvidenceClient
from cra_evidence_cli.config import validate_config
from cra_evidence_cli.exceptions import CRAEvidenceError

console = Console()


@click.command("validate")
@click.option(
    "--sbom",
    "sbom_path",
    required=True,
    type=click.Path(exists=True, path_type=Path),
    help="Path to SBOM file to validate",
)
@click.pass_context
def validate_sbom_command(
    ctx: click.Context,
    sbom_path: Path,
) -> None:
    """Validate an SBOM file against the CRA Evidence ingestion pipeline."""
    config = ctx.obj["config"]

    try:
        validate_config(config)

        client = CRAEvidenceClient(config)

        result = asyncio.run(client.validate_sbom(sbom_path))
        valid = result.get("valid", False)

        if config.output_format == "json":
            console.print_json(json.dumps(result, indent=2))
            if not valid:
                sys.exit(1)
            return

        # Text output
        if valid:
            console.print("[bold green]Valid[/bold green]")
        else:
            console.print("[bold red]Invalid[/bold red]")

        fmt = result.get("format")
        serialization = result.get("serialization")
        spec = result.get("spec_version")
        if fmt or serialization or spec:
            console.print(
                f"Format: {fmt or 'unknown'}  "
                f"Serialization: {serialization or 'unknown'}  "
                f"Spec: {spec or 'unknown'}"
            )

        detected = result.get("detected") or {}
        if any(detected.get(key) for key in ("family", "serialization", "version")):
            console.print(
                "Detected: "
                f"{detected.get('family') or 'unknown'} "
                f"{detected.get('version') or 'unknown'} "
                f"{detected.get('serialization') or 'unknown'}"
            )

        accepted = result.get("accepted_versions") or []
        if accepted:
            console.print(f"Accepted versions: {', '.join(accepted)}")

        component_count = result.get("component_count")
        purl_pct = result.get("purl_coverage_pct")
        if component_count is not None:
            console.print(f"Packages: {component_count}  PURL coverage: {purl_pct}%")

        versionless = result.get("versionless_count", 0) or 0
        if versionless > 0:
            console.print(
                f"[yellow]Warning:[/yellow] {versionless} versionless package(s) "
                "will be skipped by scanner"
            )

        for warning in result.get("warnings") or []:
            console.print(f"[yellow]Warning:[/yellow] {warning}")

        for error in result.get("errors") or []:
            console.print(f"[red]Error:[/red] {error}")

        action = result.get("action")
        if action:
            console.print(f"Next step: {action}")

        if not valid:
            sys.exit(1)

    except CRAEvidenceError as e:
        console.print(f"[red]Error:[/red] {e}")
        if hasattr(e, "request_id") and e.request_id:
            console.print(f"[dim]Request ID: {e.request_id}[/dim]")
        sys.exit(e.exit_code)


@click.command("validate-local")
@click.option(
    "--sbom",
    "sbom_path",
    required=True,
    type=click.Path(path_type=Path, readable=False),
    help="Path to a CycloneDX or SPDX JSON SBOM",
)
@click.pass_context
def validate_local_sbom_command(ctx: click.Context, sbom_path: Path) -> None:
    """Validate a JSON SBOM against a bundled schema without account access."""
    from cra_evidence_cli.local.sbom_schema import validate_local_sbom

    output_format = ctx.obj["config"].output_format.lower()
    if output_format not in {"text", "json"}:
        message = "validate-local supports only --output text or --output json."
        raise click.UsageError(message, ctx)

    result = validate_local_sbom(sbom_path)
    exit_code = {"valid": 0, "invalid": 1, "unsupported": 2, "unavailable": 2}[result["status"]]
    if output_format == "json":
        click.echo(json.dumps(result, ensure_ascii=True, indent=2))
        if exit_code:
            sys.exit(exit_code)
        return

    status = result["status"]
    if status == "valid":
        console.print(
            f"[green]Valid[/green] {result['format']} JSON SBOM, version {result['spec_version']}."
        )
        console.print(
            "Schema validation does not assess inventory completeness or vulnerabilities."
        )
    elif status == "unsupported":
        console.print(
            "[yellow]Unsupported[/yellow] SBOM. Local JSON schemas cover "
            "CycloneDX 1.5, 1.6 and 1.7, and SPDX 2.3."
        )
        console.print("Use [bold]craevidence validate --sbom FILE[/bold] for account validation.")
    elif status == "unavailable":
        console.print("[red]Local validation unavailable.[/red]")
    else:
        console.print(f"[red]Invalid[/red] {result['format'] or 'SBOM'} JSON document.")

    error = result.get("error")
    if error:
        location = error["path"]
        shown_location = (
            escape(json.dumps(location, ensure_ascii=True)) if location else "document root"
        )
        console.print(f"Error at {shown_location}: {error['message']}")

    if exit_code:
        sys.exit(exit_code)
