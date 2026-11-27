"""Identity verification for the CRA Evidence Grype engine."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

_VERSION_TIMEOUT_SECONDS = 10
_SYFT_VERSION_PATTERN = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_SBOM_USAGE = "grype sbom SOURCE"
_SBOM_OFFLINE_FLAG = "--offline"


@contextmanager
def grype_environment(
    *, offline: bool = False, cache_dir: str | None = None
) -> Iterator[tuple[Path, dict[str, str]] | None]:
    """Yield an explicit config and minimal subprocess environment when offline."""
    if not offline:
        yield None
        return

    selected_cache = cache_dir or os.getenv("GRYPE_DB_CACHE_DIR")
    if not selected_cache:
        # Retain the cache provisioned by the CLI, or use the native Grype cache.
        cli_cache = Path.home() / ".cache" / "grype" / "db"
        native_root = Path(os.environ.get("XDG_CACHE_HOME", ""))
        if not native_root.is_absolute():
            native_root = (
                Path.home() / "Library" / "Caches" if sys.platform == "darwin"
                else Path.home() / ".cache"
            )
        selected_cache = str(
            cli_cache if (cli_cache / "6" / "vulnerability.db").is_file()
            else native_root / "grype" / "db"
        )
    selected_cache = str(Path(selected_cache).expanduser().resolve())
    db_config: dict[str, object] = {
        "auto-update": False,
        "validate-age": True,
        "max-allowed-built-age": "120h",
    }
    config = {
        "check-for-app-update": False,
        "db": db_config,
        "external-sources": {"enable": False},
    }
    db_config["cache-dir"] = selected_cache

    with tempfile.TemporaryDirectory(prefix="crae-grype-offline-") as tmp_dir:
        config_path = Path(tmp_dir) / "grype.yaml"
        config_path.write_text(json.dumps(config) + "\n", encoding="utf-8")
        config_path.chmod(0o600)
        # Do not inherit tool-specific settings or home/cwd config discovery.
        # Every invocation also passes this file with Grype's global -c flag.
        env = {
            key: os.environ[key]
            for key in ("PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR", "LANG", "LC_ALL")
            if key in os.environ
        }
        env["HOME"] = tmp_dir
        env["GRYPE_DB_CACHE_DIR"] = selected_cache
        yield config_path, env


@dataclass(frozen=True)
class EngineIdentity:
    path: str
    version: str
    syft_version: str


@dataclass(frozen=True)
class EngineInspection:
    identity: EngineIdentity | None
    reason: str


def _bundled_engine_path() -> Path:
    return Path(__file__).resolve().parent / "_engine" / "grype"


def _resolve_engine_path(path: str | None = None) -> tuple[str | None, str | None]:
    if path:
        return path, None

    configured = os.getenv("CRA_EVIDENCE_ENGINE")
    if configured:
        return configured, None

    bundled = _bundled_engine_path()
    if bundled.is_file():
        if not os.access(bundled, os.X_OK):
            return None, "the bundled engine is not executable"
        return str(bundled), None

    return shutil.which("grype"), None


def inspect_engine(
    path: str | None = None,
    *,
    offline: bool = False,
    cache_dir: str | None = None,
) -> EngineInspection:
    resolved, resolution_error = _resolve_engine_path(path)
    if resolution_error:
        return EngineInspection(None, resolution_error)
    if not resolved:
        return EngineInspection(None, "the CRA Evidence engine is not installed")

    try:
        with grype_environment(offline=offline, cache_dir=cache_dir) as settings:
            if settings is None:
                command = [resolved, "version", "--output", "json"]
                run_options = {}
            else:
                config_path, env = settings
                command = [resolved, "-c", str(config_path), "version", "--output", "json"]
                run_options = {"env": env}
            result = subprocess.run(  # noqa: S603
                command,
                capture_output=True,
                text=True,
                timeout=_VERSION_TIMEOUT_SECONDS,
                **run_options,
            )
    except (OSError, subprocess.SubprocessError) as exc:
        return EngineInspection(None, f"could not read engine identity: {exc}")

    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        return EngineInspection(None, detail or "engine identity command failed")

    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return EngineInspection(None, "engine identity output is not valid JSON")
    if not isinstance(payload, dict):
        return EngineInspection(None, "engine identity output is not a JSON object")

    if payload.get("application") != "grype":
        return EngineInspection(None, "the executable does not identify as Grype")

    version = str(payload.get("version") or "").strip()
    if not version.startswith("craevidence-"):
        return EngineInspection(None, "stock or unstamped Grype is not a supported engine")

    syft_version = str(payload.get("syftVersion") or "").strip().lstrip("v")
    if not _SYFT_VERSION_PATTERN.fullmatch(syft_version):
        return EngineInspection(None, "the embedded Syft version is missing or invalid")

    try:
        with grype_environment(offline=offline, cache_dir=cache_dir) as settings:
            if settings is None:
                command = [resolved, "sbom", "--help"]
                run_options = {}
            else:
                config_path, env = settings
                command = [resolved, "-c", str(config_path), "sbom", "--help"]
                run_options = {"env": env}
            capability = subprocess.run(  # noqa: S603
                command,
                capture_output=True,
                text=True,
                timeout=_VERSION_TIMEOUT_SECONDS,
                **run_options,
            )
    except (OSError, subprocess.SubprocessError) as exc:
        return EngineInspection(None, f"could not verify SBOM generation support: {exc}")
    capability_output = f"{capability.stdout}\n{capability.stderr}"
    if (
        capability.returncode != 0
        or _SBOM_USAGE not in capability_output
        or _SBOM_OFFLINE_FLAG not in capability_output
    ):
        return EngineInspection(
            None,
            "the installed CRA Evidence engine does not support the required "
            "SBOM generation options",
        )

    return EngineInspection(
        EngineIdentity(
            path=resolved,
            version=version,
            syft_version=syft_version,
        ),
        "",
    )


def engine_installation_message(reason: str) -> str:
    return (
        "A compatible CRA Evidence engine is required. Install this CLI from a "
        "supported platform wheel, use the CRA Evidence CLI container, or set "
        f"CRA_EVIDENCE_ENGINE to a verified engine path. Detected state: {reason}."
    )
