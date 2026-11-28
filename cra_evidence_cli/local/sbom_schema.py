"""Offline validation for supported supplier SBOM JSON documents."""

from __future__ import annotations

import json
import os
import re
import stat
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from importlib.resources import files
from ipaddress import AddressValueError, IPv6Address
from pathlib import Path
from typing import Any
from urllib.parse import urljoin


class SchemaUnavailableError(Exception):
    """The bundled schema cannot be loaded or resolved locally."""


class _DuplicateJsonKeyError(ValueError):
    pass


class _NonJsonConstantError(ValueError):
    pass


class _UnassessableJsonNumberError(Exception):
    pass


_SCHEMAS = {
    ("cyclonedx", "1.5"): ("cyclonedx-1.5", "bom-1.5.schema.json"),
    ("cyclonedx", "1.6"): ("cyclonedx-1.6", "bom-1.6.schema.json"),
    ("cyclonedx", "1.7"): ("cyclonedx-1.7", "bom-1.7.schema.json"),
    ("spdx", "2.3"): ("spdx-2.3", "spdx-schema.json"),
}
_SIMPLE_HTTP_URL = re.compile(r"https?://[A-Za-z0-9][A-Za-z0-9.-]*(?:/[A-Za-z0-9._~/-]*)?")
MAX_SBOM_BYTES = 150 * 1024 * 1024


def _object_without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKeyError
        result[key] = value
    return result


def _reject_non_json_constant(_: str) -> None:
    raise _NonJsonConstantError


def _parse_json_number(value: str) -> Decimal:
    try:
        number = Decimal(value)
    except (InvalidOperation, OverflowError, ValueError) as exc:
        raise _UnassessableJsonNumberError from exc
    if not number.is_finite():
        raise _UnassessableJsonNumberError
    return number


def _canonical_json_key(value: Any) -> Any:
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, list):
        return ("array", tuple(_canonical_json_key(item) for item in value))
    if isinstance(value, dict):
        return (
            "object",
            frozenset((key, _canonical_json_key(item)) for key, item in value.items()),
        )
    return value


def _iri_format_character(match: re.Match[str]) -> str:
    character = match.group()
    codepoint = ord(character)
    if (codepoint & 0xFFFF) >= 0xFFFE or 0xE0000 <= codepoint < 0xE1000:
        return character
    # The IRI grammar accepts BMP representatives of RFC 3987's ucschar and iprivate.
    return "\ue000" if codepoint >= 0xF0000 else "\u00e9"


def _iri_ipv6_literal(match: re.Match[str]) -> str:
    try:
        address = IPv6Address(match[1])
    except AddressValueError:
        return match[0]
    # Keep the brackets so the IRI grammar still enforces their position.
    return f"[{address.exploded}]"


def _identity(document: object) -> tuple[str | None, str | None, str | None]:
    if not isinstance(document, dict):
        return None, None, "The JSON root must identify a supported SBOM format."

    has_cyclonedx = "bomFormat" in document
    has_spdx = "spdxVersion" in document
    if has_cyclonedx and has_spdx:
        return None, None, "The document contains conflicting format identifiers."

    if has_cyclonedx:
        version = document.get("specVersion")
        if document.get("bomFormat") != "CycloneDX":
            return None, None, "The JSON document is not a supported SBOM format."
        if not isinstance(version, str) or len(version) > 32:
            return "cyclonedx", None, "The CycloneDX version is missing or unsupported."
        if ("cyclonedx", version) not in _SCHEMAS:
            return "cyclonedx", version, "The CycloneDX version is not supported locally."
        return "cyclonedx", version, None

    if has_spdx:
        version = document.get("spdxVersion")
        if not isinstance(version, str) or len(version) > 32:
            return "spdx", None, "The SPDX version is missing or unsupported."
        output_version = version.removeprefix("SPDX-")
        if version != "SPDX-2.3":
            return "spdx", output_version, "The SPDX version is not supported locally."
        return "spdx", "2.3", None

    return None, None, "The JSON document does not identify a supported SBOM format."


def _load_json_resource(folder: Any, name: str) -> dict[str, Any]:
    try:
        data = json.loads(folder.joinpath(name).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SchemaUnavailableError from exc
    if not isinstance(data, dict):
        raise SchemaUnavailableError
    return data


@lru_cache(maxsize=4)
def _schema_and_registry(family: str, version: str) -> tuple[dict[str, Any], Any, Any]:
    from jsonschema import ValidationError, validators
    from referencing import Registry, Resource
    from referencing.exceptions import CannotDetermineSpecification

    selected = _SCHEMAS.get((family, version))
    if selected is None:
        raise SchemaUnavailableError

    directory, schema_name = selected
    folder = files("cra_evidence_cli.local").joinpath("schemas", directory)
    schema = _load_json_resource(folder, schema_name)
    root_uri = schema.get("$id") or schema.get("id")
    if not isinstance(root_uri, str):
        raise SchemaUnavailableError

    filenames = {
        "cyclonedx-1.5": ("spdx.schema.json", "jsf-0.82.schema.json"),
        "cyclonedx-1.6": ("spdx.schema.json", "jsf-0.82.schema.json"),
        "cyclonedx-1.7": (
            "spdx.schema.json",
            "jsf-0.82.schema.json",
            "cryptography-defs.schema.json",
        ),
        "spdx-2.3": (),
    }[directory]

    registry = Registry()
    resources = [(schema_name, schema)]
    resources.extend((name, _load_json_resource(folder, name)) for name in filenames)
    for name, contents in resources:
        try:
            resource = Resource.from_contents(contents)
        except CannotDetermineSpecification as exc:
            raise SchemaUnavailableError from exc
        registry = registry.with_resource(urljoin(root_uri, name), resource)
        identifier = contents.get("$id") or contents.get("id")
        if isinstance(identifier, str):
            registry = registry.with_resource(identifier, resource)

    base_validator = validators.validator_for(schema)
    base_type_checker = base_validator.TYPE_CHECKER

    def is_integer(_: Any, instance: Any) -> bool:
        if isinstance(instance, Decimal):
            return instance.is_finite() and instance == instance.to_integral_value()
        return base_type_checker.is_type(instance, "integer")

    def validate_format(validator: Any, name: str, instance: Any, schema: Any):
        # These complete ASCII HTTP(S) URLs are IRIs under RFC 3987 section 3.1.
        if name == "iri-reference" and isinstance(instance, str):
            if _SIMPLE_HTTP_URL.fullmatch(instance):
                return
            instance = re.sub(r"\[([A-Fa-f0-9:.]{2,45})\]", _iri_ipv6_literal, instance, count=1)
            instance = re.sub(r"[\U00010000-\U0010FFFF]", _iri_format_character, instance)
        yield from base_validator.VALIDATORS["format"](validator, name, instance, schema)

    def validate_unique_items(validator: Any, unique: bool, instance: Any, _: Any):
        if not unique or not validator.is_type(instance, "array"):
            return
        seen = set()
        for index, item in enumerate(instance):
            key = _canonical_json_key(item)
            if key in seen:
                yield ValidationError("The array contains duplicate items.", path=(index,))
                return
            seen.add(key)

    type_checker = base_validator.TYPE_CHECKER.redefine("integer", is_integer)
    validator_type = validators.extend(
        base_validator,
        {"format": validate_format, "uniqueItems": validate_unique_items},
        type_checker=type_checker,
    )
    return schema, registry, validator_type


def _pointer(path: Any) -> str:
    parts = [str(part).replace("~", "~0").replace("/", "~1") for part in path]
    return "" if not parts else "/" + "/".join(parts)


def _validation_message(error: Any) -> str:
    keyword = error.validator
    if keyword == "required":
        return "A required field is missing."
    if keyword == "additionalProperties":
        return "The document contains a field not allowed by this schema."
    if keyword == "uniqueItems":
        return "The array contains duplicate items."
    if keyword == "type":
        return "The field has the wrong JSON type."
    if keyword in {"enum", "const"}:
        return "The field has an unsupported value."
    if keyword == "format":
        return "The field has an invalid format."
    return "The field does not meet the schema requirements."


def _validation_path(error: Any) -> list[str | int]:
    path = list(error.absolute_path)
    if error.validator == "required" and isinstance(error.instance, dict):
        first_missing = next(
            (key for key in error.validator_value if key not in error.instance), None
        )
        if first_missing is not None:
            path.append(first_missing)
    elif (
        error.validator == "additionalProperties"
        and error.validator_value is False
        and isinstance(error.instance, dict)
    ):
        properties = error.schema.get("properties", {})
        patterns = error.schema.get("patternProperties", {})
        for key in error.instance:
            if key in properties:
                continue
            if any(re.search(pattern, key) for pattern in patterns):
                continue
            path.append(key)
            break
    return path


def _failure(
    status: str,
    family: str | None,
    version: str | None,
    path: str,
    message: str,
) -> dict[str, Any]:
    return {
        "status": status,
        "format": family,
        "spec_version": version,
        "error": {"path": path, "message": message},
    }


def _validate_local_sbom(path: Path) -> dict[str, Any]:
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return _failure("unavailable", None, None, "", "The SBOM path is not a regular file.")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = None
            if os.fstat(stream.fileno()).st_size > MAX_SBOM_BYTES:
                return _failure(
                    "unavailable", None, None, "", "The SBOM exceeds the 150 MiB limit."
                )
            raw = stream.read(MAX_SBOM_BYTES + 1)
        if len(raw) > MAX_SBOM_BYTES:
            return _failure("unavailable", None, None, "", "The SBOM exceeds the 150 MiB limit.")
    except OSError:
        return _failure("unavailable", None, None, "", "The SBOM file could not be read.")
    finally:
        if descriptor is not None:
            os.close(descriptor)

    try:
        text = raw.decode("utf-8-sig", errors="strict")
        if text.lstrip().startswith("<"):
            return _failure(
                "unsupported",
                None,
                None,
                "",
                "Local schema validation supports JSON only.",
            )
        document = json.loads(
            text,
            object_pairs_hook=_object_without_duplicate_keys,
            parse_constant=_reject_non_json_constant,
            parse_float=_parse_json_number,
            parse_int=_parse_json_number,
        )
    except UnicodeDecodeError:
        return _failure("invalid", None, None, "", "The file is not UTF-8 JSON.")
    except json.JSONDecodeError as exc:
        message = f"Invalid JSON at line {exc.lineno}, column {exc.colno}."
        return _failure("invalid", None, None, "", message)
    except _DuplicateJsonKeyError:
        return _failure("invalid", None, None, "", "The JSON document contains a duplicate key.")
    except _NonJsonConstantError:
        return _failure(
            "invalid", None, None, "", "The JSON document contains a non-standard number."
        )
    except _UnassessableJsonNumberError:
        return _failure(
            "unavailable", None, None, "", "A JSON number exceeds the validator's numeric range."
        )
    except ValueError:
        return _failure("invalid", None, None, "", "The JSON document contains an invalid value.")

    family, version, identity_error = _identity(document)
    if identity_error:
        return _failure("unsupported", family, version, "", identity_error)

    if family is None or version is None:
        message = "SBOM identity resolution was inconsistent"
        raise SchemaUnavailableError(message)
    try:
        schema, registry, validator_type = _schema_and_registry(family, version)
    except SchemaUnavailableError:
        return _failure(
            "unavailable",
            family,
            version,
            "",
            "The bundled schema could not be loaded.",
        )
    try:
        from jsonschema import FormatChecker
        from referencing.exceptions import Unresolvable

        validator = validator_type(schema, registry=registry, format_checker=FormatChecker())
        error = next(validator.iter_errors(document), None)
    except Unresolvable:
        return _failure(
            "unavailable",
            family,
            version,
            "",
            "The bundled schema reference is unavailable.",
        )
    if error is not None:
        return _failure(
            "invalid",
            family,
            version,
            _pointer(_validation_path(error)),
            _validation_message(error),
        )

    return {
        "status": "valid",
        "format": family,
        "spec_version": version,
        "error": None,
    }


def validate_local_sbom(path: Path) -> dict[str, Any]:
    """Validate strict JSON against a bundled schema without network access."""
    try:
        return _validate_local_sbom(path)
    except (MemoryError, RecursionError):
        return _failure(
            "unavailable",
            None,
            None,
            "",
            "Local validation exceeded the available resource limits.",
        )
