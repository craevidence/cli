# CRA Evidence CLI

[![PyPI](https://img.shields.io/pypi/v/craevidence)](https://pypi.org/project/craevidence/)
[![CI](https://github.com/craevidence/cli/actions/workflows/ci.yml/badge.svg)](https://github.com/craevidence/cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/craevidence/cli)](https://github.com/craevidence/cli/blob/main/LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)](https://github.com/craevidence/cli/blob/main/docs/installation.md)
[![Docker pulls](https://img.shields.io/docker/pulls/craevidence/cli)](https://hub.docker.com/r/craevidence/cli)

CLI tools for local software checks and [CRA Evidence](https://craevidence.com)
workflows.

![craevidence check scans an SBOM and gates CI on known-exploited vulnerabilities](https://raw.githubusercontent.com/craevidence/cli/main/docs/demo.gif)

Use local commands without an account, or account commands to upload evidence
and read release state. Both accept an SBOM file. The bundled engine can also
generate an SBOM from a directory or container image. See
[Generating an SBOM](#generating-an-sbom).

The local checks are review aids, not an audit. Exit 0 does not prove compliance.

## Install

```bash
pip install craevidence
pipx install craevidence
```

`pipx` is a good fit for command-line tools because it installs the package in
an isolated environment.

The installed command is:

```bash
craevidence --help
```

Python 3.12 or newer is required. Docker images and other install options are
covered in the [installation guide](https://github.com/craevidence/cli/blob/main/docs/installation.md).

## Documentation

| Page | Contents |
|---|---|
| [Local commands](https://github.com/craevidence/cli/blob/main/docs/local-commands.md) | `check`, `eol-check`, `egress-check`, `secrets-check`, `config-check`, `code-check`, `draft`, `assessment`, `db`, and the offline template scaffold. |
| [Account commands](https://github.com/craevidence/cli/blob/main/docs/account-commands.md) | Version creation, uploads, scan, status, risk assessment status, release lifecycle, profiles, validation, and verification. |
| [CI/CD integration](https://github.com/craevidence/cli/blob/main/docs/ci-cd.md) | GitHub Action, GitLab Component, Docker, Jenkins, OpenSSF Scorecard, and complyctl. |
| [Installation](https://github.com/craevidence/cli/blob/main/docs/installation.md) | PyPI, Docker, container registries, and from source. |
| [Troubleshooting](https://github.com/craevidence/cli/blob/main/docs/troubleshooting.md) | Common errors and fixes. |
| [Releasing](https://github.com/craevidence/cli/blob/main/docs/releasing.md) | Maintainer reference: channels, verification, tags, support policy. |

## Local Check

`craevidence check` scans a directory, container image, or existing SBOM. It
needs no CRA Evidence account and does not upload your project.

```bash
craevidence check .
craevidence check --image ghcr.io/acme/app:1.4.2
craevidence check --sbom sbom.cdx.json
craevidence check . --fail-on known-exploited
```

By default, matching and enrichment can use network data sources. For a
no-network run, `craevidence check --sbom sbom.cdx.json --offline` uses only the
supplied JSON SBOM and a compatible local Grype database. It does not generate
an SBOM, use OSV.dev, or query live KEV/EPSS feeds. It rejects the
`sbomqs` quality options with exit 2. The detailed
[local command reference](https://github.com/craevidence/cli/blob/main/docs/local-commands.md#check)
explains cache requirements, coverage, report fields and exit codes.

Local checks are review aids and CI gates. They are not an audit, and exit 0
does not prove compliance. Reports include **What this local snapshot cannot
tell you** to keep the limits of a result visible.

## Generating an SBOM

The bundled CRA Evidence engine generates CycloneDX JSON from a directory or
container image. `upload-sbom --format spdx` selects SPDX JSON. The CLI does not
generate XML.

```bash
craevidence check . --sbom-output sbom.cdx.json
craevidence upload-sbom --product my-product --version 1.0.0 --image ghcr.io/acme/app:1.4.2
craevidence upload-sbom --product my-product --version 1.0.0 --file sbom.cdx.json
```

`--sbom-output` retains a generated file for CI. Uploads generated with
`--image` or `--source` use a temporary file that is removed after upload.

Supported PyPI platform wheels and the Docker image bundle the engine. Editable
and source-distribution installs do not, and native Windows generation is not
supported. Uploading an existing file with `--file` needs no engine. See the
[installation guide](https://github.com/craevidence/cli/blob/main/docs/installation.md)
for supported install options and
[account commands](https://github.com/craevidence/cli/blob/main/docs/account-commands.md#upload-sbom)
for accepted file formats.

## Free Commands

These commands do not need `CRA_EVIDENCE_API_KEY`:

| Command | Purpose |
|---|---|
| `check` | Scan a directory, image, or SBOM and gate CI with `--fail-on`. |
| `validate-local` | Check a supplier's CycloneDX or SPDX JSON file offline and report the first invalid field. |
| `eol-check` | Flag end-of-life and support status from local SBOM components. |
| `egress-check` | Inventory external interfaces and data-egress indicators. |
| `secrets-check` | Scan the working tree for candidate hard-coded secrets. |
| `config-check` | Audit Dockerfile, Terraform, and Kubernetes files for insecure defaults. |
| `code-check` | On supported platforms, scan source code offline with the bundled, verified Opengrep engine and explicit CRA Evidence rules. |
| `draft` | Scaffold VEX, security.txt, advisory, risk-assessment, and threat-model drafts for review. |
| `compliance-as-code template --offline` | Create starter YAML from local input without an API key. |
| `assessment` | Scaffold an Annex I applicability matrix and gate CI on structured gaps. |
| `db update` / `db status` | Manage and inspect the local Grype vulnerability database cache. |

## CI Examples

GitHub Actions:

```yaml
jobs:
  cra-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pipx install craevidence
      - run: craevidence check . --fail-on known-exploited
```

GitLab CI:

```yaml
cra-check:
  image: python:3.12-slim
  script:
    - pip install craevidence
    - craevidence check . --fail-on known-exploited
```

## Account Commands

Account commands upload evidence or read release state. Authenticate with an
API key or GitHub Actions OIDC identity, then use the command reference for
product/version rules, scans, release gates and upload options.

```bash
export CRA_EVIDENCE_API_KEY=...
craevidence upload-sbom --product my-product --version 1.0.0 --file sbom.cdx.json
craevidence status --product my-product --version 1.0.0
```

For a hardware parts list, use [`upload-hbom`](https://github.com/craevidence/cli/blob/main/docs/account-commands.md#upload-hbom).
It accepts a CycloneDX HBOM or a CSV. The guide also shows how to attach a
Markdown hardware note as technical documentation; Markdown is not parsed into
hardware components.

See [Account commands](https://github.com/craevidence/cli/blob/main/docs/account-commands.md)
for the full command reference. Product creation is disabled unless requested;
manufacturer versions must be prepared in the web app.

## Environment Variables

The main settings are `CRA_EVIDENCE_API_KEY` for account commands and
`CRA_EVIDENCE_URL` for a custom API. See the
[account command guide](https://github.com/craevidence/cli/blob/main/docs/account-commands.md#authentication)
for identity and configuration, and the
[CI/CD guide](https://github.com/craevidence/cli/blob/main/docs/ci-cd.md#self-hosted-api-configuration)
for self-hosted API origins, CA bundles, and runner egress.

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | Success. For local gates, no configured blocking finding was present in this local snapshot. |
| 1 | General error. |
| 2 | Authentication error. |
| 3 | API error. |
| 4 | Validation error. |
| 5 | File not found. |
| 6 | Configuration error. |
| 7 | security.txt validation failed. |
| 10 | Critical vulnerabilities found. |
| 11 | High vulnerabilities found. |
| 12 | Medium vulnerabilities found. |
| 13 | Low vulnerabilities found. |
| 14 | SBOM quality score below the configured threshold. |
| 15 | Strict local scan coverage is incomplete, or the local scan engine is unavailable. |
| 16 | License policy threshold exceeded. |
| 17 | Known-exploited vulnerabilities found. |
| 18 | Candidate secrets found. |
| 19 | Insecure-default config findings found. |
| 20 | CRA status is not ready when a status gate is enabled. |
| 21 | Structured evidence mapping was required but was not populated. |
| 22 | SBOM signature trust was required but verification was not trusted. |
| 23 | SBOM signing failed or no Sigstore OIDC identity was available. |
| 24 | CRA legal floor is met but the configured release policy is not. |
| 25 | Mandatory Annex I requirement is not addressed. |
| 26 | Annex I Part I(2) requirement is marked not-applicable without a justification. |
| 27 | Code-check findings at or above the configured --fail-on level. |
| 28 | Risk assessment review is still pending for the version (`ra status --fail-on unreviewed`, or `ra review --non-interactive` with unresolved review items). |
| 29 | Code-check parser coverage is degraded while an explicit --fail-on gate is enabled. This takes precedence over exit 27 because the result is incomplete. |
| 30 | A requested gate is inconclusive. For account gates, applicability or scan coverage may be incomplete, or requested coverage-gap data may be unavailable from the server. For local checks, KEV evidence was insufficient or the requested SBOM quality score was unavailable. The message names the cause. Resolve it or rerun when the required evidence is available. |

Exit 0 != compliance. Local output is a snapshot for review and CI policy, not
a legal conclusion.

## Data Sources

| Source | Use |
|---|---|
| FIRST EPSS | Exploit-probability enrichment. |
| CISA KEV | Known-exploited vulnerability enrichment. |
| OSV.dev | Open source vulnerability data when the OSV path is used. |
| CRA Evidence Grype engine | Local vulnerability matching and SBOM generation. The engine embeds Anchore Syft for package cataloguing. Stock Grype and a standalone Syft executable are not product engines. |
| endoflife.date | End-of-life and support-cycle data for `eol-check`. |

## Support

- Website: https://craevidence.com
- Email: support@craevidence.com

## License

MIT License. See the package license file for details.
