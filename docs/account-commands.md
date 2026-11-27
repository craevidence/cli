# Account commands (require an API key)

The commands below talk to the CRA Evidence API, so they need a
`CRA_EVIDENCE_API_KEY` (or an OIDC identity in GitHub Actions). They are
separate from the no-account `craevidence check` local security check. Set your
key as described under Authentication, then use any command below.

Back to the [README](../README.md).

## Authentication

For API key and URL settings, the CLI uses this precedence order (highest
priority first):

1. **Command-line options**:

   ```bash
   craevidence --api-key cra_key_xxx --url https://api.craevidence.com upload-sbom ...
   ```

2. **Environment variables** (recommended for CI/CD):

   ```bash
   export CRA_EVIDENCE_API_KEY=cra_key_xxx
   export CRA_EVIDENCE_URL=https://api.craevidence.com
   ```

3. **Config file** (`~/.cra-evidence/config.yaml`):

   ```yaml
   api_key: cra_key_xxx
   url: https://api.craevidence.com
   default_org: my-org
   ```

   > **Security note:** Restrict config file permissions so only your user can read it: `chmod 600 ~/.cra-evidence/config.yaml`

Unset values use the CLI defaults. OIDC is a separate authentication mode,
not another precedence level. Select it with the global `--oidc` flag; while
that mode is selected, the CLI uses the GitHub Actions token instead of an API
key, even if an API key is configured.

Pass `--oidc` to use the GitHub Actions identity. The CLI exchanges the GitHub
Actions OIDC token (audience `https://github.com/craevidence`) for a
short-lived access token that works for all commands in the session. The job
needs:

```yaml
permissions:
  id-token: write
  contents: read
```

`--oidc` can be combined with `--sign` for signed-SBOM uploads (which also
requires `id-token: write`), but it is not limited to upload commands. Use it
whenever you want keyless authentication from a GitHub Actions workflow.

### Global `--output` option

`--api-key`, `--url`, `--oidc`, and `--output` are **global options** and must
appear **before** the subcommand name. The output format option (`--output
json|text|sarif|markdown`) controls the format for the following subcommand.

```bash
craevidence --output json status --product my-app --version 1.0
craevidence --output sarif check --sbom sbom.json
```

The per-command reference sections below omit `--output` from their synopses;
use the global placement shown above.

### Product and version identity resolution

Most commands accept `--product` and `--version` flags. When those flags are
omitted, the CLI resolves them from the following sources in order (highest
wins):

1. Explicit `--product` / `--version` / `--component` flag
2. `CRA_EVIDENCE_PRODUCT` / `CRA_EVIDENCE_VERSION` / `CRA_EVIDENCE_COMPONENT`
   environment variables
3. `.cra/evidence.yaml` in the working directory (or any parent directory)

### `.cra/evidence.yaml` reference

A repository can commit `.cra/evidence.yaml` so CI commands do not need
`--product`, `--version`, and `--component` on every invocation. Discovery
walks up from the working directory; the git root is the fallback.

Repeated mapping keys are configuration errors; a later value cannot silently
replace an earlier product or version setting.

```yaml
schema_version: 1
product: my-product
component: api-server
component_kind: service
version_from: git-tag
```

| Key | Allowed values | Required |
|---|---|---|
| `schema_version` | `1` or `2` | yes |
| `product` | string | no |
| `component` | string | no |
| `component_kind` | `frontend`, `service`, `datastore`, `firmware`, `library`, `other` | no |
| `version_from` | `git-tag`, `file:<path>`, `pyproject`, `package.json`, `env:<VAR>` | no |
| `product_version_from` | same as `version_from` | no |
| `component_version_from` | same as `version_from` | no |

Unknown keys are rejected, so a typo cannot silently disable identity
resolution.

### Upload an SBOM

```bash
# Upload an existing SBOM file
craevidence upload-sbom \
  --product my-product \
  --version 1.2.3 \
  --file sbom.json

# Generate an SBOM from a container image and upload (requires the CRA Evidence engine)
craevidence upload-sbom \
  --product my-product \
  --version 1.2.3 \
  --image nginx:latest

# Upload, scan, and fail the pipeline on high vulnerabilities
# (--fail-on requires --scan; polls until the scan completes)
craevidence upload-sbom \
  --product my-product \
  --version 1.2.3 \
  --file sbom.json \
  --scan \
  --fail-on high

# The version is created automatically by default; the product is not.
# Creating a product sets its classification, ownership, and compliance
# context, so it only happens when you pass --create-product, and it
# requires --target-markets.
craevidence upload-sbom \
  --product my-new-product \
  --version 1.0.0 \
  --file sbom.json \
  --create-product \
  --target-markets DE,FR,ES

craevidence upload-sbom \
  --product existing-product \
  --version 1.0.0 \
  --file sbom.json \
  --no-create-version
```

## `create-version`

For manufacturer products, prepare the version in the web app first. Creating
those versions requires a signed-in person; API keys and OIDC cannot create
them. `--reuse-existing` can return an existing version without changing it.

Create a draft version under an existing product without uploading new
evidence:

```bash
craevidence create-version \
  --product security-camera \
  --version 2.4.0
```

The command uploads no new evidence, runs no scan, and does not approve or
release anything. The product must already exist. CRA Evidence automatically
links reusable product-level documents and templates to the new version.

```
craevidence create-version
  --product <slug-or-id>
  --version <version-number>
  [--release-type feature|security_patch|maintenance]
  [--environment <slug>]
  [--release-notes <text>]
  [--release-date YYYY-MM-DD]
  [--end-of-support-date YYYY-MM-DD]
  [--external-url <url>]
  [--inherit-from <version-number-or-id>]
  [--reuse-existing]
```

Options that are not passed are left to the server, so the new version keeps
the defaults it would get in the web app. A version created this way starts in
the `draft` release state.

Use `--inherit-from <version>` to carry over additional eligible compliance
artifacts from an earlier version. Without the flag, there is no
version-to-version carry-over; CRA Evidence may link reusable product-level
documents and templates automatically.

Use `--reuse-existing` when a repeatable CI preparation step should return an
existing matching version instead of failing. Reuse does not update the
existing version. If another job creates the same version number between the
lookup and create, the command recognizes the API's exact duplicate-resource
response, re-reads the version, and returns it as reused. Other conflicts remain
errors.

Text output states whether the version was created or reused. With the global
`--output json` option the command prints `id`, `product_id`, `version_number`,
`release_state`, and a `created` boolean; error diagnostics go to stderr, so
stdout is always either valid JSON or empty.

A draft can receive local source-code findings before an SBOM is available:

```bash
craevidence create-version \
  --product security-camera \
  --version 2.4.0 \
  --reuse-existing

craevidence code-check . \
  --product security-camera \
  --version 2.4.0 \
  --upload
```

`code-check` runs Opengrep locally and uploads sanitized SARIF finding metadata.
Source code is not uploaded.

## `upload-sbom`

Upload a Software Bill of Materials. Accepts an existing `.json` or `.xml` SBOM
file, or generates one from a container image or source directory with the CRA
Evidence engine. Existing files are sent with the matching multipart media
type. The server still identifies and validates the declared format and version;
the filename extension alone does not make a document valid.

`--image` and `--source` write the generated SBOM to a temporary directory that
is removed once the upload finishes, so no local copy is left behind. Use
`check --sbom-output <path>` when you also want the file on disk.

```
craevidence upload-sbom
  --product <slug-or-id>
  --version <version-number>
  --file <path>              # Upload existing .json or .xml file (mutually exclusive with --image, --source)
  --image <container-image>  # Generate SBOM from an image (requires the CRA Evidence engine)
  --source <directory>       # Generate SBOM from source (requires the CRA Evidence engine)
  [--format cyclonedx|spdx]  # Generated SBOM format (default: cyclonedx). Ignored with --file.
  [--component <slug>]       # Component slug for multi-repo products
  [--create-product]         # Create the product if missing (default: disabled; requires --target-markets)
  [--no-create-version]      # Disable auto-creation of version (creation is on by default)
  [--target-markets DE,FR]   # Required when auto-creating a product
  [--scan]                   # Trigger vulnerability scan after upload
  [--fail-on critical|high|medium|low]  # Require --scan; polls until scan completes (default wait: 300s)
  [--scan-timeout <seconds>] # Max seconds to wait for scan completion when --fail-on is set (default: 300, min: 1)
  [--sign]                   # Create a Sigstore bundle before upload, then verify it
  [--signature-on]            # Verify <SBOM>.sigstore.json using signer policy from env vars
  [--signature-bundle <path>] # Verify Sigstore bundle after upload
  [--signature-identity <id>] # Expected signer identity for trusted verification
  [--signature-issuer <url>]  # Expected OIDC issuer for trusted verification
  [--fail-untrusted]          # Exit 22 unless signature verification is trusted
  [--sbomqs-check]           # Pre-upload BSI TR-03183-2 v2 score via sbomqs binary
  [--fail-on-score <0-100>]  # Exit 14 if sbomqs score is below this threshold (requires --sbomqs-check)
  [--supersedes <version>]   # Version superseded by this upload (marks it deprecated)
  [--kernel-config <path>]   # Linux kernel .config for CVE filtering
  [--firmware <path>]        # Firmware binary to extract embedded kernel .config from
  # CRA classification
  [--category default|important_class_i|important_class_ii|critical]
  [--subcategory <value>]    # CRA Annex III/IV subcategory; auto-derives --category
  [--product-type software|hardware|mixed]
  [--cra-role manufacturer|importer|distributor]
  [--product-group <name>]   # Assign to a product group
  # CI metadata (auto-detected in most CI environments)
  [--commit <sha>]
  [--branch <name>]
  [--pipeline-id <id>]
  [--repository <url-or-name>]
  [--repo-path <subdir>]     # Monorepo subdirectory
  [--no-ci-detect]           # Disable automatic CI environment detection
  # Version metadata
  [--environment production|staging|development|testing]
  [--tags <comma-separated>] # Tags for this SBOM
  # Upload metadata (release_notes, release_date, external_url only applied on version creation)
  [--release-notes <text>]
  [--release-date <YYYY-MM-DD>]
  [--external-url <url>]
  [--release-state draft|pending_review|approved|released|deprecated|end_of_life]
  [--no-inherit]             # Do not inherit compliance artifacts from previous version
  [--fail-on-coverage-gaps]  # With --fail-on: exit 30 on coverage gaps, or when none are reported
```

**`--fail-on` requires `--scan`.** Using `--fail-on` without `--scan` is a usage
error (exit 2). When both are set, the command waits for the asynchronous
server-side scan to finish (polling every 5 seconds) before evaluating the gate.
Use `--scan-timeout` to adjust the maximum wait (default 300 seconds, minimum 1).

With global `--output json`, the upload result is written to stdout as JSON.
Verbose output, firmware extraction notices, SBOM quality summaries, and signing
notices go to stderr.
An explicit incomplete assessment exits 30 immediately, even if its summary is
missing or does not include the incomplete flag. On timeout the command exits 3
with a message indicating the last scan state.

Exit codes when `--fail-on` is set:

| Code | Meaning |
|------|---------|
| 0 | No threshold exceeded |
| 3 | Scan failed, scan disabled, or scan timed out |
| 30 | Assessment incomplete or vulnerability applicability is unverified; with `--fail-on-coverage-gaps`, also coverage gaps reported or not reported |
| 10 | Critical vulnerabilities found |
| 11 | High vulnerabilities found |
| 12 | Medium vulnerabilities found |
| 13 | Low vulnerabilities found |

After the scan completes, the coverage gaps the server reports are shown (on
stderr with `--output json`). See [Coverage gaps](#coverage-gaps).

If the upload response includes `release_coverage_gaps` (an upload with
`--release-state released`), text output lists them under "Recorded with the
release".

`--release-state` on upload is a lifecycle shortcut. It is not a CRA-readiness
gate and does not prove the version is compliant. CRA Evidence applies the same
lifecycle transition validation as the dedicated `release-state` command.

Signed SBOM evidence is optional. The easiest path is to let the CLI create the
Sigstore bundle from the CI job's OIDC identity, then let CRA Evidence verify
that bundle against the stored SBOM bytes:

```bash
craevidence upload-sbom \
  --product my-product \
  --version 1.2.3 \
  --file sbom.json \
  --sign
```

In GitHub Actions, the signing step also needs `id-token: write` (same
permission required for `--oidc`; see the Authentication section above).

The CLI uses the current Sigstore signer identity from the created certificate
when no explicit policy is supplied. That creates signed evidence, but it is not
a pinned release gate. For `--fail-untrusted`, pin the expected signer policy:

```bash
export CRA_EVIDENCE_SIGNATURE_IDENTITY="https://github.com/acme/device/.github/workflows/release.yml@refs/heads/main"
export CRA_EVIDENCE_SIGNATURE_ISSUER="https://token.actions.githubusercontent.com"

craevidence upload-sbom \
  --product my-product \
  --version 1.2.3 \
  --file sbom.json \
  --sign \
  --fail-untrusted
```

`--fail-untrusted` with `--sign` requires the explicit policy above. Run once
without `--fail-untrusted` to print the signer identity and issuer, then pin
those values in CI.

For CI systems that expose an OIDC token but are not detected automatically, set
`CRA_EVIDENCE_SIGSTORE_IDENTITY_TOKEN` or `SIGSTORE_ID_TOKEN` in the job
environment. Treat that value as sensitive.

Teams that already use Cosign can keep their existing signing step. In that
case, `--signature-on` expects the bundle next to the SBOM as
`<SBOM file>.sigstore.json`, for example `sbom.json.sigstore.json`. Use
`--signature-bundle` when the bundle has a different path. Use
`--signature-identity` and `--signature-issuer` when you need explicit policy
overrides; otherwise the same `CRA_EVIDENCE_SIGNATURE_*` environment variables
are used.

The two `CRA_EVIDENCE_SIGNATURE_*` values are not GitHub-only. Set them to the
identity and issuer that appear in the Sigstore certificate for your CI system
or signing identity. GitHub Actions commonly uses
`https://token.actions.githubusercontent.com`; GitLab, Buildkite, CircleCI, GCP,
or another OIDC-capable signer can use different issuer and identity values.
CRA Evidence checks the values you provide against the bundle; it does not
assume GitHub.

Signed SBOM verification performs a second API operation after upload:
CRA Evidence fetches the stored SBOM by the returned artifact id and verifies
the bundle over those exact bytes.

Use Cosign's `--new-bundle-format` flag. Cosign's legacy blob bundle shape
(`base64Signature`, `cert`, `rekorBundle`) is rejected by the verifier;
the supported Sigstore bundle shape includes `mediaType` and
`verificationMaterial`.

**JSON output example:**

```json
{
  "product": {"name": "my-product", "created": false},
  "version": {"number": "1.2.3", "created": true},
  "artifact_id": "uuid",
  "artifact_type": "sbom",
  "component_count": 142,
  "quality_score": 85,
  "scan_results": {
    "status": "completed",
    "vulnerabilities": {
      "critical": 0,
      "high": 2,
      "medium": 5,
      "low": 12
    }
  },
  "cra_status": "incomplete",
  "cra_missing_items": ["EU Declaration of Conformity (CRA Art. 28)"]
}
```

When CRA Evidence returns `supplier_review`, the CLI shows supplier names found
in SBOM component metadata as review candidates. These names do not satisfy
supplier due diligence; upload `supplier_due_diligence` evidence or complete the
manual supplier review workflow where applicable.

### Optional BSI TR-03183-2 v2 pre-upload check (`--sbomqs-check`)

Opt-in score gate for German BSI / EU regulated procurement. When set, the CLI
shells to the [`sbomqs`](https://github.com/interlynk-io/sbomqs) binary, runs
`sbomqs compliance --bsi-v2 --json`, prints the score (0-100) and the three
worst-scoring BSI requirement areas, then optionally fails the CI job when the
score is below `--fail-on-score N`. The check runs **before** the upload
network call so a failing score does not produce a server-side row.

The compliance report interface is available in sbomqs v1.3.0 and has been
validated with v1.3.0 and v2.0.11. Pin v2.0.11 for installation and release
validation. Scores can change between sbomqs versions, so CI jobs that use
`--fail-on-score` must pin the same version.

`sbomqs` is not bundled in the CLI Docker image. Install it separately:

```bash
go install github.com/interlynk-io/sbomqs/v2@v2.0.11
# or
# Homebrew does not provide an exact version pin; verify `sbomqs version` is v2.0.11.
brew install interlynk-io/interlynk/sbomqs
# or download the v2.0.11 release from https://github.com/interlynk-io/sbomqs/releases
```

CI snippet (fails the job if the SBOM scores below 60/100):

```bash
craevidence upload-sbom \
  --product my-product --version 1.2.3 \
  --file sbom.cdx.json \
  --sbomqs-check --fail-on-score 60
```

Sample output (failing the threshold):

```
sbomqs bsi-v2.0: 38.3/100 (sbom.cdx.json, 8 components)
  worst: Level of Detail 0/10, Optional SBOM fields 0/10, Optional component fields 0/10
Error: sbomqs BSI TR-03183-2 v2 score 38.3 is below threshold 60.0
```

The sbomqs check covers BSI requirement areas that complement the platform's
own `quality_score`, including component identity, licenses and hashes, level
of detail, SBOM build metadata and signature.

## `upload-hbom`

Upload a hardware inventory as a CycloneDX HBOM file or a CSV parts list.
These inputs are mutually exclusive. The command records hardware components;
it does not scan them for software vulnerabilities. Use an SBOM for software
vulnerability checks.

```bash
# Upload an existing CycloneDX JSON HBOM
craevidence upload-hbom --product controller --version 1.2.3 --file supplier-hbom.json

# Build an HBOM from a CSV exported or maintained by your team
craevidence upload-hbom --product controller --version 1.2.3 --csv parts.csv
```

Example `parts.csv`:

```csv
name,manufacturer,part_number,revision,bom_ref
Connectivity module,Example Devices,CM-200,B,connectivity-module
Main controller,Example Devices,MCU-1,A,main-controller
```

Download the CSV template from the version's **HBOM** tab using **CSV
 template**, or from `GET …/hboms/csv-template`. Only `name` is required.
Optional columns can record firmware details, including `firmware_version`,
`firmware_purl`, `has_firmware`, and `firmware_updateable`. Keep a part's
`bom_ref` stable when you reuse it in maintained inventories. The server
validates CSV rows before storing the HBOM; correct any reported input errors
before retrying.

A short Markdown note can accompany the structured parts list as supporting
technical documentation. It is stored as a document, not parsed into hardware
components. For example, save this as `hardware-notes.md`:

```markdown
# Controller 1.2.3 hardware notes

- Assembly revision: B
- Parts list: parts.csv
- Firmware evidence: firmware.cdx.json
- Change in this version: connectivity module revision B
- Supplier details still to confirm: [record open questions]
```

Upload it separately:

```bash
craevidence upload-document --product controller --version 1.2.3 \
  --type technical_documentation --file hardware-notes.md
```

The document is supporting evidence. It does not establish that listed parts
or firmware were present in a built or shipped unit.

For an existing product and version, pass `--no-create-version` if the command
must not create a missing version. Product creation is disabled by default;
`--create-product` requires `--target-markets`.

```
craevidence upload-hbom
  --product <slug-or-id>
  --version <version-number>
  (--file <path> | --csv <path>)
  [--create-product]         # Requires --target-markets
  [--no-create-version]      # Disable automatic version creation
  [--category default|important_class_i|important_class_ii|critical]
  [--subcategory <value>]
  [--product-type software|hardware|mixed]
  [--cra-role manufacturer|importer|distributor]
  [--product-group <name>]
  [--commit <sha>]
  [--branch <name>]
  [--pipeline-id <id>]
  [--repository <url-or-name>]
  [--repo-path <subdir>]
  [--no-ci-detect]
  [--release-notes <text>]
  [--release-date <YYYY-MM-DD>]
  [--external-url <url>]
  [--release-state draft|pending_review|approved|released|deprecated|end_of_life]
  [--environment production|staging|development|testing]
  [--no-inherit]
```

## `upload-vex`

Upload a VEX (Vulnerability Exploitability eXchange) document to CRA Evidence.

The product and version must already exist before uploading VEX; there are no
`--create-product` or `--create-version` flags on this command.

All CRA classification, CI metadata, and environment options listed below are
transmitted to the server when provided.

```
craevidence upload-vex
  --product <slug-or-id>
  --version <version-number>
  --file <path>
  # CRA classification
  [--category default|important_class_i|important_class_ii|critical]
  [--subcategory <value>]
  [--product-type software|hardware|mixed]
  [--cra-role manufacturer|importer|distributor]
  [--product-group <name>]
  # CI metadata (auto-detected in most CI environments)
  [--commit <sha>]
  [--branch <name>]
  [--pipeline-id <id>]
  [--repository <url-or-name>]
  [--repo-path <subdir>]
  [--no-ci-detect]
  [--environment production|staging|development|testing]
  [--no-inherit]
```

Text output includes a "Vulnerabilities" row with the count of VEX statements
in the uploaded file, plus any CRA status warnings returned by the server.

## `upload-sarif`

Upload SARIF security scan results to CRA Evidence. Supports SARIF 2.1.0 output from tools like CodeQL, Semgrep, Bandit, and govulncheck.

The product and version must already exist.

```
craevidence upload-sarif
  --product <slug-or-id>
  --version <version-number>
  --file <path>              # Path to SARIF file (.json or .sarif)
```

> **Note:** `upload-sarif` accepts only `--product`, `--version`, and `--file`.
> CI metadata, environment, tags, and classification options are not available
> on this command. Passing any removed option is a usage error (exit 2).

## `trust-attestation-key`

Register the public key used by a key-based Cosign build. Run this once with an
organisation admin credential that has `config:write`. The backend never
receives or stores `cosign.key`; the CLI rejects PEM private-key files before
the key is sent to CRA Evidence, including Cosign's encrypted private-key
form.

```
craevidence trust-attestation-key \
  --name gitea-release \
  --public-key cosign.pub
```

## `verify-attestation`

Re-check already stored pending evidence without looking up UUIDs:

```bash
craevidence verify-attestation \
  --product my-product \
  --version 1.0.0
```

`verify-attestation` exits `0` only when the resulting status is `valid`. It
exits `22` for `pending`, `untrusted`, `invalid`, `expired`, or `error`, so CI
does not treat stored but unverified provenance as trusted.
Without `--attestation`, it verifies the latest attestation listed for the
selected product version. If you pass `--attestation <id>`, its detail must
identify the selected version; an ID from another version is rejected.

The accepted key type is ECDSA P-256, which is the key type created by
`cosign generate-key-pair`. Uploads whose bundle key hint matches this active
organisation key are verified cryptographically.

## `upload-attestation`

Upload a Cosign/Sigstore bundle or DSSE in-toto JSON file for an existing
product version.

The product and version must already exist. This command does not auto-create
resources. The upload is stored as provenance metadata; it is not verified
provenance unless CRA Evidence returns `verification_status: "valid"`.

```
craevidence upload-attestation \
  --product <slug-or-id> \
  --version <exact-version-number> \
  --file <bundle-or-dsse.json>
```

Cosign v3 writes the Sigstore Bundle format accepted by this command by
default. With Cosign 2.6.x, add `--new-bundle-format=true`. Sign the release
artifact itself so the subject digest identifies the built output:

```
cosign attest-blob \
  --key cosign.key \
  --predicate predicate.json \
  --type slsaprovenance \
  --bundle provenance.sigstore.json \
  --yes \
  dist/product.tar.gz

export CRA_EVIDENCE_PRODUCT=product-slug
export CRA_EVIDENCE_VERSION=1.0.0

craevidence upload-attestation \
  --file provenance.sigstore.json
```

An accepted upload can remain `pending`. This means the provenance is stored,
not that its signer has been verified. A matching active public key registered
with `trust-attestation-key` changes a correct key-based bundle to `valid`.

## `upload-document`

Upload a supporting compliance document (e.g. test report, declaration of conformity).

```
craevidence upload-document
  --product <slug-or-id>
  --version <version-number>
  --file <path>
  --type <document-type>
  [--create-product]         # Create the product if missing (default: disabled; requires --target-markets)
  [--no-create-version]      # Disable auto-creation of version (creation is on by default)
  # CRA classification
  [--category default|important_class_i|important_class_ii|critical]
  [--subcategory <value>]
  [--product-type software|hardware|mixed]
  [--cra-role manufacturer|importer|distributor]
  [--product-group <name>]
  # CI metadata (auto-detected in most CI environments)
  [--commit <sha>]
  [--branch <name>]
  [--pipeline-id <id>]
  [--repository <url-or-name>]
  [--repo-path <subdir>]
  [--no-ci-detect]
  # Version metadata (applied on version creation only)
  [--release-notes <text>]
  [--release-date <YYYY-MM-DD>]
  [--external-url <url>]
  [--release-state draft|pending_review|approved|released|deprecated|end_of_life]
  [--environment production|staging|development|testing]
  [--tags <comma-separated>]
  [--no-inherit]
  [--require-structured-mapping]
```

`--require-structured-mapping` is an optional CI guardrail for supported
structured evidence. The upload still completes, then the CLI exits with code
21 unless structured evidence fields were accepted and mapped. Leave this
flag off for manual PDFs, upload-only evidence, and compliance YAML files that
are meant to be stored as document evidence only.
With global `--output json`, the upload result remains JSON on stdout and the
mapping diagnostic goes to stderr, including when the command exits 21.

Supported `--type` values:

| Type | Purpose |
|------|---------|
| `risk_assessment` | Cybersecurity risk assessment for the product |
| `eu_declaration_of_conformity` | EU Declaration of Conformity |
| `technical_documentation` | Technical documentation |
| `harmonised_standards` | List of harmonised standards applied - required evidence area; structured product or version data can satisfy it |
| `update_mechanism_documentation` | Secure update distribution documentation - required evidence area; a version document or an approved product template can satisfy it |
| `uii` | User Information and Instructions - required evidence area; a published UII wizard record or an uploaded document can satisfy it (renamed from `security_datasheet`) |
| `supplier_due_diligence` | Third-party component due diligence - the area becomes applicable when the version has required-SBOM coverage or a confirmed supplier link; it is satisfied by confirming due diligence for the version, with this document type as supporting evidence |
| `vulnerability_policy` | Vulnerability handling policy |
| `coordinated_disclosure_policy` | Coordinated vulnerability disclosure policy |
| `user_manual` | User manual |
| `test_report` | Security test report |
| `third_party_audit` | Third-party conformity assessment report |
| `security_advisory` | Security advisory |
| `secure_development_policy` | Secure development lifecycle evidence |
| `penetration_test_report` | Penetration test report |
| `architecture_diagram` | System architecture description |
| `threat_model` | Threat model |
| `conformity_certificate` | Notified body assessment certificate |
| `support_period_justification` | Declared support period rationale |
| `other` | Catch-all for evidence not listed above |

> **Note:** reaching `cra_status: ready` requires evidence in the `uii`, `harmonised_standards`, and `update_mechanism_documentation` areas, plus confirmed third-party due diligence when the version has required-SBOM coverage or a confirmed supplier link. Each area accepts either an uploaded document or the structured alternative described above; the server response lists whatever is still missing.
>
> **Removed in v3.3.1**: `compliance_certificate`, `integration_guide`, `deployment_guide`, `api_documentation`, `release_notes`, and `patch_notes` are not supported document types. Use `conformity_certificate` for assessment certificates and `other` for general supporting documentation.

## `upload-diagram`

Upload a Mermaid architecture diagram as `architecture_diagram` technical
documentation. When `mmdc` (mermaid-cli) is on PATH the
`.mmd` is rendered to PNG before upload; otherwise the raw source is
uploaded with a warning.
With global `--output json`, the upload response is written to stdout as JSON;
the warning about uploading raw source is written to stderr.

```
craevidence upload-diagram
  --product <slug-or-id>
  --version <version-number>
  --file <path.mmd>
  [--render | --no-render]              # Default: render
  [--create-product]                    # Create the product if missing (default: disabled; requires --target-markets)
  [--create-version | --no-create-version]
  [--target-markets DE,FR]              # Required when --create-product creates a product
  # CI metadata (auto-detected)
  [--commit <sha>] [--branch <name>] [--pipeline-id <id>]
  [--repository <url>] [--repo-path <subdir>] [--no-ci-detect]
```

Install mermaid-cli for rendered PNGs: `npm install -g @mermaid-js/mermaid-cli`.
The CLI Docker image does not bundle mermaid-cli (avoids the ~200MB Node.js
dependency); in Docker-based CI use `--no-render` to upload the raw `.mmd`.

Creating a product sets its classification, ownership, and compliance
context, so `upload-diagram` never creates one unless you pass
`--create-product` together with `--target-markets`.

## `status`

Show the current CRA compliance status and vulnerability summary for a product version.

```
craevidence status
  --product <slug-or-id>
  --version <version-number>
  [--fail-on critical|high|medium|low|none]  # default: none
  [--fail-on-coverage-gaps]  # With --fail-on: exit 30 on coverage gaps, or when none are reported
```

When `--fail-on` is set to anything other than `none`, the command also gates
on CRA readiness. Exit codes:

| Code | Meaning |
|------|---------|
| 0 | No threshold exceeded |
| 10-13 | Vulnerability threshold exceeded (critical/high/medium/low) |
| 20 | CRA legal floor not met (CRA status is not `ready`) |
| 24 | CRA legal floor met but release policy not met |
| 30 | Assessment incomplete or vulnerability applicability is unverified; with `--fail-on-coverage-gaps`, also coverage gaps reported or not reported |

Text output shows the coverage gaps the server reports after the summary table.
With `-v` it also lists the assessment coverage of each current SBOM
(`scan_coverage`). See [Coverage gaps](#coverage-gaps).

Exit 24 applies when the server returns a `release_policy_status` field that is
not `ready` while `cra_floor_status` is `ready`. This means the product passes
the CRA Regulation's baseline requirements but the organisation's own release
policy adds stricter conditions that are not yet satisfied.

When CRA Evidence reports retained source YAML provenance in
`document_artifacts`, text output shows the explicit `download-source` command
for that document. CRA Evidence only reports that URL to credentials that can
read documents; the CLI does not infer retained source availability from
document type names or filenames.

When CRA Evidence returns `artifact_inventory`, text output shows a scope-aware
evidence inventory for uploaded families such as SBOM, HBOM, VEX, SARIF/static
analysis, documents, and attestations. HBOM, VEX, and static-analysis entries
are shown as scope gaps when the credential lacks their read scope. SBOM,
document, and attestation entries follow the CI status endpoint's
existing `sbom:read` boundary.

**JSON output example:**

```json
{
  "product": "my-product",
  "version": "1.2.3",
  "cra_status": "ready",
  "vulnerability_summary": {
    "critical": 0,
    "high": 0,
    "medium": 3,
    "low": 8
  }
}
```

## `ra`

Show the structured risk assessment status for a product version.

```
craevidence ra status
  [--product <slug-or-id>]      # or CRA_EVIDENCE_PRODUCT, or .cra/evidence.yaml
  [--version <version-number>]  # or CRA_EVIDENCE_VERSION, or .cra/evidence.yaml
  [--fail-on unreviewed|none]  # default: none
```

Text output shows assessment status, review status, completion, inherited-from
metadata when the version's risk assessment was carried over from an earlier
version, sign-off summary, asset/threat/risk counts, and process coverage when
the server includes it. Use the global `--output json` option before `ra` for
machine-readable output; JSON output wraps the server payload as
`{"risk_assessment": ..., "advisory": {"disclaimer": ...}}`. Errors (an
unknown product or version, an expired credential, and so on) print their
diagnostics to stderr in `--output json` mode, so stdout is always either
valid JSON or empty.

`--fail-on unreviewed` exits non-zero (exit 28) when the review status is
still `needs_review`. Exit 28 is a gate outcome, not an error: in
`--output json` mode the full machine payload still prints as valid JSON on
stdout (the gate notice goes to stderr), so one invocation can both report
state and fail a CI job. Genuine errors (configuration, identity, API)
leave stdout empty in json mode. When no risk assessment has been recorded
yet for the version, the command prints a note and exits 0 regardless of
`--fail-on`; absence is governed by the existing readiness gates covered by
`status`
above, not by this flag. An unknown product or version is a different case:
it still fails as a normal error, so a typo does not get reported as "no
risk assessment yet".

A `reviewed` review status means someone recorded a decision for that
assessment. It is not a sign-off and not a compliance verdict.

### `ra review`

Walk the open risk assessment review cycle for a product version, item by item.

```
craevidence ra review
  [--product <slug-or-id>]      # or CRA_EVIDENCE_PRODUCT, or .cra/evidence.yaml
  [--version <version-number>]  # or CRA_EVIDENCE_VERSION, or .cra/evidence.yaml
  [--non-interactive]
```

In an interactive terminal, opens (or refreshes) the review cycle for the
version, then prompts once per unresolved item: a new or removed component,
a component version change, a changed VEX status, a vulnerability candidate,
a context change, a stale evidence citation, or one of five release
questions (did the architecture, login/permissions model, data handling,
dependencies/suppliers, or deployment environment change in this release).
Recording a decision for an item marks it resolved:

- **covered, note why**: the item was looked at and does not need a new
  risk entry. Recorded as `accepted`, with an optional one-line note.
- **new risk needed**: the item needs a risk entry. Recorded as
  `added_risk`, with an optional one-line note; the risk entry itself is
  completed separately in the web app.
- **not relevant, say why**: the item does not apply to this product.
  Recorded as `not_affected`, and a reason is required.
- **skip**: leaves the item unresolved for a later run.

The five release questions use a narrower yes/no vocabulary instead: `not
relevant` is not an available answer to a question about your own release.
Answering yes records `added_risk` (the change was assessed); answering no,
or pressing Enter, records `accepted` (nothing changed in that category).

If the evidence changes while a review is in progress (for example, another
pipeline run updated the version underneath it), the review list is
refreshed automatically and the walk continues with the current items.

With `--non-interactive`, or when the session is not a terminal, this
command never prompts and never opens, refreshes, or otherwise records
anything: it only reads the current review state. It reports how many items
still need a decision and exits 28 if any do, or 0 if none do (or if there
is nothing to review right now).

Recording a disposition is not a compliance verdict: it records that
someone looked at the item and made a call. Use the global `--output json`
option before `ra` for a machine-readable report; interactive prompts,
progress messages, and error diagnostics always print to stderr, so stdout
stays clean for the JSON report.

### `ra finalize`

Finalize the open risk assessment review cycle for a product version.

```
craevidence ra finalize
  [--product <slug-or-id>]      # or CRA_EVIDENCE_PRODUCT, or .cra/evidence.yaml
  [--version <version-number>]  # or CRA_EVIDENCE_VERSION, or .cra/evidence.yaml
```

Requires every item in the open cycle to already carry a disposition (see
`ra review` above); closes the cycle and marks the assessment reviewed.
Finalizing requires an organisation admin or owner role, from either a
human session or an API key holding the `ra:finalize` scope; `product:write`
alone is not enough.

Finalizing records that the review is complete and closed. It is not a
sign-off: sign-off remains a separate human step in the web app. As with
`ra status` and `ra review`, error diagnostics print to stderr in
`--output json` mode, so stdout is always either valid JSON or empty.

## `maturity`

Show the **advisory** CRA secure-development maturity scorecard for a product (or a specific
version). Read-only: it grades practices from evidence already collected plus declared org
practices. It has **no `--fail-on` gate**, so it never fails a pipeline based on the maturity
result (genuine errors: bad credentials, product not found, network/5xx; still exit non-zero).
It does not affect readiness or release gating.

```
craevidence maturity
  --product <slug-or-id>
  [--version <version-number>]   # default: the product's reference version
```

Text output prints the overall band/coverage, per-CRA-family coverage, and a per-practice table
with each practice's status (`met` / `not_met` / `not_applicable` / `unknown`) and confidence
(`verified` = derived from real artifacts, `declared` = self-attested, `unknown` = no evidence yet).
The numbers match the web UI (`/products/{id}` maturity card and the version "Maturity" tab).

## `evidence`

Read uploaded evidence inventory metadata from existing API endpoints. This
does not download document bytes and does not infer compliance from filenames or
repository layout.

```
craevidence evidence list
  --product <slug-or-id>
  --version <version-number>

craevidence evidence hboms
  --product <slug-or-id>
  --version <version-number-or-id>

craevidence evidence vex
  --product <slug-or-id>
  --version <version-number-or-id>

craevidence evidence static-analysis
  --product <slug-or-id>
  --version <version-number-or-id>
  [--limit <1-1000>]
  [--offset <n>]
  [--tool-name <name>]
  [--severity <level>]
  [--rule-id <id>]
  [--file-path <path-fragment>]
  [--suppressed|--unsuppressed]
  [--min-severity-rank <0-4>]
  [--summary-only]

craevidence evidence documents
  --product <slug-or-id>
  --version <version-number>

craevidence evidence check
  --config <checker.yaml>
  [--out-dir craevidence-check]
  [--fail-on failed|needs-review|none]
```

Scope boundaries match API permissions: `hboms` needs `hardware:read`,
`vex` needs `vex:read`, `static-analysis` needs `vuln:read`, and `documents`
uses `/ci/status` metadata under `sbom:read`. Document and structured source
downloads remain on the existing `document:read` commands. The current API
static-analysis routes also require a member-role credential, even for
`vuln:read`.

`evidence check` is local and does not require an API key. It reads only files
declared in the checker config, calculates SHA-256 for each declared artifact,
and writes `evaluation-log.yaml`, `evidence-results.json`, and
`evidence-report.md`. The generated EvaluationLog is intended for
`compliance-as-code upload` as evidence/review. Normal CLI checker output is not
a trusted auto-confirmation source.

## `wait-ready`

Poll until a product version reaches CRA `ready` status or a timeout is exceeded. Useful after triggering an async scan.

```
craevidence wait-ready
  --product <slug-or-id>
  --version <version-number>
  [--timeout <seconds>]      # Default: 300
  [--interval <seconds>]     # Poll interval, default: 10
```

During polling, each non-ready response prints a progress line to stdout showing
elapsed time and the current status. The gate label is "Policy Status" when the
server returns a `release_policy_status` field, or "CRA Status" otherwise.
On success, the command prints which gate passed (Policy Status or CRA Status)
and the coverage gaps the server reports, before exiting 0. Coverage gaps do not
change the exit code. On timeout, the command exits 1.

## `release`

Transition a product version to a new release state.

The release command updates lifecycle state. It does not prove readiness or
block `released` when CRA status is incomplete; use `status`, `wait-ready`, or
your own CI gate before release where required.

```
craevidence release
  --product <slug-or-id>
  --version <version-number>
  --state draft|pending_review|approved|released|deprecated|end_of_life
  [--superseded-by <version>]  # Record successor version; only valid with deprecated/end_of_life
  [--release-anyway --reason <text>]  # Only with --state released; reason of 10 to 2000 characters
```

`--superseded-by` may only be used when `--state` is `deprecated` or
`end_of_life`; passing it with any other state is a usage error (exit 2).

`--release-anyway --reason <text>` asks to release even though a vulnerability
scan problem blocks the release. It sends the form fields `release_anyway` and
`release_anyway_reason`. It covers vulnerability scan problems only; every other
release check still applies. The CLI rejects, with exit 2, `--release-anyway`
without `--state released`, `--release-anyway` without a reason of 10 to 2000
characters (leading and trailing spaces are not counted), and `--reason` without
`--release-anyway`. CRA Evidence decides whether the release goes ahead. Text
output reports `release_anyway_recorded`: recorded, not needed because no scan
problem blocked the release, or not confirmed by the server. When the response
includes `coverage_gaps`, they are listed under "Recorded with the release".

When `--state deprecated` is used with `--superseded-by`, the old version is
marked as replaced by the successor. The CLI does not archive versions.

## `scan`

Trigger a vulnerability scan on an already-uploaded SBOM without re-uploading.

```
craevidence scan
  --product <slug-or-id>
  --version <version-number>
  [--component <slug>]              # Multi-repo: scan the SBOM attributed to this component
  [--fail-on critical|high|medium]  # Exit non-zero if vulnerabilities at or above this level are found
  [--scan-timeout <seconds>]        # Max seconds to wait for scan completion (default: 300, min: 1)
  [--fail-on-coverage-gaps]         # With --fail-on: exit 30 on coverage gaps, or when none are reported
```

`--component` takes a `ProductComponent` slug. When set, the scan targets
the latest SBOM whose `component_id` matches that component, so multi-repo
products can scan each component independently. When omitted, the latest
SBOM for the version is used regardless of component (unchanged default).
Archived components are not eligible.

When `--fail-on` is set, the command triggers the server-side scan and then
polls `GET /ci/status` every 5 seconds until the scan reaches a terminal
state. Progress lines go to stderr. Use `--scan-timeout` to control how long
to wait (default 300 seconds).

Exit codes:

| Code | Meaning |
|------|---------|
| 0 | No threshold exceeded |
| 3 | Scan failed, scan disabled, or timed out |
| 10 | Critical vulnerabilities found |
| 11 | High vulnerabilities found |
| 12 | Medium vulnerabilities found |
| 30 | Assessment incomplete or vulnerability applicability is unverified; with `--fail-on-coverage-gaps`, also coverage gaps reported or not reported |

After the scan completes, the coverage gaps the server reports are shown (on
stderr with `--output json`). See [Coverage gaps](#coverage-gaps).

## Coverage gaps

A coverage gap is a package a vulnerability scan could not check: the SBOM has no
version, no supported package type, or no operating-system distribution context for
an advisory search, or the advisory data has no entry for its operating-system release.
The vulnerability counts do not cover these packages. CRA Evidence reports
them in `vulnerability_summary.coverage_gaps` of `GET /ci/status` (`state` `none`
or `gaps`, `total`, `counts_by_reason`,
`remedy`), per SBOM in `scan_coverage`, and in `coverage_gaps` of the
release-state response.

Text output lists the total, the count per reason and the next step for each:

| Reason code | Shown as |
|---|---|
| `unknown-package-version` | no version in the SBOM |
| `no-package-ecosystem` | no package type the scanner supports |
| `missing-distro` | operating-system distribution context missing |
| `distro-release-not-in-db` | operating-system release not in the advisory data |

Any other reason code is shown as sent. When the server reports `none`, the
output says "Coverage gaps: none reported." When the server does not send the
field, nothing is shown. A field that cannot be read is reported as such.

Coverage gaps do not change any exit code by default. With
`--fail-on-coverage-gaps` and `--fail-on`, `status`, `scan` and `upload-sbom`
exit 30 when gaps are reported, when the field is missing, or when it cannot be
read. The check runs only when every other `--fail-on` check passes: the
applicability and incomplete-assessment checks (also exit 30, with their own
messages), the severity thresholds (10 to 13) and, on `status`, the CRA
legal-floor and release-policy checks (20 and 24) keep their exit codes.
Without `--fail-on`, `--fail-on-coverage-gaps` is a usage error (exit 2).

## `export`

Export a compliance artifact (SBOM data, compliance report, or technical file bundle).

```
craevidence export
  --product <slug-or-id>
  --version <version-number>
  [--format technical-file|compliance-report|sbom-data]  # default: technical-file
  [-o|--output <file-path>]  # Write to file (auto-named if not specified)
```

Export formats:
- `technical-file`: Complete CRA technical file (Annex VII) as ZIP
- `compliance-report`: Compliance status report as PDF
- `sbom-data`: SBOM data in original format

## `compare`

Compare vulnerability or compliance state between two versions of the same product.

```
craevidence compare
  --product <slug-or-id>
  --version-a <version>
  --version-b <version>
```

## `components`

Inspect product components (multi-repo support). Read-only: shows which
components a product has and which have already pushed SBOM evidence for the
most recent version.

```
craevidence components list
  --product <slug-or-id>
  [--include-archived]       # Include soft-archived components in the output
```

The `--component <slug>` flag on `upload-sbom` and `scan` refers to the slug
shown by `components list`. See the README for the full multi-repo workflow.

## `setup-profile`

Set up or update the CRA compliance profile for a product. Configures conformity assessment type, support period, Annex I attestations, and webhooks. CE marking remains a per-version declaration and is not a product-profile default.

Three modes are supported:

1. **Interactive**: prompts for each field when only `--product` is given
2. **From version**: copies CRA settings from an existing version (`--from-version`)
3. **Direct flags**: non-interactive, for CI/CD pipelines

```
craevidence setup-profile
  --product <slug-or-id>                   # Required
  [--from-version <version-number>]        # Copy settings from this version
  [--conformity-type self_assessment|third_party_type_examination|third_party_full_qa|eu_certification]
  [--support-years <int>]                  # CRA minimum is 5 years
  [--support-communicated|--no-support-communicated]
  [--secure-by-default|--no-secure-by-default]
  [--webhook-url <url>]                    # Pass empty string to clear
  [--webhook-secret <secret>]              # Pass empty string to clear
  [--confirm-all]                          # Set all Annex I attestations to confirmed
  [--attestation KEY=true|false]           # Set individual attestation; repeatable
```

## `show-profile`

Display the CRA compliance profile for a product.

The product heading in text output shows the slug or ID supplied by the user,
not the internal UUID from the API response.

```
craevidence show-profile
  --product <slug-or-id>     # Required
```

## `validate`

Validate a `.json` or `.xml` SBOM file against the CRA Evidence ingestion
pipeline. Reports format, serialization, specification version, component
count, PURL coverage, warnings, and errors. For an invalid document, text output
also shows the detected identity and accepted versions when available, followed
by the server-provided corrective action.

```
craevidence validate
  --sbom <path>              # Existing .json or .xml SBOM
```

Exits with code 1 if the SBOM is invalid. For a local JSON format check before upload, use
[`validate-local`](local-commands.md#validate-local).

## `verify run`

Scan a directory with the CRA Evidence engine and compare the generated SBOM against the declared SBOM already uploaded for the product version.

```
craevidence verify run <directory>
  --product <slug-or-id>
  --version <version-number>
  [--format cyclonedx|spdx]       # SBOM format for binary scan (default: cyclonedx)
  [--fail-on-discrepancies]        # Exit 1 if any discrepancies found
```

The product and version must already exist with a declared SBOM uploaded. A supported platform wheel or container bundles the compatible CRA Evidence engine; source installs can select one with `CRA_EVIDENCE_ENGINE` or `PATH`.

## Common upload flags

`upload-sarif` accepts only `--product`, `--version`, and `--file`. The flags
below do not apply to it.

| Flag | Applies To | Description |
|---|---|---|
| `--no-inherit` | upload-sbom, upload-hbom, upload-vex, upload-document | Skip inheriting compliance artifacts from the previous version |
| `--product-group <name>` | upload-sbom, upload-hbom, upload-vex, upload-document | Assign the product to a named product group |
| `--environment <env>` | upload-sbom, upload-hbom, upload-vex, upload-document | Target a specific deployment environment (e.g. `production`, `staging`) |
| `--tags <comma-separated>` | upload-sbom, upload-document | Tags for the uploaded SBOM or document |
| `--create-product` | upload-sbom, upload-hbom, upload-document, upload-diagram, compliance-as-code upload | Create the product if it's missing (disabled by default: creating a product sets its classification, ownership, and compliance context, so it's always an explicit choice). Requires `--target-markets`. |
| `--no-create-version` | upload-sbom, upload-hbom, upload-document, upload-diagram, compliance-as-code upload | Disable auto-creation of the version (creation is on by default) |
| `--target-markets <codes>` | upload-sbom, upload-hbom, upload-document, upload-diagram, compliance-as-code upload | Comma-separated EU country codes required when `--create-product` auto-creates a product, e.g. `DE,FR,ES` |

## `compliance-as-code` upload

CRA Evidence stores a complyctl EvaluationLog as a version-scoped `test_report`
document via `compliance-as-code upload`.

```bash
# After authoring a ControlCatalog and running the provider
complyctl evaluate \
  --provider gemara-provider \
  --output-format yaml \
  > .cra/evaluation-log.yaml

craevidence compliance-as-code validate \
  --file .cra/evaluation-log.yaml

craevidence compliance-as-code upload \
  --file .cra/evaluation-log.yaml \
  --product my-product \
  --version 1.2.0 \
  --require-structured-mapping
```

`--require-structured-mapping` is optional. Use it only when CI must fail unless
CRA Evidence confirms that the structured file populated mapped fields; without
the flag, accepted compliance YAML files can remain document evidence with manual
follow-ups.

Version-scoped uploads create the version by default. They never create the
product unless you pass `--create-product` together with `--target-markets`,
because creating a product sets its classification, ownership, and compliance
context. Product-level uploads (`Policy`, `GuidanceCatalog`, `ControlCatalog`
without `--version`) ignore both flags and need a product that already exists.

Compliance YAML `ControlCatalog` uploads are declaration/intent evidence. They
do not auto-confirm CRA Annex I fields; use a passed `EvaluationLog` mapping or
manual review for that confirmation.

The `citation_ids` in local `check` output are CLI-local, human-readable labels
for review. They are not a bundled CRA source index and are not machine-traceable
to the local CRA source files.

When CRA Evidence renders a compliance YAML upload to PDF, it retains the
original YAML as provenance. Download it only by explicit document ID:

```bash
craevidence compliance-as-code download-source \
  --document-id <document-id> \
  --output evidence/source.yaml
```

An existing output file is preserved by default and causes the command to
fail. Pass `--force` to replace it.

This is read-only provenance access. It does not reprocess the YAML, update CRA
readiness, or infer compliance.

complyctl is not bundled in the CLI Docker image; install it in your CI
environment alongside the `craevidence/cli` image when this workflow is
needed.
