# Local commands (no account, no API key)

The commands below run fully client-side. They do not require a CRA Evidence
account or an API key, and the `check`-family commands never contact CRA Evidence
unless you pass an explicit opt-in flag (`code-check --upload` is the one
exception: it sends the scan results to your CRA Evidence account and needs an
API key). Most checks use the network for vulnerability data and public datasets;
`check --offline` and `validate-local` work without a network connection.

Back to the [README](../README.md).

Global options such as `--output` and `--verbose` precede the subcommand:
`craevidence --output json <subcommand> ...`. The `check` command additionally
accepts `--output` directly as its own option, overriding the group-level value
for that run; all other commands in this page use only the group-level form.

## `validate-local`

Check a supplier’s JSON BOM before uploading it.

```sh
craevidence validate-local --sbom supplier.json
```

The CLI includes schemas for CycloneDX 1.5, 1.6 and 1.7, and SPDX 2.3.
For a schema error, it reports the first field to check. A JSON syntax error
includes the line and column. Use `--output json` before the command for CI.

Exit 0 means the file passed its schema check. Exit 1 means it is invalid.
Exit 2 means the CLI could not check the file or its format. To check whether
your account will accept an upload, use `craevidence validate --sbom FILE`.

## `check`

Run a no-key local security snapshot. This command does not require
`CRA_EVIDENCE_API_KEY`, does not call the CRA Evidence API, and does not build
the API client.

```
craevidence check [PATH]
  [--offline]                                        # supplied JSON SBOM and local Grype database only
  [--image <image-ref>]
  [--sbom <sbom.json>]
  [--baseline <previous-check.json>]
  [--fail-on critical|high|medium|known-exploited]   # gate on absolute severity / KEV
  [--fail-on-new critical|high|medium|any]           # with --baseline: gate only on NEW vulns
  [--deny-license <SPDX,SPDX,...>]                   # exit 16 if a component carries a denied license
  [--sbom-quality]                                   # add a BSI TR-03183-2 (sbomqs) quality dimension
  [--fail-on-score <0-100>]                          # exit 14 if the sbomqs score is below N
  [--vex <openvex-or-csaf.json>]                     # suppress not_affected/fixed findings before gates
  [--policy-file <.cra/check.yaml>]                  # committed defaults (auto-loaded from .cra/check.yaml)
  [--annotations github|gitlab|auto]                 # emit PR/MR inline annotations (output only)
  [--annotations-file <path>]                        # GitLab Code Quality report path (default gl-code-quality-report.json)
  [--sbom-output <path>]                             # also save the generated SBOM as a CI artifact
  [--strict]
  [--output text|json|sarif|markdown]
  [--output-file, -o <path>]                         # write the machine report to a file (summary stays on stdout)
  [--json-output <path>]                             # also write the JSON report (any --output)
  [--sarif-output <path>]                            # also write the SARIF report (any --output)
  [--markdown-output <path>]                         # also write the Markdown report (any --output)
```

### Offline SBOM check

Use `--offline` when the runner must make no network requests during `check`:

```bash
craevidence check --sbom release.cdx.json --offline --strict --json-output check.json
```

Offline mode requires a supplied CycloneDX JSON or SPDX JSON file and a usable
local CRA Evidence Grype engine with an existing compatible database built within
120 hours. Set `GRYPE_DB_CACHE_DIR` to select a cache explicitly. The CLI uses its
provisioned cache first, then the native Grype cache on Linux or macOS. It
does not accept a directory, image, positional path, or `--sbom-output`; it does
not generate or fetch an SBOM, call OSV.dev, or query live CISA KEV/FIRST EPSS.
It rejects `--sbom-quality` and `--fail-on-score` because those require `sbomqs`.
The command fails if the local engine or database cannot be used; it does not
fall back to a network source. See [CI runner egress](ci-cd.md#ci-runner-egress)
for container cache setup.

Offline provenance records the exact supplied SBOM byte hash and marks the run
offline. When the matcher returns them, it also records engine and database
metadata. It does not hash or authenticate the database or SBOM publisher. The
input hash is a receipt for the bytes scanned, not a signature.

With `--strict`, an unavailable engine/database or incomplete, stale, or unknown
local assessment exits 15. The intentionally skipped live enrichment does not
alone fail strict mode. A fresh, provider-qualified positive KEV observation in
the local Grype database can trigger `--fail-on known-exploited` (exit 17). For CVEs without a qualified positive, offline checks lack the complete live
catalog required for a negative and return 30. Offline mode cannot run the
score gate (14); its flags are rejected.

Mixed hardware/software BOMs need a careful reading. Explicit CycloneDX types
`container`, `device`, `cryptographic-asset`, and `data` remain in inventory but
are excluded from OSV package queries. Grype receives the supplied mixed BOM unchanged.
Other component types,
including missing or unrecognized types, remain candidates for compatibility;
firmware and driver components are not excluded solely by their names. If no
software components are assessed, that is a scope gap, not evidence of no
vulnerabilities: `--strict` exits 15, and a requested KEV gate may be
inconclusive (30). A severity gate alone does not establish inventory
completeness.

Notes:
- For a CI receipt, use `craevidence check --sbom release.cdx.json --json-output check.json`.
  JSON provenance records the SHA-256 of the SBOM bytes used throughout the check, the parsed
  format, its declared spec version when present, and a VEX digest when a VEX file was used.
  When Grype returns its scan descriptor, `provenance.matcher` can also identify the engine
  version and the database schema and build timestamp. These database fields are metadata.
  The digest identifies the input bytes. Publisher authentication requires signature verification.
- JSON local-check reports retain KEV source observations in
  `findings[].known_exploited_sources` (`grype-db` or `cisa-kev`). The top-level `gate_reason`
  explains exit 30, and `gate_notes` records relevant scope exclusions or source discrepancies.
  These fields are additive to `craevidence.local_check.v1`; source freshness and gate
  qualification remain separate from the recorded observation.
- `--strict` fails when a consulted source is unavailable, stale, or has unknown freshness,
  and when Grype returns an incomplete vulnerability assessment. Missing or malformed KEV/EPSS
  publication dates and an unverifiable Grype database build date remain unknown; optional mode
  still reports valid findings and enrichment. If Grype matching succeeds but its DB status
  cannot be read, the findings are retained and the database coverage is reported unavailable.
- `--fail-on-new` is the brownfield ratchet: it fails only on vulnerabilities introduced
  since `--baseline` (a previous `--output json` report), so a backlog of known issues does
  not block every build.
- Baseline identity uses a shared case-insensitive vulnerability ID or alias and the exact
  package/version. When both reports provide a PURL, it must also match exactly. Legacy
  id-only rows match by case-insensitive ID only; they do not gain alias matching. The gate compares
  new package occurrences so a known ID on one package does not hide a new occurrence on another.
  `removed_vulnerabilities` means baseline findings absent from the current results, not proven
  remediation. Human reports label this count "Baseline findings absent now". A changed or
  unknown package version, a changed PURL, or incomplete coverage can prevent reassessment of
  the old occurrence; absence alone does not establish that its vulnerability was fixed.
  A VEX statement can also suppress a finding before the baseline comparison.
- A vulnerability that `--baseline` lists but that is now only an indicative candidate
  (see below) is reported under `reclassified_vulnerabilities` as "reclassified: version could
  not be confirmed". It is not counted as removed or fixed and it is not new, so `--fail-on-new`
  ignores it. A baseline written before indicative candidates existed keeps working.
- When Grype returns an incomplete assessment, the packages it could not assess have no
  findings in the current scan. A vulnerability that `--baseline` lists, that is absent from the
  current findings, and whose package matches one of those packages (same name and version, and
  the same PURL when both reports have one) is reported under `not_reassessed_vulnerabilities`,
  with the engine's reason codes per vulnerability under `not_reassessed_reasons`, and in the text
  report as "Not reassessed: package could not be assessed in this scan". It is not counted as
  removed or fixed and it is not new, so `--fail-on-new` ignores it. Baseline rows that list only
  an ID, without a package, cannot be matched and keep being reported as removed.
- Packages Grype could not check: when Grype returns an incomplete assessment, every report
  lists the packages it named, grouped by reason code, with the next step for each reason.
  The vulnerability counts do not cover these packages. Incomplete matching can make an
  explicit KEV gate inconclusive.
  - Not checked for vulnerabilities: `unknown-package-version` (add the resolved version),
    `no-package-ecosystem` (give the package a typed purl or a CPE), `missing-distro` (add the
    package's actual operating-system distribution and release to the SBOM), and
    `distro-release-not-in-db` (the vulnerability database has no
    entry for the requested operating-system scope, which the report names).
  - Assessment failed: `matcher-error`, `version-comparison-error`, `matcher-panic` and any
    reason code this CLI does not recognise. Scan again; if it persists, report it.
  - Text and Markdown: a section for each group after the summary, up to five packages per
    reason. `--strict` runs that exit 15 for this reason say so in the closing line.
  - JSON: the top-level `unassessed_packages` object, `null` when the local engine did not run
    (for example on the OSV.dev fallback) and zero counts with no entries when it found nothing
    to report. It holds `total_packages`, `not_checked` and `assessment_failed` (each with
    `total_packages` and `by_reason`, counted as distinct packages), and every engine entry
    under `entries` (`name`, `version`, `purl`, `matcher`, `reason`, `category`, `remedy`,
    `searched_distros`, `candidate_vulnerability_count`, `candidate_vulnerability_ids`). The
    candidate fields are `null` when the engine did not report them. Malformed engine details
    are left out with one stderr warning; the package stays listed.
  - SARIF: `runs[0].invocations[0].toolExecutionNotifications`, one notification per reason
    (`craevidence/not-checked/<reason>` at level `warning`, `craevidence/assessment-failed/<reason>`
    at level `error`), never `results`. `executionSuccessful` is `false` when an
    assessment-failed notification is present. A run with nothing to report has no `invocations`.
  - GitHub step summary: a table for each group. GitHub and GitLab annotations: none.
- SBOM observations: `check` reports absent, explicitly null, blank and non-string component
  version fields, plus locations for components without a nonblank PURL or CPE counted by the
  local identifier metric. It checks the parsed CycloneDX component occurrences (including nested
  components) or SPDX 2 JSON packages; metadata root components and services are outside this scope.
  A nonblank version such as `NOASSERTION` is still a string observation, not a concrete-version
  determination. Scanner version assessment remains separate.
  - JSON: the additive `sbom_observations` object in `craevidence.local_check.v1` has `status`
    (`reported`), `scope` (`parsed_component_occurrences`), `component_count`, `version_fields`,
    `identifier_fields` and `not_assessed`. `version_fields.nonblank_strings` is a count; its
    `absent`, `null`, `blank` and `invalid_type` groups each have `count`, `locations` and `omitted`.
    `identifier_fields.without_nonblank_identifier` has the same group shape. Each group lists
    at most five document-relative JSON pointers, with exact counts for further occurrences in
    `omitted`. An absent-field pointer names where that member would be. Identifier pointers name
    component/package objects; they do not assert that raw identifier members are absent.
    The groups can overlap and must not be summed as distinct affected components.
  - Text and Markdown show nonzero groups with repair suggestions. Verbose output names the
    inspected scope when there are no observations. SARIF carries the same bounded object in
    `runs[0].tool.driver.properties.sbomObservations`, never as results or execution notifications.
  - A null object means the producer did not record observations. Older reports may omit it.
    Readers of v1 should tolerate absent optional fields and ignore unknown additive fields.
  - These observations do not establish schema validity, identifier syntax, version meaning,
    dependency-reference integrity, license accuracy, artifact binding or inventory completeness.
    SPDX 3 `@graph` and XML are not supported by this local parser. Observations do not change
    findings, sources, readiness dimensions, gates or exits, including `--strict`, and do not
    require `--sbom-quality`. That option continues to run the optional sbomqs score.
- SPDX 2.3 graph observations: after loading an explicitly declared SPDX 2.3 JSON
  document, `check` counts repeated local definition occurrences and unresolved
  local relationship endpoint occurrences. The definition universe is the document
  plus `packages`, `files` and `snippets`; endpoints are the two fields of each
  `relationships` entry. Software counts still describe parsed package occurrences.
  - IDs are compared exactly, including case. Three definitions of one ID count as
    two repeats. A reference to that repeated ID is present, not unresolved. Each
    missing local endpoint occurrence counts, even if another reference names the
    same missing ID. External `DocumentRef-...:SPDXRef-...` endpoints on either side
    and right-hand `NONE`/`NOASSERTION` values are excluded from local lookup.
  - JSON adds nullable `sbom_graph_observations` alongside the field observations.
    Its fixed `scope` is `spdx_2_3_local_definitions_and_relationship_endpoints`.
    A `reported` object contains `definition_occurrences`,
    `local_relationship_endpoint_occurrences`, `relationships_state` (absent,
    empty or present), `repeated_local_identifiers` and
    `unresolved_local_relationship_endpoints`. Each group has `count`, at most
    five `locations` as document-relative JSON pointers, and exact `omitted`.
    `limitation` is null. Counts continue beyond the sample cap; raw IDs are not
    copied into this object.
  - `not_assessed` means the selected representation is outside this scope,
    including CycloneDX-shaped input, missing/unsupported SPDX declarations and
    simultaneous `bomFormat`, `@context` or `@graph` markers. `uninterpretable`
    means selected graph data could not be fully interpreted. Both states have
    null counts, groups and relationship state, plus a `limitation` with a fixed
    `code` and `location`. A late malformed entry withholds all provisional totals.
    For identifier values, missing, null, empty, blank, wrong-type and
    invalid-syntax states are distinct. Non-list optional containers are
    `invalid_type`. A pointer to an absent field names where it would have appeared.
  - No recorded observation remains null; older reports may omit the property.
    SARIF carries the same object in `runs[0].tool.driver.properties.sbomGraphObservations`,
    never as findings or execution notifications. Text, Markdown and terminal
    output show nonzero groups and uninterpretable scope by default. Verbose output
    also shows unsupported scope and measured zero counts. Zero is not a validity
    or completeness result. Graph metadata adds no annotation, advisory/VEX
    statement or GitHub step-summary row.
  - This is not schema validation or a complete dependency-integrity check. Other
    reference fields, external targets, relationship meaning, inventory completeness
    and scanner coverage are not established. Existing format admission, sources,
    scores, findings and gates remain unchanged. The local ID index uses memory
    proportional to distinct definitions; it does not retain a second edge graph.
- Inventory coverage: SBOMs from the CRA Evidence engine carry a statement that names the
  files whose packages may be missing from the SBOM: dependency manifests whose declared
  dependencies were not shown to be resolved to packages (for example a `package.json`,
  `pyproject.toml`, `Cargo.toml`, `Gemfile`, `composer.json`, `build.gradle` or `.csproj` with
  no lock file the engine reads, or whose lock file does not contain every declared dependency,
  a `packages.config` or `obj/project.assets.json`, or a `setup.py` whose `install_requires` is
  not a list of exact `==` pins), package sources a cataloger could not
  fully read, and sources not fully inspected because of a size or analysis limit. `check`
  reads it from generated SBOMs and from `--sbom` files alike. It never changes findings,
  gates or the exit code, `--strict` included, and it is never a claim that the inventory is
  complete. SBOMs from other generators carry no statement. The separate
  `dependency_graph_unresolved` reason means relationship targets are missing or
  ambiguous. Package entries are retained and no edge is guessed; this reason
  alone does not mean packages failed to parse.
  - Text and Markdown: an "Inventory coverage" section with each file and its reason, up to ten
    per reason. JSON: the top-level `inventory_coverage` object with `status` (`reported`,
    `absent` or `uninterpretable`), `state`, `counts` (coverage-gap entries per reason code),
    `listed`, `omitted` (entries the engine counted but did not list), `entries` (`path`,
    `code`, `by`, `reason`) and `deliberate_omissions`. An entry is one file, reason code and
    reporting component, so one file can have more than one entry; a dependency manifest has at
    most one. SARIF: one `craevidence/inventory-coverage/<code>` notification per reason at level
    `warning`, with the entries under `properties.entries`, never `results`.
  - A statement this CLI cannot interpret is reported as such, on stderr and in the report.
  - A directory where the engine resolved no package but found such manifests fails with
    exit 1 as before, and the message names the manifests.
  - `eol-check`, `egress-check` and `draft` do not show the statement.
- `--deny-license` reads the per-component licenses already parsed from the SBOM, e.g.
  `--deny-license AGPL-3.0-only,GPL-3.0-only`.
- `--sbom-quality` / `--fail-on-score` require the optional `sbomqs` binary on `PATH`.
  The compliance report interface is available in v1.3.0; release validation pins v2.0.11.
  If it is not installed the dimension is skipped (reported as `unavailable`, never a
  silent pass). Scores can change between versions, so CI thresholds require a version pin.
- Indicative candidates: for every Grype match, `check` applies the `concrete-v1` version policy.
  A match is confirmed when at least one match detail carries a concrete version and the
  component's declarations (version, PURL, declared CPEs, searched versions) agree. A component
  with an empty, wildcard or placeholder version (`*`, `-`, `unknown`, `NA`, `N/A`,
  `NOASSERTION`, also behind a numeric epoch such as `1:-`) yields reason `unversioned`; declarations that
  contradict each other yield `version_conflict`. Such matches are indicative candidates, not
  confirmed vulnerabilities. They are listed apart from the findings:
  - JSON: the top-level `indicative_findings` array (each entry has `quality_reason` and
    `applicability_evidence`, and no `known_exploited` or EPSS fields) and
    `indicative_summary` (`total`, `unversioned`, `version_conflict`). `findings` and `summary`
    hold confirmed findings only, and `provenance.version_applicability_policy` names the policy
    when the local Grype engine ran.
  - SARIF: not in `results`; listed under `runs[0].tool.driver.properties.indicativeCandidates`.
  - Text and Markdown: a section "Indicative candidates, version not confirmed" (first ten
    shown) and an "Indicative, not counted" figure in the summary line.
  - GitHub step summary: a separate table. GitHub and GitLab annotations: none.

  They never count toward `--fail-on`, `--fail-on-new`, severity totals, the known-exploited
  count or EPSS, and the KEV and EPSS lookups skip them. A match with an unknown match-detail
  type, no match details, or a `cpe-match` without valid CPE evidence is malformed engine output:
  it takes the same path as other malformed Grype output (OSV.dev fallback, and `--strict`
  exits 15). The OSV.dev fallback compares the component version with its PURL version.
  When both name concrete but different versions, that occurrence's returned results are
  indicative with `version_conflict`, and OSV coverage is partial even if no advisories
  are returned. OSV partial coverage alone does not fail `--strict`.
  An invalid, repeated or contradictory RPM PURL epoch on a Grype-matched package
  is handled per package: its matches are excluded, other findings are retained,
  and `unassessed_packages` reports `invalid-rpm-purl-epoch` with matcher
  `cli-version-applicability`. Repair the epoch declaration and scan again.
  Grype coverage is partial, `--strict` exits 15, and OSV fallback is not invoked.
  Excluded matches do not count toward `--fail-on`; use `--strict` to fail on this gap.
  A missing, malformed or future database build date is reported with unknown freshness and
  fails `--strict`; Grype's dotted `YYYY.MM.DD` build date is also recognized. Local file
  modification time is not substituted for a missing build date.
- Each finding's exploit probability is shown inline when available and used to
  rank the "Top actions". JSON findings and SARIF result properties retain
  `epss_probability`, `epss_cve`, `epss_date` and `epss_source` together. The latter
  records acquisition through `grype-db` or `first-epss`; the publisher is FIRST in
  both cases. Missing CVE or observation date stays `null`, separate from feed-level
  coverage dates. Text, Markdown and terminal action labels show the same evidence.
  A failed FIRST refresh or a response with no matching row retains the previous
  Grype observation and says why it was retained. Missing scores remain unavailable,
  not zero. These details do not change finding gates or score ordering.
- `--vex` consumes an [OpenVEX](https://openvex.dev/) (or CSAF VEX) document and suppresses a
  finding **before** the gates only when a matching statement is `fixed`, or `not_affected` with
  a justification or impact statement (a `not_affected` statement with no rationale never
  suppresses). Product-scoped statements match on purl precisely (a versionless product purl
  matches any version of the same package; a versioned one matches that version only). Every
  suppression is recorded in the JSON/SARIF output and counted in the text summary, and a
  known-exploited (KEV) finding suppressed by VEX is always surfaced, never silently hidden.
  Opposing OpenVEX affected and suppressing statements use the latest effective timestamp only
  when author, exact product identifier and vulnerability ID agree. Ties, unknown timestamps,
  insufficient shared scope and opposing CSAF states retain the finding with a conflict note.
  A statement timestamp inherits the document timestamp when omitted; `last_updated` is not
  used to determine which status is current.
- `--policy-file` supplies committed defaults for `fail-on`, `fail-on-new`, `deny-license`,
  `vex`, `sbom-quality`, `fail-on-score`, and an `ignore` list of CVE ids. It is auto-loaded
  from `.cra/check.yaml` when present. Explicit CLI flags always override the file. An `ignore`d
  CVE is still shown (marked "ignored by policy") and excluded only from the gates, never dropped.
  Repeated mapping keys are configuration errors rather than last-value overrides.
  Schema:
  ```yaml
  # .cra/check.yaml
  fail_on: high                 # critical | high | medium | known-exploited
  fail_on_new: any              # critical | high | medium | any
  deny_license:                 # SPDX ids (a bare string is accepted too)
    - AGPL-3.0-only
  vex: security/openvex.json    # path to a VEX document
  sbom_quality: true            # add the sbomqs dimension
  fail_on_score: 70             # 0-100
  ignore:                       # CVE ids: shown but not gated
    - CVE-2021-44228
  ```
- `--annotations` is output formatting only: it never changes the exit code or introduces a
  compliance verdict, and it composes with `--output`/`--output-file`. `github` emits
  `::warning`/`::error` workflow commands and appends a summary table to `$GITHUB_STEP_SUMMARY`
  when set; `gitlab` writes a Code Quality JSON report (path via `--annotations-file`); `auto`
  detects the provider from the CI environment. A failed annotation write warns and is skipped,
  so it can never mask a vulnerability gate.
- `--sbom-output` writes a copy of the generated SBOM to the given path (handy as a CI
  artifact). It is a no-op (with a message) when you supplied the SBOM yourself via `--sbom`.
- `--json-output`, `--sarif-output`, and `--markdown-output` each write that format to a path
  regardless of `--output`, so a single scan can produce several files in one pass (for example
  SARIF for code scanning plus JSON for archival) instead of re-running the check per format.
  They are written before the command exits, so a failing gate still leaves the artifacts on disk,
  and missing parent directories are created. Every requested output must use a distinct path;
  aliases to the same file are rejected before the check starts.
- `--output` accepts `text`, `json`, `sarif`, or `markdown`. It may be given at the group level
  (`craevidence --output json check ...`) or after the subcommand (`craevidence check --output
  json ...`); the subcommand-level value takes precedence when both are given.
- Gate exit codes: `--fail-on critical` exits 10; `--fail-on high` exits 11; `--fail-on medium`
  exits 12; `--fail-on known-exploited` exits 17. `--fail-on-score` exits 14 when the sbomqs
  score is below the threshold. `--strict` exits 15 when a required data source is stale or
  unavailable, or when Grype returns a valid incomplete vulnerability assessment. Without
  `--strict`, a valid incomplete assessment keeps its findings and is reported as partial
  coverage. `--deny-license` exits 16 when a denied license is detected.
- When the local vulnerability engine is unavailable or rejected, or its scan fails, the command
  attempts an OSV.dev fallback and names the reason on stderr. A valid incomplete Grype assessment
  is accepted as partial coverage, keeps its valid findings, and prints a stderr notice without
  triggering fallback. The fallback warning says that OSV.dev may use the network and results may
  differ. OSV.dev receives only components with PURLs,
  while the local engine has additional matching strategies. The OSV.dev path still reports
  severities, CVE aliases, fixed versions, and supports the same `--fail-on` gate mechanics.
- Pointing `check` at a directory that contains no recognised dependency manifests exits 1 with
  an explanatory message listing the manifest types it looks for (for example `requirements.txt`,
  `poetry.lock`, `package-lock.json`, `go.mod`, `pom.xml`, `Cargo.lock`, `Gemfile.lock`).
  `--sbom` reads CycloneDX JSON or SPDX JSON. A file that is not JSON exits 1 with
  `Failed to parse SBOM`; JSON that carries neither CycloneDX `components` nor SPDX
  `packages` exits 1 with `Unsupported SBOM format`. XML is not read locally, so convert it
  or send it to the server with `upload-sbom --file`.

The result is a local snapshot, not a compliance verdict. `exit 0` means no
blocking findings were found under the selected local gate.

Run it in CI with no account. The published GitHub Action and GitLab component
expose a no-key `check` mode:

```yaml
# GitHub Actions - no api-key needed
- uses: craevidence/cli@v4
  with:
    command: check
    path: .
    fail-on: known-exploited      # optional CI gate
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: craevidence.sarif
```

```yaml
# GitLab CI - no API key needed
include:
  - component: $CI_SERVER_FQDN/craevidence/cli/cra-evidence@v4
cra-check:
  extends: .cra-evidence-check
  variables:
    CRA_CHECK_PATH: "."
    CRA_CHECK_FAIL_ON: "known-exploited"
```

## `db update`

Bootstrap or refresh the local Grype vulnerability database into a CLI-managed
cache. No API key is required.

```
craevidence db update [--cache-dir <dir>]
```

- The cache directory resolves to `--cache-dir`, else `$GRYPE_DB_CACHE_DIR`, else
  `~/.cache/grype/db`. On success the command prints the resolved cache path and a
  database build date when Grype reports one. If it does not, the command labels the
  local database modification date separately; that date is not a build date.
- Requires Grype on `PATH`; if it is missing the command exits 15 with install guidance.
- Concurrent runs are serialized with a file lock, so parallel CI jobs sharing a cache
  do not race on the download.

Typical flow:

```bash
craevidence db update                       # populate / refresh the cache (network)
craevidence db status                       # inspect local cache (no network)
```

## `db status`

Inspect the local Grype vulnerability database cache without a network call.
No API key is required.

```
craevidence db status [--cache-dir <dir>]
```

It reports the resolved cache path, whether Grype is installed, whether a local
`vulnerability.db` is present, the DB build date from explicit local metadata, any
archive capture date hint, the local DB modification date, the schema version, and
whether the cache appears stale. Age uses the first truthy value in this order:
explicit build date, archive capture date hint, then local modification date. It
selects the value before parsing it, so an invalid selected date leaves status
unknown instead of falling through. A date is stale only when its parsed age is
more than 30 whole days. An archive capture hint and local modification date are
not build dates, and neither proves that every database provider is current.

## `draft`

Generate skeleton compliance documents locally. No `CRA_EVIDENCE_API_KEY` is
required. Every output is a draft to review and complete before use.

### `draft vex`

Produce a VEX skeleton from the local scan findings, one statement per finding
with status `under_investigation`, for you to triage. Emits
[OpenVEX](https://openvex.dev/) by default or CSAF 2.0 VEX with `--format csaf`.

```
craevidence draft vex [PATH]
  [--image <image-ref>]
  [--sbom <sbom.json>]
  [--format openvex|csaf]   # default: openvex
  [--output-file, -o <out.vex.json>]
```

- It runs the same finding pipeline as `check` (Grype when installed and
  working, with OSV.dev as the fallback when it is absent or fails), then emits one statement per finding. The status is always
  `under_investigation`; it never pre-fills `not_affected` or `fixed`, so the
  tool never asserts non-exploitability on your behalf.
- `--format csaf` emits a CSAF 2.0 VEX document instead. We already consume CSAF
  VEX in `check --vex`, so the CSAF skeleton round-trips through the same path.
- Fill in a real `justification` (or `impact_statement`) and set the status,
  then feed the file back into `craevidence check --vex <file>`. The round-trip
  is exact: only `fixed`, or `not_affected` with a rationale, suppress a finding.

### `draft advisory`

Produce a CSAF 2.0 security advisory skeleton from the local scan findings, one
vulnerability entry per finding, for you to complete and publish through your own
process.

```
craevidence draft advisory [PATH]
  [--image <image-ref>]
  [--sbom <sbom.json>]
  [--output-file, -o <advisory.json>]
```

- It runs the same finding pipeline as `check` (Grype when installed and
  working, with OSV.dev as the fallback when it is absent or fails), then emits a draft CSAF 2.0 advisory (`document.category`
  `csaf_security_advisory`). Each entry carries placeholder `notes`, a
  `vendor_fix` remediation, and a `product_status` referencing the affected
  component, for you to fill in.
- This is a **draft skeleton only**. It does not publish, sign, distribute, or
  time-stamp an advisory. Review and complete every entry before use.

### `draft security.txt`

Emit an [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) `security.txt`
template, or validate an existing one.

```
craevidence draft security.txt [--output-file, -o <path>]
craevidence draft security.txt --validate <path>|- [--fail-on-invalid]
```

- Without `--validate` it prints a `security.txt` template with placeholder
  values. Edit `Contact`, `Policy`, and `Canonical` before publishing to
  `/.well-known/security.txt`. The file is watermarked as a draft.
- `--validate <path>` (or `-` for stdin) checks an existing file instead.
  Errors (RFC 9116 MUST violations): a missing or non-URI `Contact`, a web
  `Contact` not using `https`, and a missing, duplicate, or non-RFC-3339
  `Expires`, or an already expired `Expires`. Warnings: a soon-to-expire
  `Expires` (within 30 days) and any leftover placeholder values. Validation is advisory and exits 0; pass
  `--fail-on-invalid` to exit 7 when it finds errors.

### `draft risk-assessment` and `draft threat-model`

Scaffold compliance YAML seeded from your SBOM components. Neither needs an API
key or contacts CRA Evidence. `draft
threat-model` makes no network call; `draft risk-assessment` runs a local
vulnerability scan that by default uses the network for vulnerability data.

```
craevidence draft risk-assessment [PATH] [--sbom <sbom.json>] [--template <id>] [--product <name>] [--org <name>] [-o <out.yaml>]
craevidence draft threat-model    [PATH] [--sbom <sbom.json>] [--diagram <arch.mmd>] [--product <name>] [--org <name>] [-o <out.yaml>]
```

- They parse an SBOM (from `--sbom`, an SBOM file path, or one generated from a
  directory) and pre-fill risk/threat subjects from the real component names.
  `draft risk-assessment` also uses the local finding pipeline to seed starter
  vulnerability risks with the detected CVE severity when scan data is available.
- `draft threat-model --diagram <arch.mmd>` instead reads your existing Mermaid
  architecture diagram and seeds **one threat per data flow**: components become
  capabilities, subgraphs become trust-boundary groups, and boundary-crossing
  flows come first. Each threat is a bracketed STRIDE prompt you complete. No
  `mmdc` or network is needed; it is a plain text parse.
- These are deterministic **starter drafts, not reasoned assessments**: the tool
  has no model and cannot judge your risks or threats for you. Bracketed
  placeholders mark what you must complete.
- They emit the same compliance YAML as `compliance-as-code template`, so a
  draft can be validated and uploaded through that path.

## `eol-check`

![craevidence eol-check reporting end-of-life components from an SBOM](demo-eol-check.gif)

Flag SBOM components whose version is past end-of-life, using the public
[endoflife.date](https://endoflife.date) dataset. No API key. Advisory only:
it never gates a pipeline (it always exits 0 on success), and **being past
end-of-life is not the same as being vulnerable**.

```
craevidence [--output text|json|sarif] eol-check [PATH]
  [--sbom <sbom.json>]
  [-o <path>]
```

`markdown` is not supported; passing `--output markdown` prints a notice to stderr and falls
back to `text`.

- It parses an SBOM (from `--sbom`, an SBOM file path, or one generated from a
  directory) and looks up each component name against endoflife.date. Matching
  is exact on the product slug to keep false positives low.
- Most components are not tracked by endoflife.date. Those are counted as having
  no endoflife.date data and are **not** evaluated; a clean result means "no
  end-of-life among the products endoflife.date recognizes", not "no end-of-life
  software".
- Beyond end-of-life, it reports each recognized component's **support status**
  (active support / security-only / unknown / past EOL) from the endoflife.date
  `support`/`eoas`/`lts` fields. Upstream dependency EOL can be one input when
  reviewing product support periods. This report does not produce or verify the
  manufacturer's published support commitment. Verify against the vendor's
  stated support dates.
- Lookup availability is separate from support status. JSON includes
  `lookup_status` (`available`, `partial`, `unavailable`), `unavailable_products`
  and each finding's `lookup_available`. Saved SARIF retains the report-level
  availability fields. Failed lookups stay visible and the command remains
  advisory; zero EOL findings alone does not establish that lookup succeeded.

## `egress-check`

Inventory the remote-data-processing indicators in your product: known
telemetry, analytics, error-reporting, and cloud SDKs in the SBOM, plus
hard-coded external URLs in your source. **100% local, no network, no API key.**
Advisory only: it never gates (always exits 0 on success), and it never claims
that personal data is processed or that anything is unlawful.

```
craevidence [--output text|json|sarif] egress-check [PATH]
  [--sbom <sbom.json>]
  [-o <path>]
```

- Layers 1 and 2 read the SBOM (from `--sbom`, an SBOM file path, or one
  generated from a directory) and match component names against an in-repo,
  non-exhaustive catalog of data-collecting SDKs and network-capable libraries.
- Layer 3 runs only when you pass a project **directory**: it walks source files
  for external URLs (loopback, `.local`, and documentation hosts are excluded)
  and lists them as **candidates to review** (this layer can be noisy).
  An explicit directory can be combined with `--sbom`; omitting the directory
  when `--sbom` is supplied leaves source scanning off.
- Use the results to review external interfaces and data flows. This tool cannot
  evidence encryption, data minimisation, personal-data processing, or lawful
  processing.

## `secrets-check`

Scan the working tree **and git history** for hard-coded credentials. **100%
local, no network, no API key.** Advisory by default (it exits 0 even when
matches are found); pass `--fail-on-match` to gate a CI job (exit code 18).

```
craevidence [--output text|json|sarif] secrets-check [PATH]
  [--no-git-history]
  [--fail-on-match]
  [-o <path>]
```

`markdown` is not supported; passing `--output markdown` prints a notice to stderr and falls
back to `text`.

- It looks for high-confidence provider patterns (AWS, GitHub, Slack, Google,
  Stripe, private-key blocks, JWTs) plus high-entropy values assigned to
  secret-like names. Obvious placeholders and templated values (`${VAR}`,
  `your_...`) are filtered to keep noise down.
- When the path is a git repository it also scans commit history, because a
  secret removed from the latest commit can still be recovered from history and
  **must be rotated, not just deleted**. Use `--no-git-history` to skip this.
- Matches are **candidate patterns only**: it never contacts a network to verify
  a secret is live, and a clean run does not prove the absence of secrets.
  Matched values are redacted; the raw secret is never printed or written.
- Use the results to review vulnerability exposure and protection of sensitive
  data.

## `config-check`

![craevidence config-check auditing a Dockerfile for insecure defaults](demo-config-check.gif)

Audit Dockerfiles, Terraform, and Kubernetes/Compose manifests for a curated set
of insecure-default and attack-surface patterns. **100% local, no network, no
API key.** Advisory by default (it exits 0 even when findings are reported); pass
`--fail-on-match` to gate a CI job (exit code 19).

```
craevidence [--output text|json|sarif] config-check [PATH]
  [--fail-on-match]
  [-o <path>]
```

`markdown` is not supported; passing `--output markdown` prints a notice to stderr and falls
back to `text`.

- **Dockerfile and IaC checks:** containers running as root (no `USER`, or `USER
  root`), `privileged`/`hostNetwork` pods, `allowPrivilegeEscalation`, broad Linux
  capabilities, binding to `0.0.0.0`, world-open ingress (`0.0.0.0/0`), public
  storage ACLs, and `ARG`/`ENV` names that match a credential-like pattern
  (password, secret, token, api_key, private_key, credential). The credential-name
  check flags the variable NAME only and may fire on non-secret identifiers such as
  `TOKEN_ENDPOINT_URL`; confirm before acting. If a flagged variable carries a real
  secret, use a BuildKit secret mount (`RUN --mount=type=secret`) or inject the
  value at runtime.
- **GitHub Actions workflow checks** (`.github/workflows/*.yml|yaml`): direct
  interpolation of untrusted event data (`${{ github.event.issue.title }}` etc.)
  into shell scripts (script injection), use of the `pull_request_target` trigger
  (runs with write permissions and secrets even for forks), and deprecated
  `::set-output`/`::save-state` workflow commands (deprecated, replace with
  `GITHUB_OUTPUT`/`GITHUB_STATE`). This is **not a full workflow
  linter**; use [actionlint](https://github.com/rhysd/actionlint) for complete
  coverage.
- It is **deliberately narrow and not a Checkov/KICS/hadolint replacement**: use
  those for full coverage. Findings are **candidates to review**, not a
  determination, and a clean result does not prove a secure-by-default
  configuration.
- Use the results to review secure defaults and attack-surface exposure. Static
  scanning cannot observe every runtime or organisational control.
  Recognized files that cannot be read are counted as skipped, rather than
  scanned. JSON and SARIF mark partial results; the existing finding-only
  `--fail-on-match` gate does not fail solely because files were skipped.

## `code-evidence`

Generate local Java, C#, Rust, C, or C++ semantic evidence without invoking the project build:

```
craevidence code-evidence PATH --language java --output evidence.json
craevidence code-evidence PATH --language csharp --output evidence.json
craevidence code-evidence PATH --language rust --output evidence.json
craevidence code-evidence PATH --language c --output evidence.json
craevidence code-evidence PATH --language cpp --output evidence.json
craevidence code-check PATH \
  --semantic-evidence evidence.json
```

The Java profile requires a local Java runtime that exposes the standard JDK
compiler module. It passes every Java source directly to the compiler API with
annotation processing, implicit compilation, the class path, and the source
path disabled. It does not read or execute Gradle, Maven, project plugins,
application classes, or source static initializers. Any compiler error or
source change prevents the envelope from being written. This narrow profile
will not analyze projects that require external types to compile; that is
reported as a failed evidence run, not a clean result. Source code and evidence
are not uploaded. The CLI container does not include a JDK. Generate the
envelope in a Java-enabled job or host installation, then mount the unchanged
source tree and envelope into the container for `code-check`.

The C# profile requires .NET SDK 8.0.423 with reference pack 8.0.29. It compiles
the shipped analyzer directly with Roslyn and passes only the trusted framework
references and selected `.cs` files. It does not load a project, solution,
props, targets, NuGet, MSBuild, generators, plugins, or target binaries. The
subprocess environment is allowlisted so inherited .NET startup hooks and
profilers are not loaded. Compiler errors, source changes, unsupported SDKs,
missing references, and malformed analyzer output prevent the envelope from
being written. The CLI container does not include a .NET SDK.

The Rust profile needs no Rust toolchain. It reads a single non-workspace Cargo
package and accepts Rust editions 2018, 2021, and 2024 with a normal reqwest
dependency that resolves to the exact crates.io reqwest 0.12.24 lock record and
checksum. It records direct literal-true TLS verification disablement only when
the source uses a leading absolute extern-prelude path. It does not invoke
Cargo, rustc, build scripts, proc macros, target code, or the network.
Workspaces, overrides, Cargo configuration, application-owned extern aliases,
unsupported dependency forms, and stale or malformed inputs fail closed.

The C and C++ profiles use separate C17 and C++17 options and require an exact
libclang library plus exact system-header hashes. Native installs support the
Ubuntu clang 18.1.3 profile. The CLI container carries a Debian 13 libclang
18.1.8 frontend and required headers for both supported image architectures.
It does not include a clang or GCC compiler driver, linker, project build tool,
or compiler plugin. The producer invokes only the frontend library, disables
inherited include-path overrides, and never runs target code or the network.
Generate and consume an envelope in an environment with the same exact
frontend assets. A profile, library, option, source, or header mismatch fails
closed and becomes degraded coverage under a strict `code-check` policy.

## `code-check` (alias: `sast`)

Scan source code for potential security weaknesses using
[Opengrep](https://github.com/opengrep/opengrep). **Local by default: no
network and no API key. Source code is not uploaded.** With `--upload`, the CLI
sends sanitized finding metadata to your CRA Evidence account. Findings are
advisory by default; pass `--fail-on` to gate a CI job (exit 27 for a finding,
or 29 when parser coverage is degraded).

```
craevidence [--output text|json|sarif] code-check [PATH]
  [--rules <rules-dir-or-file>]
  [--fail-on note|warning|error]
  [--timeout <seconds>]
  [--rule-timeout <seconds>]
  [--exclude <pattern>]...
  [--include-experimental]
  [--semantic-evidence <envelope.json>]...
  [--upload [--product <slug> --version <number>]]
  [-o <path>]
```

`markdown` is not supported; passing `--output markdown` prints a notice to stderr and falls
back to `text`.

- Supported platform wheels and the CLI container include the pinned official
  Opengrep executable. No scanner is downloaded when a scan starts. An
  engine-free source install can use `CRA_EVIDENCE_OPENGREP` or an `opengrep`
  executable on `PATH`.
- The default bundled pack contains 54 rules: 42 focused Python rules covering SQL
  injection (structural and intrafile taint),
  OS command injection (structural and intrafile taint), unsafe deserialization
  (`pickle` and unsafe `yaml.load` forms), code injection via `eval`/`exec`,
  Flask, Django, SQLAlchemy, and JWT misuse. Taint rules also cover untrusted
  input reaching `subprocess` shell mode, `os.system`, and `os.popen`, plus one
  import-bound Go rule for direct `crypto/tls` dial calls with verification
  disabled and no custom callback, plus one compiler-attested Java rule for
  literal weak algorithms passed to the JDK `MessageDigest.getInstance` API,
  plus one PHP rule limited to a literal global `\unserialize` call whose
  focused first argument is derived from a reviewed HTTP superglobal source.
  One C# rule reports the exact framework accept-any certificate-validator
  assignment only when semantic evidence resolves both properties to signed
  `System.Net.Http.HttpClientHandler`. One Rust rule requires static crates.io
  package and absolute-path evidence for reqwest TLS verification disablement.
  Separate C and C++ rules require exact supported libclang C17 or C++17
  array-bounds diagnostics for a direct decimal-literal
  fixed-`uint8_t`-array write. A second rule per language requires libclang to
  bind a direct system `printf` format argument to global `main`'s own second
  parameter. A third requires the same binding for a direct system-shell
  command, including the C++ `std::system` spelling. One JavaScript and
  TypeScript rule reports an
  assigned odd integer literal above the exact binary64 safe-integer boundary.
  Another 50 focused rules across C, C++, C#, Go, Java,
  JavaScript/TypeScript, PHP, Python, and Rust are experimental. They stay
  opt-in where precision is unmeasured or below the bar, or where parser
  coverage, written-name type matching, and intrafile taint limits make a clean
  result too weak for default use. Use `--include-experimental` to run them.
  The output states the exact enabled rule count for every language; no group
  is presented as general SAST coverage.
  Pass `--rules` to use your own rules instead.
- `--semantic-evidence` consumes a versioned external envelope for bundled
  rules that declare an exact semantic policy. The CLI verifies source and
  evidence digests, the adapter profile, isolation claims, successful analysis,
  and the resolved occurrence. `code-check` does not execute Java, .NET,
  MSBuild, or an analyzer. A missing or invalid
  envelope suppresses the semantic-required candidate and reports degraded
  coverage; a resolved application-owned lookalike is rejected without being
  reported as a vulnerability. A raw candidate with no semantic occurrence is
  degraded coverage, including code hidden by the selected compiler profile.
  The C and C++ producers load distinct fixed libclang frontend profiles with
  hashed system-header roots and never invoke a project build, linker, compiler
  plugin, or target code. The C# framework
  `MD5.Create` candidate remains experimental because valid
  non-security checksum uses exist. The exact framework accept-any validator
  assignment and Java JDK `MessageDigest.getInstance` literal rule are
  enabled by default after their language-specific evidence gates passed. The
  C# rule uses a definitional framework-ownership proof plus compiling shadow
  controls; the Java rule uses its pinned corpus, compiling-shadow, and
  real-project gates. Their broader companions remain experimental.
- The CLI always gives Opengrep an explicit local rules path and disables its
  version check. It does not use Opengrep's `auto` configuration or download
  registry rules. This keeps the default scan offline and avoids redistributing
  third-party registry rules whose licence does not permit that use.
- Default excludes: `tests`, `test`, `__tests__`, `vendor`, `node_modules`,
  `.git`, `dist`, `build`. Additional `--exclude` flags are additive.
- The displayed file count is Opengrep's target selection, not proof that every
  visible source file produced a usable AST. Python whole-file syntax failures,
  engine-reported parse failures, source languages with no enabled rules, and
  visible source files omitted by the engine mark coverage degraded. Explicit
  `--exclude` paths are not reported as missing coverage.
- `--fail-on error` exits 27 when any `error`-level finding is found. `--fail-on
  warning` exits 27 on any `warning` or `error` finding. `--fail-on note` exits
  27 on any finding. Advisory (exit 0) by default. When `--fail-on` is set and
  the scan itself fails or evaluates zero files, the command exits 1 with or
  without `--fail-on`. A recoverable file parse error is degraded coverage:
  findings from other evaluated code are still rendered, and an explicit
  `--fail-on` policy exits 29 so a pipeline can distinguish the run from a clean
  scan using the exit code alone. Engine errors and visible source files that
  were not analyzed also produce exit 29 under an explicit `--fail-on` policy.
- `--upload` uploads the SARIF result to CRA Evidence after a successful scan.
  Pass `--product` and `--version` (or rely on `.cra/evidence.yaml`). Upload is
  refused when the scan did not complete and when the SARIF output exceeds 10 MiB.
  Source snippets, absolute workspace paths, invocation arguments, environment
  variables, related locations, and automatic fixes are removed before upload.
  Taint-flow locations remain without their source messages.
- Findings are **potential weaknesses to review**, not a determination. A clean
  result does not prove the absence of vulnerabilities.
- This command does not scan for secrets (use `secrets-check`) or
  infrastructure-as-code misconfigurations (use `config-check`).

Run it in CI without an account or a separate scanner installation:

```yaml
# GitHub Actions - no API key needed
jobs:
  cra-code-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: craevidence/cli@v4
        with:
          command: code-check
          path: .
          fail-on: error
          # include-experimental: true
```

```yaml
# GitLab CI - no API key needed
cra-code-check:
  extends: .cra-evidence-code-check
  variables:
    CRA_CHECK_PATH: .
    CRA_CHECK_FAIL_ON: error
    # CRA_CODE_CHECK_INCLUDE_EXPERIMENTAL: 'true'
```

## `compliance-as-code template --offline`

![craevidence compliance-as-code template scaffolding a risk catalog offline](demo-scaffold.gif)

Scaffold starter compliance YAML with `compliance-as-code template`. By default it
pre-fills real product, org, and SBOM-component data from your account; add
`--offline` (with `--product`/`--org`) to generate locally with no API key and
no network. Add `--sbom <sbom.json>` with `--offline` to seed RiskCatalog or
ThreatCatalog subjects from local components; without `--sbom`, offline output
uses placeholders you must replace. Install `cue` for local validation.

## `assessment`

Scaffold and gate a local CRA Annex I applicability assessment. No account or API
key, no network. The matrix and catalogs are starters you complete; the gate
checks structured gaps only, so it is **not an audit and exit 0 does not prove
compliance**.

```
# List the bundled product-type templates
craevidence assessment templates

# Scaffold from a template (multi-select runs in a terminal; recommended items pre-checked)
craevidence assessment new --template consumer-iot --product "My Camera"

# Lint the matrix and gate CI
craevidence assessment check
```

`assessment new` writes three files into `.cra/` (configurable with
`--output-dir`) and never overwrites an existing file:

- `assessment.yaml` - the applicability matrix: one row per canonical Annex I
  requirement (Part I(1), the thirteen Part I(2) letters, the eight Part II
  duties), with its applicability, implementation status, and any justification.
- `risk-catalog.yaml` and `control-catalog.yaml` - Gemara starters seeded from the
  risks and controls you select, in the same shape as `compliance-as-code template`.

Pass `--non-interactive` (or run in CI) to keep the recommended items without a
prompt. With no `--template`, the product type is auto-detected from build and
manifest files in the path; it only suggests, and asks you to pass `--template`
when the signal is unclear.

`assessment check` lints the matrix and exits non-zero on:

- **exit 25** - a mandatory requirement (Part I(1) or any Part II duty) is absent,
  marked not-applicable, or applicable with no implementation recorded.
- **exit 26** - a Part I(2) requirement is marked not-applicable with no
  justification (the CRA requires a clear justification in the technical
  documentation for every requirement treated as not applicable).

Two optional committed files tune the gate, both auto-discovered in `.cra/`:

- `assessment-gate.yaml` - `fail_on` selects which conditions block
  (`missing_mandatory`, `unjustified_waiver`); others are reported but advisory.
  It can also set the `matrix` and `exceptions` paths.
- `assessment-exceptions.yaml` - per-requirement justifications. An entry can
  justify a Part I(2) not-applicable decision, or record that a mandatory duty is
  `addressed_elsewhere`, without editing the generated matrix. A mandatory
  requirement can never be marked not-applicable, in the matrix or here.

`--template`, `--matrix`, `--config`, and `--exceptions` override the defaults.
Gate and exception files reject repeated mapping keys; existing null/default and
list-entry validation rules still apply.
You can also seed a product-type risk set into the existing scaffold with
`craevidence draft risk-assessment --template <id>` or
`craevidence compliance-as-code template --type risk-catalog --template <id>`.

`assessment templates` and `assessment check` support `--output text` and `--output json` (via
the group-level `--output`). `sarif` and `markdown` are not supported; passing either prints a
notice to stderr and falls back to `text`.

## `version`

Show the CLI version.

```
craevidence version
```
