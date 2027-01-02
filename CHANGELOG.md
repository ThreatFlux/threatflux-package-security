# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use [Semantic Versioning](https://semver.org/spec/v2.0.0.html) within the normal pre-1.0 compatibility rules.

Some early versions, such as 0.1.7, have no section here. [GitHub Releases](https://github.com/ThreatFlux/threatflux-package-security/releases) lists every published version.

## [Unreleased]

## [0.3.4] - 2027-01-02

### Fixed

- Java archives in which several entries have the same name get a `Medium` finding
  in `detailed_findings`. It says how many names are repeated, and its evidence lists
  up to `MAX_EVIDENCE_PER_PATTERN` of them with their number of entries. The
  repetition was not reported before. The archive is still accepted, its score does
  not change, and the analysis still uses the last entry with each name. See
  [Behavior and guarantees](docs/BEHAVIOR.md#java).
- A package without any risk signal has the score `0.0` instead of `-0.0`.

### Changed

- The `basic_usage` example prints the detailed findings.
- Updated `serde_json` to 1.0.158 and other locked dependencies.

## [0.3.3] - 2026-12-28

### Changed

- Updated `tokio` to 1.55.1, `async-trait` to 0.1.95 and other locked dependencies.
- The pinned development and CI toolchain is Rust 1.101.0. The minimum supported
  Rust version stays 1.95.0.

## [0.3.2] - 2026-12-26

0.3.1 reached `main` but was never tagged or published. Its changes ship in
this release.

### Changed

- Auto Release also accepts a release proposal from a listed maintainer when
  another repository writer approves its exact head. `docs/RELEASING.md`
  describes this path and how to recover a version that was never tagged.
- Updated dependencies to current stable versions, including `toml` 1.2.3,
  `zip` 9.10.1, `tokio` 1.55.0 and Serde 1.0.230.
- The pinned development and CI toolchain is Rust 1.100.1. The minimum
  supported Rust version stays 1.95.0.

## [0.3.0] - 2026-11-22

### Changed

- The optional `Vulnerability::published_date`, `Vulnerability::updated_date`,
  and `DatabaseStatistics::last_updated` fields use the crate's `AdvisoryTimestamp`
  type in 0.3. Existing wire values retain their UTC representation, nanosecond
  precision, leap seconds, and signed expanded-year range. See the
  [0.3 migration guide](docs/MIGRATING_TO_0.3.md) for Rust caller changes.
- Updated `regex` to 1.13.2, `toml` to 1.2.2, and `zip` to 9.8.1.
- Auto Release proposes version bumps through a code-owner-reviewed pull
  request. Tagging waits for CI and Security on the merged version.

### Security

- Replaced the unmaintained `chrono` dependency with `time` calendar support to clear
  RUSTSEC-2026-0543.

## [0.2.6] - 2026-11-13

### Changed

- Releases use the verified release publisher, and release previews run with
  read-only access.

## [0.2.5] - 2026-11-13

### Changed

- Updated stable tooling. Releases publish one at a time.

## [0.2.4] - 2026-11-12

### Changed

- Refreshed dependencies to current stable versions.

## [0.2.3] - 2026-10-31

### Changed

- Upgraded Tokio to 1.54.1.

### Fixed

- `release.yml` replaces a GitHub release body that is only its
  `## Release <tag>` heading with GitHub's generated notes for the changes
  since the previous release. The shared release action lists only breaking,
  feature, and fix commits, so v0.2.2, cut from `ci:` and `docs:` commits, was
  published with a heading-only body and its notes had to be written by hand.

## [0.2.2] - 2026-10-06

### Added

- `release.yml` and `auto-release.yml` accept a `dry_run` dispatch input that
  rehearses a release without tagging, releasing, or publishing; see
  [docs/RELEASING.md](docs/RELEASING.md#rehearse-a-release).

### Changed

- `auto-release.yml` cuts releases with the ThreatFlux automation GitHub App
  through the shared reusable workflow v0.7.7. The App's tag push starts
  `release.yml` through its tag trigger, and the reusable workflow skips its
  explicit dispatch on that path, so `release.yml` runs once per release; see
  [docs/RELEASING.md](docs/RELEASING.md#automated-releases).

### Security

- `release.yml` publishes to crates.io only through trusted publishing. It no
  longer falls back to an organization registry-token secret when the OIDC
  exchange fails, and a failed exchange now fails the release instead of being
  ignored.

## [0.2.1] - 2026-08-11

### Changed

- Refreshed every dependency requirement to the latest stable release,
  including `tokio` 1.53.1, `regex` 1.13.1, `toml` 1.1.4, and `chrono` 0.4.45.
  No API change.

### Fixed

- The README told readers the crate was unpublished and to pin a git commit;
  0.2.0 has been on crates.io since 2026-08-03, so it now shows the real
  install snippet and carries crate and documentation badges.
- `release.yml` can be dispatched at a tag and `auto-release.yml` dispatches it,
  so an automated tag still publishes. GitHub does not start workflows for
  pushes authored by `GITHUB_TOKEN`, which left tag-triggered publishing dead.

## [0.2.0] - 2026-08-03

### Added

- Explicit behavior, security-boundary, testing, migration, and release documentation.
- Focused examples for unified analysis and application-owned pattern sets.
- Reproducible CI, security, documentation, and trusted-publishing automation.
- npm/Python vulnerability-database injection with result-level coverage and provenance metadata.
- A minimal injection interface plus a separate read-only `AdvisoryCatalog` browsing surface.
- Explicit unresolved-requirement reporting and public metadata, archive, pattern, and evidence limits.
- Subject-package advisory matching with subject-only and canonical subject/dependency-union result accessors.
- Golden integrity tests for every embedded advisory record and shared-CVE lookup behavior.

### Changed

- Raised the minimum supported Rust version to 1.95 and adopted the Rust 2024 edition.
- Tightened package detection, parser validation, archive handling, error reporting, and deterministic result behavior.
- Made npm/Python subject identity validation ecosystem-aware and exact-version-only; advisory interval matching now follows SemVer/PEP 440 precedence for prereleases.
- Made Python metadata/dependency precedence deterministic, preserved legacy build-only `pyproject.toml` fallback, and replaced setup.py metadata guessing with conservative static-call parsing.
- Modeled unknown requirements-file role/directness with `DependencyType::Unknown` and `Option<bool>` flags.
- Deduplicated advisory matches by ecosystem/package/advisory identity without inflating dependency summaries or risk.
- Clarified that pattern matches, name similarity, vulnerability matches, and aggregate scores are review signals rather than security verdicts.
- Made package input and retained-result limits part of the documented analysis boundary.
- Removed unused dependencies so the built-in, in-memory analysis boundary is easier to audit.
- Changed vulnerability identity to a source-native advisory ID, optional CVE alias, ecosystem package identity, CVSS source, and tri-state exploit knowledge.
- Made pattern scanning, pattern-database construction/mutation, and risk calculation fallible.
- Activated custom case-sensitive literal indicators, rejected empty match-all definitions, and attached capability-specific supply-chain evidence through `SupplyChainSignal`.
- Removed high-severity defaults that mislabeled environment access, socket construction, imports, and generic startup identifiers as exfiltration, reverse shells, process execution, or persistence.
- Made unknown maintenance, publisher-trust, security-practices, and quality data explicit with `Option` values.
- Renamed the lowest risk bucket from `Safe` to `Informational` to avoid implying a security verdict.
- Exposed deterministic database coverage, as-of, and provenance metadata with npm/Python results; Java reports that no advisory database was consulted.
- Renamed Java signature presence to `has_signature_block_entry` and limited Java security output to implemented native-library inspection.

### Removed

- Claims of direct npm tarball and Python wheel/source-archive analysis where the implementation only supports unpacked directories.
- The no-op `offline` and `concurrent` feature flags and their unused dependencies; built-in analysis is offline without a feature switch.
- Misleading database-path constructors, mutable updater APIs, the placeholder updater module, unused `AnalysisOptions`, and panic-prone `Default` implementations for fallible analyzers/pattern databases.
- Dormant Java Android/reflection/JNI/permission/API/certificate fields and unpopulated Python format/classifier/project-URL/maintainer fields.
- The incomplete internal advisory version parser from the public API surface.
- Stale file-scanner templates, bootstrap scripts, and generic repository instructions.

### Security

- Hardened handling of untrusted paths, manifests, regular expressions, and ZIP-compatible Java archives.
- Added runtime guards, strict subject names/versions, bounded and escaped evidence, fail-closed static setup.py parsing, f-string expression inspection, and sanitized TOML parse failures.
- Documented archive-expansion, network, symlink, custom-pattern, application-state, and downstream-decision trust boundaries.
- Removed incorrect `event-stream`/CVE-2018-25032 and `ua-parser-js`/CVE-2021-25033 mappings from the bundled snapshot; those CVEs do not describe those packages.

## [0.1.0] - 2025-08-14

### Added

- Initial npm, Python, and Java analysis APIs.
- Bundled vulnerability records, pattern matching, risk scoring, and typosquatting heuristics.

[Unreleased]: https://github.com/ThreatFlux/threatflux-package-security/compare/v0.3.4...HEAD
[0.3.4]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.3.4
[0.3.3]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.3.3
[0.3.2]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.3.2
[0.3.0]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.3.0
[0.2.6]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.2.6
[0.2.5]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.2.5
[0.2.4]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.2.4
[0.2.3]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.2.3
[0.2.2]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.2.2
[0.2.1]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.2.1
[0.2.0]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.2.0
[0.1.0]: https://github.com/ThreatFlux/threatflux-package-security/releases/tag/v0.1.0
