# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-16

### Added
- Parsing of `package-lock.json` (lockfile v1, v2 and v3) and `composer.lock`, including transitive dependencies.
- PURL normalization for `pkg:npm/` and `pkg:composer/`.
- Vulnerability lookup through the OSV batch API, with a disk cache and retries.
- Cooldown policy (48 hours by default, configurable) using npm and Packagist publish dates.
- Terminal, JSON and HTML reports. The HTML report has tabs, filters and collapsible vulnerability lists.
- `--fail-on` exit codes for CI use.
