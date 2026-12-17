# depaudit

depaudit audits the dependencies of npm and Composer projects. It reads `package-lock.json` and `composer.lock` (transitive dependencies included), checks every exact version against the [OSV](https://osv.dev) database, and applies a cooldown rule to versions that were published recently.

- Packages are identified with [Package URL (PURL)](https://github.com/package-url/purl-spec): `pkg:npm/...` and `pkg:composer/...`.
- Vulnerabilities come from the OSV batch API, cached on disk, with retries and timeouts.
- Publish dates come from the npm registry and Packagist.
- Reports in the terminal, as JSON, or as a self-contained HTML file.

There are no runtime dependencies. It needs Node.js 20 or newer.

## Installation

The package is being published to npm as `@daniel-villada/depaudit`. Until that release is confirmed on the registry, install from a clone:

```bash
git clone git@github.com:daniel-villada/depaudit.git
cd depaudit
npm link          # puts "depaudit" on your PATH
depaudit --version
```

To remove it, run `npm unlink -g depaudit` from the same folder.

Once published, install it globally with:

```bash
npm i -g @daniel-villada/depaudit
```

The command stays `depaudit` under either method.

## Usage

```bash
depaudit                                   # analyse the current folder
depaudit --path ./my-app --cooldown-hours 72
depaudit --path ./my-app --html report.html
depaudit --path ./my-app --format json > audit.json
depaudit --path . --fail-on critical       # exit 1 when a critical issue exists
```

`--path` accepts a folder (every supported lockfile in it is read) or a lockfile path. Subfolders are not scanned, so in a monorepo run depaudit on each package.

### Options

| Option | Description | Default |
|---|---|---|
| `--path <ruta>` | Folder or lockfile to analyse | `.` |
| `--cooldown-hours <n>` | Cooldown window for recent versions | `48` |
| `--format <terminal\|json\|html>` | Output format | `terminal` |
| `--html <archivo>` | Also write an HTML report | none |
| `--fail-on <critical\|high\|cooldown\|none>` | Make the exit code depend on findings | `none` |
| `--limit <n>` | Rows per section in the terminal output | `15` |
| `--cache-dir <ruta>` | Cache location | `~/.cache/depaudit` |
| `--no-color` | Disable ANSI colours (`NO_COLOR` is also respected) | colours on a TTY |
| `-v, --version` | Print the version | |
| `-h, --help` | Show help | |

`--fail-on` levels:
- `critical`: fails when a package has status `CRITICAL_FIX_NOW`.
- `high`: fails when any finding has severity CRITICAL, HIGH or MALICIOUS.
- `cooldown`: fails on any finding other than `OK` or `UNVERIFIED`.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Analysis finished and `--fail-on` was not triggered |
| `1` | `--fail-on` was triggered |
| `2` | Usage error, unreadable lockfile, or runtime error |

## Statuses

Every package gets one status and one recommended action.

| Status | Meaning | Cooldown applies? |
|---|---|---|
| `CRITICAL_FIX_NOW` | Critical vulnerability, or a package flagged as malicious | No |
| `UPGRADE_RECOMMENDED` | High or medium vulnerability with a known fix. Shows the lowest safe version | Yes, the target version is checked too |
| `NO_FIX_AVAILABLE` | High or medium vulnerability with no published fix | — |
| `HOLD_COOLDOWN` | Version published less than N hours ago, with no high or critical advisory. Shows the hours left | — |
| `UNVERIFIED` | OSV could not be queried for this package | — |
| `OK` | No action required | — |

## How severity is decided

1. The OSV advisory's `database_specific.severity` or `ecosystem_specific.severity` is used when present (GitHub advisories use CRITICAL, HIGH, MODERATE, LOW).
2. Otherwise the CVSS v3.x base score is computed from the vector.
3. CVSS v4 vectors without a label are reported as `UNKNOWN`.

Advisories whose ID starts with `MAL-` are treated as malicious.

## HTML report

The report is one file with inline CSS and JavaScript, and it sends no requests. It has two tabs, one for packages that need attention and one for packages that are OK. Each row summarises its vulnerabilities by severity, and a "Ver vulnerabilidades" control expands the full list. Filters cover status, severity, ecosystem, direct or transitive, and free text.

## Data sources

- OSV: `https://api.osv.dev/v1` (vulnerability queries and details)
- npm: `https://registry.npmjs.org` (publish times)
- Packagist: `https://repo.packagist.org/p2` (publish times)

Requests carry only the package name and version. Nothing from the project is uploaded. Responses are cached in `~/.cache/depaudit` for 6 hours (queries), 7 days (advisory details) and 24 hours (publish times). If a request fails and an older cache entry exists, that entry is used and a warning is printed.

## Limitations

- A lockfile is analysed as it is. Ranges in `package.json` or `composer.json` are not checked for compatibility with the suggested version.
- The "lowest safe version" is the highest of the individual minimal fixes. It may cross major versions.
- Composer `dev-*` versions have no release date and cannot be matched reliably against OSV.
- Publish dates reflect the registry at the time of the run. If the registry cannot be reached, the date from the lockfile is used when it exists.

## Development

```bash
npm test
npm pack --dry-run
```

Layout:

```
bin/depaudit.js          entry point
src/cli.js               options and exit codes
src/engine.js            lockfiles -> OSV -> registry -> policy
src/policy.js            statuses and cooldown rules
src/osv.js               OSV client and advisory normalisation
src/adapters/            one module per ecosystem (npm, composer)
src/report/              terminal and HTML renderers
test/                    unit tests and fixtures
```

See [CONTRIBUTING.md](CONTRIBUTING.md) to get started, [SECURITY.md](SECURITY.md) to report a vulnerability, and [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

MIT. See [LICENSE](LICENSE).
