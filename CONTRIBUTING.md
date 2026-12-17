# Contributing

Thanks for helping. This project is small on purpose, so a few guidelines keep it that way.

## Setup

Requirements: Node.js 20 or newer. There are no runtime dependencies to install.

```bash
git clone git@github.com:daniel-villada/depaudit.git
cd depaudit
npm test
```

## Guidelines

- Keep runtime dependencies at zero unless there is a strong reason. Discuss new ones in an issue first.
- Use ES modules and the standard library (`node:` prefix for built-ins).
- Keep comments short and only where the reason is not obvious from the code.
- Every behaviour change needs a test in `test/`.
- Any text that reaches the terminal or the HTML report must pass through `clean()` or `esc()`.
- Do not commit lockfiles from real projects, tokens, or personal data.

## Pull requests

1. Open an issue first for anything beyond a small fix.
2. Create a branch from `main`.
3. Run `npm test` and `npm pack --dry-run` before pushing.
4. Describe what changed and why. Link the issue.

## Commit messages

Use short imperative subjects, for example `Reject lockfile names with path separators`.

## Adding an ecosystem

Create `src/adapters/<name>.js` that exports `id`, `LOCKFILE`, `OSV_ECOSYSTEM`, `isValidName`, `isValidVersion`, `versionKey`, `purl`, `parseLockfile` and `fetchPublishTimes`, then register it in `src/adapters/index.js`. Add fixtures under `test/fixtures/` and cover the parser in `test/adapters.test.js`.

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
