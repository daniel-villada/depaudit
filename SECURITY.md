# Security policy

## Supported versions

Only the latest released version receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. If that option is not available, open a public issue that asks for a private contact channel, without including any details.

Include:
- the affected version and operating system,
- steps to reproduce, or a minimal lockfile that triggers the problem,
- the expected and observed impact.

We aim to acknowledge reports within 5 business days.

## Scope

depaudit reads lockfiles from disk and sends package names and versions to api.osv.dev, registry.npmjs.org and repo.packagist.org. Reports that concern the handling of untrusted lockfiles, terminal or HTML output, or network requests are in scope.
