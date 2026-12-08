# Security policy

## Reporting a vulnerability

Please report security issues privately. Do not open a public issue.

- Email **security@getnivoryn.com**, or
- use GitHub's **Report a vulnerability** button on this repository's Security tab.

Include what you found, how to reproduce it (synthetic data only, never real credentials) and the
affected version (`nivoryn --version`).

You can expect an acknowledgement within 3 business days and an initial assessment within 10
business days. We aim to fix critical issues within 30 days and agree a disclosure date with you.
If you want it: a place in the Hall of Fame on https://getnivoryn.com/security and credit in the
release notes. We don't pay cash bounties yet.

## Supported versions

Only the latest published version of `nivoryn` on npm receives security fixes.

## What the scanner does and does not do

The scanner reads configuration files and never starts MCP servers, runs commands it finds, or
sends data over the network. Releases are published from GitHub Actions with npm provenance; the
package has no runtime dependencies. A finding that breaks one of these properties is in scope.
