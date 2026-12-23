# Security

## Report a vulnerability

Please do not describe a vulnerability in a public issue. Use **Report a
vulnerability** on the [Security tab](https://github.com/ReticleWorks/docking-collar/security).
If that button is missing, open an issue that says only that you need a private
channel, and we will arrange one.

Include the version from `collar version`, the configuration with its keys removed,
and the steps to reproduce the problem.

## Supported versions

Only the latest release gets security fixes.

## What counts

These would be vulnerabilities, for example:

- an agent reads, writes or calls something its policy does not grant
- a path or a link leads out of a shared folder
- a catalog request reaches another host than the declared one
- a credential appears in a result, a receipt or a log
- a web page or a remote client reaches a server that listens on loopback

[ARCHITECTURE.md](ARCHITECTURE.md#what-is-trusted) says what Docking Collar trusts.
