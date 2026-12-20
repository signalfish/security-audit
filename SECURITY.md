# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue or pull request.

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and click
**Report a vulnerability**. Only you and the maintainer can see the report.

Include what you found, where (file and line, or the step in `SKILL.md`), how to reproduce it, and
what an attacker or a misled user would gain.

This is a personal project maintained in spare time. Reports are read and acknowledged as soon as
practicable, but there is no guaranteed response time.

## Supported versions

Only the latest release on `main` is supported. Fixes are not backported.

## What counts

The plugin runs on the machine of whoever invokes it and reads untrusted repositories. In scope:

- **Code execution or file writes** caused by a repository under audit: crafted JSON, YAML, lockfiles,
  file names or paths that make a script run commands, write outside the run directory, or crash in
  a way that hides results.
- **Secrets leaving the machine**: anything that copies a credential found in the audited code into
  findings, SARIF, tracker issues or any other output.
- **False reassurance**: a defect that makes an audit report a weakness as fixed, absent or out of
  scope when it is not. For a security audit this is a security bug, not a quality issue.
- **Supply chain**: the toolchain setup scripts downloading or running anything they have not
  verified.
- **Templates**: a shipped workflow or config template that is unsafe to copy as documented.

Out of scope: weaknesses in the third-party scanners themselves (report those upstream), and findings
the audit produces about your own code.
