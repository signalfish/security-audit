# Contributing

Issues and pull requests are welcome. For anything security-sensitive, follow
[SECURITY.md](SECURITY.md) instead of opening a public issue.

## Before you change a rule

Every rule in the skill exists because something specific went wrong, and `CHANGELOG.md` records
what. Read the entry before relaxing or deleting a rule. A rule that looks fussy usually cost a real
false result to learn.

## Standard library only

The skill and the tests use the Python standard library and nothing else. The skill has no install
step and must not acquire one: it runs inside an audit that is forbidden from installing anything.
Python 3.9 is the floor.

## Tests

Run the suite before pushing:

```bash
bash tests/run_tests.sh
```

It runs the unit tests, `py_compile` over every script and `bash -n` over every shell script. CI runs
the same on Python 3.9 and 3.12, and both must pass before a pull request can merge.

Every test names, in its docstring, the failure it protects against. A test whose purpose is unclear
gets deleted by someone who does not know what it cost.

## Releasing

Bump three things together: `VERSION.txt` in the skill, `version` in
`plugins/security-audit/.claude-plugin/plugin.json`, and the plugin's `version` in
`.claude-plugin/marketplace.json`. The suite checks that they agree.

A version bump makes the next audit run withhold its `fixed` count. That is deliberate: fingerprints
are not comparable across versions.

## Keep real targets out

Do not commit anything that identifies a real system the audit has been run against: names, URLs,
table or file names, or descriptions of specific weaknesses. Examples and fixtures use neutral names
and `example.com` addresses.
