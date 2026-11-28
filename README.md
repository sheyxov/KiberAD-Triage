# KiberAD-Triage

KiberAD-Triage is an offline Python CLI for reviewing BloodHound CE/Legacy and
LDAP/NetExec JSON exports for Active Directory configuration exposures. It
parses local files only; it does not connect to a domain, make network calls,
or use an external database.

The tool reports configuration indicators (service principal names,
pre-authentication settings, delegation, replication-right ACEs, and selected
dangerous rights on explicitly admin-protected objects) for defensive review.
It intentionally does not generate exploit instructions or privilege-escalation
attack chains.

## Install

Requires Python 3.10+.

```bash
python3 -m pip install -r requirements.txt
```

For optional faster JSON parsing, install `orjson`; the standard-library JSON
parser is used otherwise.

## Use

```bash
python3 main.py
kiberad scan --dir ./bh_export/ --json report.json --md report.md
kiberad scan --dir ./bh_export/ --pdf report.pdf
kiberad scan --dir ./bh_export/ --only kerberoast,acl --min-severity HIGH
```

`--dir` may also point to one `.json` file. Supported export filenames include
`users.json`, `groups.json`, `computers.json`, `domains.json`, `gpos.json`, and
`ous.json`; generic LDAP/NetExec JSON wrappers are also accepted.
Export destinations may be filenames or directories. Directories receive a
timestamped report filename, and omitted extensions are added automatically.

Available categories: `kerberoastable`, `as-rep`, `delegation`, `dcsync`, and
`acl`. Severity is triage guidance, not proof of exploitability. Validate each
indicator against current directory state and organizational context.

## Development

```bash
python3 -m pytest
```
