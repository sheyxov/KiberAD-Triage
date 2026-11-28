# KiberAD-Triage

> **Blazing-fast, 100% offline Active Directory exposure triage & reporting CLI.**  
> Built by **[KiberAx](https://kiberax.com)** | Security Toolkit: **[tools.kiberax.com](https://tools.kiberax.com)**

**KiberAD-Triage** parses BloodHound CE / Legacy JSON exports (`users.json`, `groups.json`, `computers.json`, `domains.json`, `gpos.json`, `ous.json`) and LDAP / NetExec (`nxc`) dumps locally—with **zero network calls** and **zero Neo4j overhead**—to highlight high-risk Active Directory exposures and export executive-ready **PDF**, **Markdown**, and **JSON** reports in seconds.

<img width="2369" height="1134" alt="image" src="https://github.com/user-attachments/assets/8a552535-81b7-4503-a929-c0c2bed89dab" />


---

## Key Capabilities

- **100% Offline & OPSEC-Safe:** Operates strictly on local JSON files; never connects to a domain controller or external server.
- **High-Signal AD Checks:**
  - `kerberoastable` — Enabled accounts with Service Principal Names (`hasspn=true`)
  - `as-rep` — Accounts without Kerberos pre-authentication (`dontreqpreauth=true`)
  - `delegation` — Unconstrained delegation on non-DC hosts (`unconstraineddelegation=true`)
  - `dcsync` — Replication rights (`GetChanges` / `GetChangesAll` / `DCSync`)
  - `acl` — Dangerous ACEs (`GenericAll`, `WriteDacl`, `WriteOwner`, `ForceChangePassword`) on Tier-0 / protected objects
- **Interactive Dark-SOC Dashboard:** Rich terminal UI with KPI exposure cards, category filtering, and arrow-key navigation.
- **Multi-Format Executive Reporting:** One-click export to **PDF** (with executive summary, KPI breakdown & remediation guidance), **Markdown**, and **JSON**.

---

## Quick Setup

Requires **Python 3.10+**.

```bash
git clone https://github.com/sheyxov/KiberAD-Triage.git
cd KiberAD-Triage

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
## Usage

### 1. Interactive Mode (Recommended)
Launch the interactive dashboard and point it to your BloodHound/LDAP export directory or single `.json` file:

```bash
kiberad
```

### 2. Direct CLI Mode (Automation & CI/CD)

```bash
# Scan a BloodHound export directory and export JSON, Markdown, and PDF reports
kiberad scan --dir ./bh_export/ --json report.json --md report.md --pdf report.pdf

# Filter by specific categories and minimum severity
kiberad scan --dir ./bh_export/ --only kerberoastable,acl --min-severity HIGH

# Point directly to a folder path (auto-generates timestamped report filenames)
kiberad scan --dir ./bh_export/ --pdf ./reports/
```

---

## Project Structure

```text
KiberAD-Triage/
├── main.py              # Typer CLI & interactive entry point
├── core/
│   ├── parser.py        # BloodHound CE/Legacy & LDAP/nxc JSON parser
│   ├── analyzer.py      # Exposure detection engine
│   ├── ui.py            # Rich executive dashboard & Questionary menus
│   ├── exporter.py      # PDF, Markdown & JSON report generator
│   └── models.py        # Typed dataclasses & severity models
└── tests/               # Unit tests (pytest)
```

---

## Testing

```bash
python3 -m pytest -q
```

---

## Disclaimer

This tool is intended strictly for authorized defensive security assessments, Active Directory hardening reviews, and educational lab environments. Validate all findings against organizational context before applying changes.
