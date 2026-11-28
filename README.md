<img width="2369" height="1134" alt="image" src="https://github.com/user-attachments/assets/6653813d-c3c2-4ca9-bf08-f640e36ff239" /># KiberAD-Triage

> **Blazing-fast, 100% offline Active Directory exposure triage & reporting CLI.**  
> Built by **[KiberAx](https://kiberax.com)** | Security Toolkit: **[tools.kiberax.com](https://tools.kiberax.com)**

**KiberAD-Triage** parses BloodHound CE / Legacy JSON exports (`users.json`, `groups.json`, `computers.json`, `domains.json`, `gpos.json`, `ous.json`) and LDAP / NetExec (`nxc`) dumps locally—with **zero network calls** and **zero Neo4j overhead**—to highlight high-risk Active Directory exposures and export executive-ready **PDF**, **Markdown**, and **JSON** reports in seconds.

<img width="2369" height="1134" alt="image" src="https://github.com/user-attachments/assets/547e8ac3-4775-4201-b87d-4e126c56c0db" />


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
git clone [https://github.com/sheyxov/KiberAD-Triage.git](https://github.com/sheyxov/KiberAD-Triage.git)
cd KiberAD-Triage

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
