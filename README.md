# Bug Bounty Platform

![Python](https://img.shields.io/badge/python-3.11-blue?logo=python)
![Tests](https://img.shields.io/badge/tests-41%20passed-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

Pure-Python vulnerability disclosure platform with a **CVSS v3.1 calculator**, multi-stage submission workflow, program scope management, and researcher leaderboard — no external dependencies.

## Features

| Module | Description |
|--------|-------------|
| `cvss.py` | Full CVSS v3.1 Base + Temporal scoring, vector string parse/serialize |
| `submission.py` | State-machine workflow: NEW → TRIAGING → TRIAGED → RESOLVED → DISCLOSED |
| `program.py` | Scope rules (domain, wildcard, CIDR), reward tiers, program stats |
| `platform.py` | Top-level facade: submit, triage, resolve, disclose, leaderboard |

## Submission Lifecycle

```
NEW → TRIAGING → TRIAGED → IN_REMEDIATION → RESOLVED → DISCLOSED
                ↘ NEEDS_INFO → TRIAGING
                ↘ REJECTED
```

## Usage

```python
from src import BugBountyPlatform

p = BugBountyPlatform()
prog = p.create_program("Acme VDP", "Test our infrastructure")
prog.add_scope("acme.com")
prog.add_scope("*.acme.com")

sub = p.submit("XSS in login form", "Reflected XSS via q= param", "alice", prog.id)
p.triage(sub.id, cvss_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
p.resolve(sub.id)

print(p.leaderboard())  # [{'researcher': 'alice', 'total_reward': 500.0, ...}]
```

## CVSS v3.1

```python
from src import CVSSVector, AttackVector, AttackComplexity, Impact, Scope

v = CVSSVector.from_vector_string("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
print(v.base_score())   # 9.8
print(v.severity())     # CRITICAL
```

## Running Tests

```bash
python -m pytest tests/ -q
```

## License

MIT
