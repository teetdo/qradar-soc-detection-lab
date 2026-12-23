# CLAUDE.md

Public portfolio repo documenting an isolated QRadar CE 7.3.3 SOC lab: detection
rules, evidence, and incident response. Mostly Markdown and AQL; the only code is
`tools/inspect_csv.py` (Python 3.8+, standard library only). No build or test suite.

## Communication

- Reply to the user in Vietnamese, concisely. Write repo files and commit messages in English.
- Make only the requested change; do not rewrite surrounding text.

## Where things are

- `README.md`: overview, scenario table, status legend
- `detection-rules/`: R1 (CRE rule, `.md`); R2, R3, R4 (`.aql`)
- `evidence/`: sanitized QRadar CSV exports and SHA-256 manifest
- `investigation-notes/mitre-attack-mapping.md`: technique mapping and what is not covered
- `lab-setup/README.md`: VM and network build
- `lessons-learned/troubleshooting-journal.md`: root causes of lab problems
- `playbooks/brute-force-response.md`: response steps
- `screenshots/README.md`: gallery and captions

## Lab facts

| Host | IP |
|---|---|
| Kali (attacker, WAN) | 192.168.20.10 |
| pfSense | WAN 192.168.20.1, LAN 192.168.10.254 |
| Ubuntu (SSH victim) | 192.168.10.20 |
| Windows 10 (RDP victim) | 192.168.10.30 |
| QRadar | 192.168.10.103 |

- In Linux SSH events, `sourceip` is the **victim** (192.168.10.20) because its rsyslog
  forwards the log; the attacker IP is only in the payload. Known limitation: do not
  "fix" the R1, R3 Phase 2, or R4 queries by swapping the IP.
- R2 is the early AQL workaround; R2b (CRE, distinct Destination Ports) is the final rule.
- R1b is the Windows RDP brute-force rule.
- Port scanning maps to T1046, not T1595.

## Rules

- **Never publish** real account names, hostnames, or credentials. Use `<LINUX_ACCOUNT>`,
  `<WINDOWS_ACCOUNT>`, `<ROGUE_ACCOUNT>`, `<LINUX_HOST>`; the CSVs use `labhost`.
  Private lab IPs may stay.
- CSV payloads repeat as text, base64, and hex. Redact all three.
- **Never invent results.** Mark something Verified only with direct evidence in this repo;
  keep documented limitations and caveats.
- Do not edit `evidence/` unless asked. After an approved change, regenerate the manifest
  and rerun both checks below.
- Dated screenshots are git-ignored by default. To publish one, review it for sensitive
  data, allow-list it in `.gitignore`, and add it to `screenshots/README.md`.
- When a rule, status, or technique changes, sync the README scenario table, the rule file,
  and the MITRE mapping.
- The double `.csv.csv` extension is intentional; do not rename.

## Checks

Do not read the R1 or R4 CSV in full (about 110 KB each); use the inspector.
Run from the repo root in Git Bash:

```bash
python tools/inspect_csv.py evidence/*.csv --sensitive <REAL_HOSTNAME>   # exit 1 = leak found
(cd evidence && sha256sum -c evidence_hashes.sha256)
```

Ask the user for the real tokens to scan for; never write them into the repo.
