# QRadar SOC Detection Lab

> A hands-on home lab simulating the full detection lifecycle of a Security Operations Centre — reconnaissance, credential brute-force, cross-platform correlation, and incident response — built on IBM QRadar CE against a segmented firewall topology.

---

## Recruiter TL;DR

This project demonstrates SIEM configuration, custom correlation rule authoring (QRadar CRE), AQL query engineering as a fallback when parsing limitations blocked rule-based detection, cross-platform log collection (Linux auditd + Windows WinCollect/Sysmon), MITRE ATT&CK mapping, and a full detect → investigate → respond → verify cycle — including real attacker-IP blocking, rogue account removal, and credential rotation, not just alert generation.

Three genuine engineering gaps were found during the build (a firewall anti-spoofing rule silently dropping traffic, a firewall DSM that initially left Destination Port at zero until trained with live payload data, and an RDP brute-force tool failing against NLA). These are documented honestly as a troubleshooting journal rather than edited out of the story — see [`lessons-learned/`](lessons-learned/troubleshooting-journal.md).

Published evidence exports use anonymized account and host labels; private lab IP addresses are retained. The SHA-256 manifest covers these sanitized files.

**Anonymization convention:** public documentation uses `<LINUX_ACCOUNT>`, `<WINDOWS_ACCOUNT>`, and `<ROGUE_ACCOUNT>` instead of real lab usernames where account identity is not technically essential. Raw screenshots are retained only as local evidence and must be redacted before public publication.

Start here: [Lab Setup](lab-setup/README.md) · [Detection Rules](detection-rules/) · [Evidence](evidence/) · [Response Playbook](playbooks/brute-force-response.md) · [Lessons Learned](lessons-learned/troubleshooting-journal.md) · [MITRE ATT&CK Mapping](investigation-notes/mitre-attack-mapping.md)

---

## ⚠️ Ethical & Legal Notice

Every action in this repository took place inside a private, isolated VMware lab on personal hardware. No traffic ever left the lab's internal network segments. Tool usage (Hydra, Nmap/netcat) was limited to systems owned and controlled by the lab operator.

---

## Project Overview

| Property | Detail |
|---|---|
| Focus Area | Blue Team / SOC Analysis / Detection Engineering |
| Lab Type | Local virtualised environment (VMware Workstation) |
| SIEM Platform | IBM QRadar CE 7.3.3 |
| OS Targets | Ubuntu Linux (SSH), Windows 10 (RDP) |
| Network | Segmented WAN/LAN via pfSense firewall — not a flat network |
| Attack Source | Kali Linux (isolated lab network only) |

---

## Lab Architecture

```
┌────────────────────────────────────────────────────────────       ┐
│                        Host Machine                               │
│                                                                   │
│  ┌─────────────┐                                                  │
│  │ Kali Linux  │  192.168.20.10          WAN: 192.168.20.1        │
│  │ (Attacker)  │───────────────┐       ┌──────────────────   ┐    │
│  └─────────────┘               └──────▶│      pfSense       │     |
│                                         │  (Firewall/Router) │    │
│                                         └──────────┬─────────┘    │
│                                     LAN: 192.168.10.254│          │
│                    ┌────────────────────┬────────────┴───┐        │
│                    ▼                    ▼                ▼        │
│            ┌───────────────┐   ┌───────────────┐  ┌───────────   ┐│
│            │  Ubuntu-Lab   │   │   Win10-Lab   │  │  QRadar CE   ││
│            │ 192.168.10.20 │   │ 192.168.10.30 │  │192.168.10.103││
│            └───────────────┘   └───────────────┘  └───────────   ┘│
└────────────────────────────────────────────────────────────       ┘
```

Unlike a flat host-only lab, traffic from the attacker segment must traverse a real stateful firewall to reach either victim — the same firewall that, as documented in [Lessons Learned](lessons-learned/troubleshooting-journal.md), silently blocked legitimate traffic via its default anti-spoofing policy and had to be properly diagnosed and fixed.

See [`lab-setup/README.md`](lab-setup/README.md) for full build details.
See the [screenshot gallery](screenshots/README.md) for the lab topology and
QRadar detection evidence.

---

## Tools Used

| Tool | Role |
|---|---|
| **Kali Linux** (Hydra, netcat) | Attack simulation |
| **pfSense** | Firewall / router, WAN-LAN segmentation, source of network-layer logs |
| **IBM QRadar CE** | SIEM — Custom Rules Engine (CRE) + AQL correlation |
| **auditd + rsyslog** | Linux kernel-level audit logging, forwarded via custom `imfile` pipeline |
| **Sysmon + WinCollect** | Windows process telemetry and Security Event Log collection |

---

## Download Resources

Use the vendor or upstream project pages below to obtain the software. Check each
product's licensing, system requirements, and supported versions before
installation.

| Resource | Download / project page | Notes |
|---|---|---|
| IBM QRadar CE 7.3.3 | [Download the lab OVA from Dropbox](<https://www.dropbox.com/scl/fi/fs0to2u1i0g5qothyz516/QRadarCE733GA_v1_0.ova?rlkey=zs7j1kpcxgpb9rzo29l3sdngi&st=p8rhy3l0&e=1&dl>) | Third-party hosted copy supplied for this lab, not an IBM-hosted download. QRadar CE 7.3.3 is a legacy release; verify the file before importing and keep the VM isolated. |
| VMware Workstation | [VMware Workstation and Fusion](https://www.vmware.com/products/desktop-hypervisor/workstation-and-fusion) | Official product page; a Broadcom account may be required to access downloads. |
| Kali Linux | [Official Kali downloads](https://www.kali.org/get-kali/) | The lab uses Kali for controlled attack simulation; common utilities such as Hydra and netcat are available through Kali packages. |
| Ubuntu | [Ubuntu Desktop downloads](https://ubuntu.com/download/desktop) | Select an Ubuntu release compatible with the lab instructions. |
| Windows 10 | [Download Windows 10 ISO](https://drive.google.com/file/d/1oV3xVOG22IwNZUL0BZxnUIAu6gO3JA20/view?usp=drive_link) | Use properly licensed installation media. Windows 10 reached end of support on October 14, 2025; keep this legacy target isolated and do not expose it to the Internet. |
| pfSense CE | [Official pfSense downloads](https://www.pfsense.org/download/) | Netgate's current installer flow may require a Netgate account. |
| Netgate pfSense DSM for QRadar | [IBM Fix Central](https://www.ibm.com/support/fixcentral?lc=en&lot=153) | Obtain the compatible `DSM-DSMCommon` and `DSM-NetgatePfSense` RPM packages for the QRadar 7.3.3 appliance. IBM entitlements or support access may be required; verify that the package version supports the deployed QRadar release. |
| Sysmon | [Microsoft Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) | Microsoft documentation and official download. |
| QRadar WinCollect | [IBM Fix Central](https://www.ibm.com/support/fixcentral?lc=en&lot=153) | Obtain a WinCollect build compatible with your QRadar deployment; access may require IBM entitlements. |
| Nmap | [Official Nmap downloads](https://nmap.org/download.html) | Nmap is used only against systems in the isolated lab. |
| THC Hydra | [Upstream Hydra project and releases](https://github.com/vanhauser-thc/thc-hydra/releases) | Use only for authorized simulations against lab-owned systems. |
| auditd and rsyslog | [Ubuntu package search](https://packages.ubuntu.com/) | Install from the Ubuntu repositories on the Linux VM (for example, with `apt`). |

For the network topology, VM requirements, and build order, see [Lab Setup](lab-setup/README.md).

---

## Detection Scenarios

| # | Scenario | MITRE ATT&CK | Detection Method | Status |
|---|---|---|---|---|
| 1 | SSH Brute Force (Linux) | T1110.001 | QRadar CRE custom rule — threshold + payload match | ✅ Complete |
| 2 | Network Service Discovery via Firewall Logs | T1046 | R2 experimental AQL count, followed by R2b CRE rule counting distinct Destination Ports | ✅ Complete |
| 3 | Recon → Brute Force Chain | T1046 → T1110.001 | AQL, two-phase correlation; Phase 1 now also verified with distinct-port AQL v2 | ✅ Complete (timing caveat documented) |
| 4 | Successful Login After Failures | T1078 | AQL, ordered sequence reconstruction | ✅ Complete |
| 5 | RDP Brute Force (Windows) | T1110.001 | QRadar CRE custom rule (category-based, cleanly parsed) | ✅ Complete |
| 6 | Post-Exploitation: Account Creation & Privilege Escalation | T1136.001, T1087.001 | auditd (Linux) / Security Event Log (Windows) cross-platform comparison | ✅ Complete |
| 7 | Incident Response: Containment & Remediation | — | Firewall block, account removal/absence verification, credential rotation, Hydra re-test for SSH and RDP | ✅ Complete |

**Scenario 2 was reworked after the parser gap was resolved:** initial tests showed Destination Port as `0`, so R2 was first implemented as AQL. After using QRadar DSM Editor with a real pfSense `filterlog` payload, the Netgate pfSense DSM began parsing values such as `53`, `8080`, `3389`, and `443` correctly. R2 was then rewritten as the R2b CRE rule `R2b - True Port Scan Detection`, counting distinct Destination Ports from the same Source IP in a five-minute window. R3 Phase 1 is retained as AQL v2 for the recon view, using `UNIQUECOUNT(destinationport)` and the actual Log Source name `pfSense-Firewall`. Full root-cause and verification notes are in [Lessons Learned](lessons-learned/troubleshooting-journal.md).

---

## Extension: Threat Intelligence & IOC Investigation Platform (in progress)

A Python companion that reads QRadar CSV/JSON exports, extracts and validates
IOCs, and (in later stages) enriches, correlates, scores and reports them.
Stage 1 (IOC extraction) and stage 2 (VirusTotal / AbuseIPDB enrichment
with caching, rate limiting and explicit `UNKNOWN` / `NOT_APPLICABLE`
statuses) are done, using the standard library only:

```bash
python3 -m ti_platform extract evidence/R4_login_sequence.csv.csv
cp .env.example .env   # add VT_API_KEY / ABUSEIPDB_API_KEY
python3 -m ti_platform enrich output/extracted_iocs.json
python3 -m unittest -v
```

On the R4 export it recovers the real attacker IP `192.168.20.10` from the
payload, even though QRadar's Source IP field shows the victim because of the
catch-all DSM. Roadmap and step-by-step notes (Vietnamese):
[`docs/ti-platform/`](docs/ti-platform/README.md).

---

## Skills Demonstrated

- **SIEM Engineering** — Custom Rules Engine authoring, AQL query writing, DSM/Log Source configuration and troubleshooting
- **Log Pipeline Engineering** — rsyslog `imfile` forwarding, RainerScript syntax, cross-platform log normalization
- **Network Security** — stateful firewall rule design, anti-spoofing policy diagnosis, Layer 2/3 troubleshooting with `ip neigh`/ARP
- **Detection Engineering** — building correlation logic against unparsed/raw payload data when structured fields aren't available
- **Incident Response** — containment (firewall block), eradication (account removal), recovery (credential rotation), verification
- **MITRE ATT&CK Mapping** — technique-level tagging of each detection, with explicit distinction between *verified* and *not yet verified* coverage
- **Technical Troubleshooting** — browser compatibility bugs, firewall silent-drop diagnosis, syntax debugging, resource contention

---

## How to Navigate This Repository

```
qradar-soc-detection-lab-starter/
├── detection-rules/        # QRadar CRE rules and AQL queries
├── evidence/               # Sanitized event exports and SHA-256 manifest
├── investigation-notes/    # MITRE ATT&CK mapping
├── lab-setup/              # Environment build and network design
├── lessons-learned/        # Troubleshooting journal
├── playbooks/              # Brute-force incident response guidance
├── screenshots/            # Lab topology and QRadar evidence
└── tools/                  # Evidence inspection and redaction checks
```

---

## Verifying the Evidence

QRadar CSV exports have no header row and carry each payload three times: as
text, base64, and a hex dump. `tools/inspect_csv.py` (Python 3.8+, standard
library only) summarises an export, decodes the payload columns, and flags any
identifier you pass with `--sensitive`, including ones hidden in base64 or hex.

```bash
python tools/inspect_csv.py evidence/R4_login_sequence.csv.csv
python tools/inspect_csv.py evidence/*.csv --sensitive <REAL_HOSTNAME>
cd evidence && sha256sum -c evidence_hashes.sha256
```

The script exits with `1` when a sensitive token is found, so it can gate a
commit or CI job. `.gitattributes` keeps `evidence/` byte-identical on every OS
so the SHA-256 manifest verifies after a Windows checkout.

---

## Status Legend

| Symbol | Meaning |
|---|---|
| ✅ | Complete — evidence collected and documented |
| 🔄 | In progress |
| 📋 | Planned, not yet started |

---

*Built as part of a cybersecurity internship program. Company-internal process references have been generalised to the public NIST SP 800-61 incident response framework to respect confidentiality.*
