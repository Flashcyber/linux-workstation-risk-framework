# Risk-Driven Linux Workstation Hardening, GRC Audit & CMDB-as-Code Framework

> **Portfolio Artifact Notice:** This clean-room engineering framework demonstrates how to assess, remediate, and continuously audit a hardened Linux desktop/workstation environment using a **5x5 Qualitative Risk Matrix (NIST SP 800-30 / ISO 27005)** paired with a zero-dependency **CMDB-as-Code Inventory & Drift Detection engine (`NIST SP 800-53 CM-8 / CM-2`)** mapped directly to **NIST SP 800-53 Rev. 5** and **CIS Linux Benchmark** technical controls. All host-specific identifiers are parameterized for safe public replication across Ubuntu 24.04 / Zorin OS / Debian workstations.

---

## 1. Executive Summary & Portfolio Methodology

Rather than publishing a monolithic, unorganized list of system tweaks, this repository module establishes a **reproducible, risk-first GRC Engineering methodology** applicable to any Linux workstation:

1. **Identify & Score Inherent Risk (5x5 Matrix):** Evaluate baseline workstation threats across **Probability (1–5)** and **Impact (1–5)** prior to hardening (`Critical`, `Severe`, `Moderate`, `Sustainable`).
2. **Map to Authoritative Control Frameworks:** Link every identified risk to concrete **NIST SP 800-53 Rev. 5** and **CIS Linux Benchmark** controls.
3. **Implement Least-Privilege & Fail-Closed Mitigations:** Remediate each finding across four defense-in-depth layers—**Storage at Rest (LUKS2)**, **Kernel Packet Filtering (UFW)**, **Application Egress Filtering (OpenSnitch)**, and **Local Access Control (DAC / `sudoers`)**.
4. **Verify Residual Risk via Deterministic CLI Audits:** Re-score residual risk after control implementation and capture read-only command evidence suitable for automated CI/CD or local compliance reporting.
5. **Enforce Configuration Management (`CMDB-as-Code`):** Discover local APT, Flatpak, and systemd Configuration Items (CIs) against a declarative JSON baseline (`docs/cmdb_baseline.json`) to detect configuration drift while isolating full host SBOMs from sanitized public evidence.

### Overall Risk Reduction Summary (Baseline vs. Hardened Posture)
* **Mean Inherent Risk Score:** `3.00` Probability (Medium) x `3.83` Impact (High) -> **Severe**
* **Mean Residual Risk Score:** `1.17` Probability (Very Low) x `2.83` Impact (Medium) -> **Sustainable**
* **Critical / Severe Risks Reduced:** All 4 (2 `Critical`, 2 `Severe`) are reduced to a `Sustainable` or `Moderate` residual rating.

---

## 2. Qualitative Risk Scoring Matrix (5x5 Methodology)

To eliminate subjective guesswork when prioritizing workstation hardening tasks, every finding is scored using a standardized **5x5 Probability x Impact Matrix** (implemented with live `INDEX/MATCH` and `COUNTIFS` formulas in the companion `Linux_Workstation_Risk_Assessment_Matrix.xlsx` workbook):

| Probability \ Impact | Very Low (1) | Low (2) | Medium (3) | High (4) | Very High (5) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Very High (5)** | Moderate | Severe | Severe | Critical | Critical |
| **High (4)** | Sustainable | Moderate | Severe | **Critical** | Critical |
| **Medium (3)** | Sustainable | Moderate | **Moderate** | **Severe** | Critical |
| **Low (2)** | Sustainable | Sustainable | **Moderate** | Severe | **Critical** |
| **Very Low (1)** | Sustainable | **Sustainable** | **Sustainable** | **Moderate** | Severe |

---

## 3. Master Risk Register & Control Remediation Matrix

| Risk ID | Risk Scenario & Threat Vector | Inherent Risk (P x I) | Implemented Technical & Administrative Controls | Residual Risk (P x I) | Framework Alignment |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **RSK-01** | **Local Privilege Escalation via Overly Permissive Script ACLs & Sudoers Scope**<br>*Cause:* Automation scripts in `~/.local/bin/` set to `777` (`-rwxrwxrwx`) and `sudoers` rules scoped to `ALL=(ALL)`. | Medium x High<br>**(Severe)** | Restrict script DAC mode via `chmod 700` (`-rwx------`); restrict `/etc/sudoers.d/` `NOPASSWD` strictly to exact root-owned `/usr/sbin/ufw` subcommands (`0440` permissions, verified with `visudo -c`). | Very Low x Medium<br>**(Sustainable)** | NIST SP 800-53 **AC-6**<br>CIS Linux **5.3 / 6.1** |
| **RSK-02** | **Silent Unauthorized Egress via Fail-Open Application Firewall & Interpreter Whitelists**<br>*Cause:* OpenSnitch `DefaultAction="allow"` plus blanket `allow-always` rules for `python3`, `perl`, `curl`, and `wget`. | High x High<br>**(Critical)** | Switch `DefaultAction` to `"deny"` in `/etc/opensnitchd/default-config.json`; purge blanket interpreter rules and stale rules; enforce compound rules matching both `process.path` AND `process.command`. | Low x Medium<br>**(Moderate)** | NIST SP 800-53 **SC-7, CM-7** |
| **RSK-03** | **Unintended LAN/Public Service Exposure via Broad `Anywhere` Inbound Rules**<br>*Cause:* Host firewall (UFW) allowing local media, discovery, and RPC ports from `Anywhere`. | Medium x Medium<br>**(Moderate)** | Remove all `Anywhere` inbound rules; re-create inbound service rules scoped strictly to `<LAN_SUBNET>/24` and authenticated WireGuard mesh (`tailscale0`) with audit comments. | Very Low x Low<br>**(Sustainable)** | NIST SP 800-53 **SC-7(5)**<br>CIS Linux **3.5** |
| **RSK-04** | **VPN Traffic Leak from Residual Policy-Based Split-Tunnel Artifacts**<br>*Cause:* Leftover custom `vpn-bypass` groups, `rt_tables` entries, or `nftables` mangle rules conflicting with OS kill switch rules. | Medium x High<br>**(Severe)** | Audit OS groups, `/etc/iproute2/rt_tables`, `/etc/nftables.conf`, and `ip rule show` to confirm zero custom bypass artifacts; enforce a documented kill switch workflow around VPN connection. | Very Low x Medium<br>**(Sustainable)** | NIST SP 800-53 **SC-8, AC-4** |
| **RSK-05** | **Physical Theft & Offline Keyfile Extraction from Boot Auto-Unlock Storage**<br>*Cause:* Secondary backup volume auto-unlocked via `/etc/crypttab` referencing `/root/<keyfile>.key`. | Low x Very High<br>**(Critical)** | Encrypt the primary OS root with LUKS2 + LVM requiring an interactive boot passphrase so `/root` is sealed at rest; store 16 MB LUKS header backups across separate encrypted volumes. | Very Low x High<br>**(Moderate)** | NIST SP 800-53 **SC-28, MP-5** |
| **RSK-06** | **Reconnaissance Blueprint Exposure via Unredacted Public/Cloud Documentation**<br>*Cause:* Publishing raw guides containing real usernames, LUKS UUIDs, private IPs, and vault file paths. | Medium x Medium<br>**(Moderate)** | Maintain separate local vs. sanitized public baselines; run a pre-commit and CI identifier scan (`audit_posture.py --leak-check`) and enforce `.gitignore` hygiene before every `git push`. | Very Low x Low<br>**(Sustainable)** | NIST SP 800-53 **CM-2, SI-12** |

---

## 4. Reproducible CLI Audit & Verification Playbook

Every control in Section 3 maps directly to a non-destructive, read-only verification command that can be executed manually or wrapped into a Python/Bash compliance script for GitHub portfolio evidence:

```bash
# RSK-01: Verify least-privilege DAC permissions (700) on user scripts and sudoers boundaries (0440)
ls -l ~/.local/bin/<script>.sh && sudo cat /etc/sudoers.d/<rule_file> && sudo visudo -c

# RSK-02: Verify OpenSnitch fail-closed default policy ("deny") and inspect scoped rule files
grep DefaultAction /etc/opensnitchd/default-config.json && sudo systemctl status opensnitch --no-pager && sudo ls -la /etc/opensnitchd/rules/

# RSK-03: Verify UFW default-deny policies and confirm zero "ALLOW IN Anywhere" rules on physical NIC
sudo ufw status numbered

# RSK-04: Verify clean kernel policy routing (only native WireGuard/Tailscale fwmarks, zero vpn-bypass remnants)
ip rule show && getent group vpn-bypass || echo "Clean: no vpn-bypass group"

# RSK-05: Verify LUKS2 full-disk encryption across primary OS root and external backup volumes
lsblk -f

# RSK-06: Pre-commit PII / IP / UUID sanitization check before pushing documentation to GitHub
python3 scripts/audit_posture.py --leak-check
```

The automated auditor reports `PASS` only when every part of a check ran and met its criteria, `WARN` when part of it could not run or needs review, and `FAIL` otherwise. The public report is generated from the same results as the private one:

```bash
sudo -v && python3 scripts/audit_posture.py --local-out local-evidence/local_evidence.csv --public-out sample-reports/sample_compliance_report.csv
python3 -m unittest discover -s tests
```

---

## 5. CMDB-as-Code Inventory & Drift Detection (`NIST SP 800-53 CM-8 / CM-2`)

Enterprise ITSM platforms (such as ServiceNow CMDB) track Configuration Items (CIs), ownership, criticality, and baseline compliance across endpoints. This repository implements an open-source, **CMDB-as-Code** equivalent tailored for security engineering without heavy database daemons or third-party dependencies:

* **Declarative CI Baseline (`docs/cmdb_baseline.json`):** Defines approved security, storage, networking, and GRC engineering CIs (`CI-SEC-01` through `CI-OPS-01`) mapped to **NIST SP 800-53 CM-8 / CM-2**, `SC-7`, `SC-28`, and `CP-9`.
* **Zero-Dependency Discovery & Drift Engine (`scripts/cmdb_inventory.py`):** Queries native Linux registries (`dpkg-query`, `flatpak list`, and `systemctl`) in read-only mode (`shell=False`, zero root privileges required) to evaluate live state (`COMPLIANT` vs. `DRIFT`).
* **Dual-Output Anti-Reconnaissance OPSEC:**
  * **Full Local Host Inventory (`local-evidence/local_cmdb_full.csv`):** Captures the complete, unfiltered host bill of materials (all ~2,600+ APT packages, Flatpak apps, and systemd units with exact versions) strictly inside `.gitignore`-protected `local-evidence/`.
  * **Sanitized Public Baseline Report (`sample-reports/sample_cmdb_baseline.csv`):** Exports only curated architectural baseline CIs with abstracted `major.minor.x` version posture and scrubbed identifiers for safe GitHub CI/CD verification.

```bash
# Run CMDB-as-Code discovery & baseline drift check
python3 scripts/cmdb_inventory.py
```

## 6. Multi-Post GitHub Portfolio Roadmap (Modular Publishing Strategy)

Instead of uploading a single massive workstation dump, break this architecture into **four focused, high-signal GitHub repositories/modules** that mirror real GRC & Security Engineering workflows:

1. **Module 1 (Foundation — GRC & Risk Assessment):** `linux-workstation-risk-framework`
   * *Contents:* This Risk Assessment Matrix (`.xlsx` + `.md`), the 5x5 scoring methodology, and a read-only `audit_posture.py` script generating sanitized CSV compliance evidence.
2. **Module 2 (Network Security — DNS & VPN Leak Engineering):** `linux-dns-vpn-audit`
   * *Contents:* Automated Python DNS/VPN leak auditor (`audit_dns.py`), packet-capture verification (`tcpdump` on physical NIC vs. WireGuard tunnel), and YAML control mappings (`NIST SC-7 / SC-8`).
3. **Module 3 (Host Hardening — Egress & Privilege Boundaries):** `opensnitch-ufw-defense-in-depth`
   * *Contents:* Sanitized OpenSnitch JSON rule templates (compound `process.path` + `process.command` patterns), UFW subnet-scoping patterns, and least-privilege `sudoers` hardening guide.
4. **Module 4 (Data Protection — LUKS2 Cryptographic Storage & Backup Pipeline):** `luks2-tiered-backup-architecture`
   * *Contents:* Parameterized `/etc/crypttab` auto-unlock pattern (sealed by encrypted root), header backup procedure, and `systemd-inhibit` + `rsync` integrity workflow.
