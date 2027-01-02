#!/usr/bin/env python3
"""
cmdb_inventory.py — Read-Only Linux CMDB-as-Code Discovery & Drift Auditor
Aligns live system inventory (APT, Flatpak, Systemd) against a declarative JSON baseline
to enforce NIST SP 800-53 CM-8 (System Component Inventory) & CM-2 (Baseline Configuration).

OPSEC Design:
  - Exports full local host inventory (exact versions + all packages/services) to --local-out
    inside local-evidence/ (blocked from Git via .gitignore).
  - Exports ONLY curated baseline CIs with abstracted major/minor versions and scrubbed
    identifiers to --public-out for safe public GitHub portfolio publication.
  - Zero third-party dependencies (Python 3.8+ standard library only).
"""

import argparse
import csv
import datetime
import json
import os
import re
import socket
import subprocess
from pathlib import Path
from typing import Dict, List, Tuple

from audit_posture import sanitize_text


def run_cmd(cmd: List[str]) -> Tuple[int, str]:
    """Execute a read-only command safely without shell=True."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return proc.returncode, (proc.stdout or "").strip()
    except Exception as exc:
        return 1, f"ERROR: {exc}"


def abstract_version(raw_version: str) -> str:
    """Normalize exact build/patch versions to major.minor for public GitHub OPSEC."""
    if not raw_version or raw_version in ("active", "inactive", "unknown", "MISSING"):
        return raw_version
    match = re.search(r"(\d+\.\d+)", raw_version)
    return f"{match.group(1)}.x (Baseline-Managed)" if match else "Baseline-Managed"


def discover_apt() -> Dict[str, Dict[str, str]]:
    """Query dpkg-query for installed APT packages, versions, and one-line descriptions."""
    rc, out = run_cmd([
        "dpkg-query",
        "-W",
        "-f=${Package}\t${Version}\t${binary:Summary}\n",
    ])
    inventory: Dict[str, Dict[str, str]] = {}
    if rc != 0:
        return inventory
    for line in out.splitlines():
        parts = line.split("\t", 2)
        if len(parts) == 3:
            pkg, ver, desc = parts
            inventory[pkg.strip()] = {
                "name": pkg.strip(),
                "source_type": "apt",
                "version": ver.strip(),
                "description": desc.strip(),
            }
    return inventory


def discover_flatpak() -> Dict[str, Dict[str, str]]:
    """Query flatpak list for installed sandboxed applications and descriptions."""
    rc, out = run_cmd([
        "flatpak",
        "list",
        "--app",
        "--columns=application,version,description",
    ])
    inventory: Dict[str, Dict[str, str]] = {}
    if rc != 0:
        return inventory
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 1 and parts[0].strip():
            app_id = parts[0].strip()
            ver = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "flatpak-managed"
            desc = parts[2].strip() if len(parts) > 2 else "Sandboxed Flatpak application"
            inventory[app_id] = {
                "name": app_id,
                "source_type": "flatpak",
                "version": ver,
                "description": desc,
            }
    return inventory


def discover_systemd() -> Dict[str, Dict[str, str]]:
    """Query systemctl for loaded service units, active states, and descriptions."""
    rc, out = run_cmd([
        "systemctl",
        "list-units",
        "--type=service",
        "--all",
        "--no-pager",
        "--no-legend",
    ])
    inventory: Dict[str, Dict[str, str]] = {}
    if rc != 0:
        return inventory
    for line in out.splitlines():
        clean = line.lstrip("● ").strip()
        parts = clean.split(None, 4)
        if len(parts) >= 4 and parts[0].endswith(".service"):
            unit_name = parts[0][:-8]
            active_state = parts[2]
            desc = parts[4] if len(parts) == 5 else "Systemd service unit"
            inventory[unit_name] = {
                "name": unit_name,
                "source_type": "systemd",
                "version": active_state,
                "description": desc,
            }
    return inventory


def discover_user_timers() -> Dict[str, Dict[str, str]]:
    """Query the current user's systemd timers, which run scheduled personal jobs."""
    rc, out = run_cmd(["systemctl", "--user", "list-units", "--type=timer", "--all", "--no-pager", "--no-legend"])
    inventory: Dict[str, Dict[str, str]] = {}
    if rc != 0:
        return inventory
    for line in out.splitlines():
        parts = line.lstrip("● ").strip().split(None, 4)
        if len(parts) >= 4 and parts[0].endswith(".timer"):
            name = parts[0][:-len(".timer")]
            inventory[name] = {
                "name": name,
                "source_type": "systemd-user-timer",
                "version": parts[2],
                "description": parts[4] if len(parts) == 5 else "Scheduled user job",
            }
    return inventory


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Read-Only Linux CMDB-as-Code Discovery & Baseline Drift Auditor"
    )
    parser.add_argument(
        "--baseline",
        default=str(repo_root / "docs" / "cmdb_baseline.json"),
        help="Path to declarative cmdb_baseline.json catalog",
    )
    parser.add_argument(
        "--local-out",
        default=str(repo_root / "local-evidence" / "local_cmdb_full.csv"),
        help="Path for full private local CMDB CSV (blocked by .gitignore)",
    )
    parser.add_argument(
        "--public-out",
        default=str(repo_root / "sample-reports" / "sample_cmdb_baseline.csv"),
        help="Path for sanitized GitHub-safe baseline drift CSV",
    )
    args = parser.parse_args()

    username = os.environ.get("USER", "")
    hostname = socket.gethostname()
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    public_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT00:00:00Z")

    baseline_data = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    approved_cis = baseline_data.get("approved_cis", [])

    apt_inv = discover_apt()
    flatpak_inv = discover_flatpak()
    systemd_inv = discover_systemd()

    sources = {
        "apt": apt_inv,
        "flatpak": flatpak_inv,
        "systemd": systemd_inv,
        "systemd-user-timer": discover_user_timers(),
    }

    # 1. Write Full Private Local CMDB CSV (All APT, Flatpak, Systemd & User Timer CIs)
    local_path = Path(args.local_out)
    local_path.parent.mkdir(parents=True, exist_ok=True)
    local_fields = [
        "timestamp_utc",
        "host_identifier",
        "source_type",
        "ci_name",
        "version_or_state",
        "description",
    ]
    total_local = 0
    with open(local_path, "w", newline="", encoding="utf-8") as f_loc:
        writer = csv.DictWriter(f_loc, fieldnames=local_fields)
        writer.writeheader()
        for src_name in sources:
            for ci_name in sorted(sources[src_name].keys()):
                item = sources[src_name][ci_name]
                writer.writerow({
                    "timestamp_utc": now_utc,
                    "host_identifier": hostname,
                    "source_type": src_name,
                    "ci_name": item["name"],
                    "version_or_state": item["version"],
                    "description": item["description"],
                })
                total_local += 1

    # 2. Evaluate Curated Baseline CIs & Write Sanitized Public GitHub CSV
    public_path = Path(args.public_out)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    public_fields = [
        "timestamp_utc",
        "host_identifier",
        "ci_id",
        "ci_name",
        "source_type",
        "category",
        "criticality",
        "nist_control",
        "baseline_status",
        "version_posture",
        "exceptions",
        "description",
    ]

    compliant_count = 0
    drift_count = 0
    with open(public_path, "w", newline="", encoding="utf-8") as f_pub:
        writer = csv.DictWriter(f_pub, fieldnames=public_fields)
        writer.writeheader()
        for ci in approved_cis:
            src = ci["source_type"]
            name = ci["name"]
            discovered = sources.get(src, {}).get(name)

            if discovered:
                if src.startswith("systemd") and discovered["version"] != "active":
                    status = f"DRIFT (state={discovered['version']})"
                    drift_count += 1
                else:
                    status = "COMPLIANT"
                    compliant_count += 1
                ver_posture = (
                    discovered["version"]
                    if src.startswith("systemd")
                    else abstract_version(discovered["version"])
                )
            else:
                status = "DRIFT (MISSING)"
                ver_posture = "MISSING"
                drift_count += 1

            writer.writerow({
                "timestamp_utc": public_ts,
                "host_identifier": "<WORKSTATION_HOST>",
                "ci_id": ci["ci_id"],
                "ci_name": name,
                "source_type": src,
                "category": ci["category"],
                "criticality": ci["criticality"],
                "nist_control": ci["nist_control"],
                "baseline_status": status,
                "version_posture": ver_posture,
                "exceptions": " ".join(ci.get("exceptions", [])),
                "description": sanitize_text(ci["description"], username, hostname),
            })

    print(f"[+] Local CMDB discovery complete: {total_local} total CIs written to {local_path}")
    print(f"[+] Baseline drift check complete: {compliant_count} COMPLIANT, {drift_count} DRIFT")
    print(f"[+] Sanitized public CMDB report saved to: {public_path}")


if __name__ == "__main__":
    main()
