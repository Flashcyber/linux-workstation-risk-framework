#!/usr/bin/env python3
"""
audit_posture.py - Read-only Linux workstation compliance and risk auditor.

Maps host checks to Risk Register IDs (RSK-01..RSK-06), NIST SP 800-53 Rev. 5
and CIS Linux Benchmark controls.

  - Runs as a standard user; calls sudo only for specific read-only commands.
  - PASS means every part of a check ran and met its criteria.
    WARN means part of it could not run or needs a person to review it.
    FAIL means at least one part did not meet its criteria.
  - The public report is built from the same results as the local report.
  - Standard library only (Python 3.8+).

Usage:
  sudo -v && python3 scripts/audit_posture.py
  python3 scripts/audit_posture.py --leak-check [EXTRA_FILE ...]

Optional: list private words to search for (drive labels, UUID fragments), one
per line, in ~/.config/grc-audit/private-patterns.txt. Never commit that file.
"""

import argparse
import csv
import datetime
import getpass
import ipaddress
import json
import re
import shutil
import socket
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
PRIVATE_PATTERNS = Path.home() / ".config" / "grc-audit" / "private-patterns.txt"
KILLSWITCH_SCRIPT = Path.home() / ".local" / "bin" / "toggle-killswitch.sh"
SUDOERS_FILE = "/etc/sudoers.d/killswitch"
ALLOWED_SUDO_COMMANDS = {
    "/usr/sbin/ufw status verbose",
    "/usr/sbin/ufw default allow outgoing",
    "/usr/sbin/ufw default deny outgoing",
}
OPENSNITCH_CONFIG = Path("/etc/opensnitchd/default-config.json")
OPENSNITCH_RULES = "/etc/opensnitchd/rules"
INTERPRETER = re.compile(r"^(python[\d.]*|perl[\d.]*|curl|wget)$")
# A rule for an interpreter is narrow only if it also limits one of these.
NARROWING = {"process.command", "process.parent.path", "dest.host", "dest.ip", "dest.network"}
MATCH_ALL = {"", ".*", "^.*$", "^.*", ".*$", ".+", "^.+$", "0.0.0.0/0", "::/0"}
INTERPRETER_SAMPLES = ("/usr/bin/python3", "/usr/bin/python3.12", "/usr/bin/perl",
                       "/usr/bin/curl", "/usr/bin/wget")
TRUSTED_INBOUND_INTERFACES = {"tailscale0", "lo"}
GENERIC_USERS = {"", "root", "runner", "user", "ubuntu"}

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)(?:/\d{1,2})?")
IPV6_RE = re.compile(r"(?<![0-9A-Za-z:])[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*(?![0-9A-Za-z:])")
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
HOME_RE = re.compile(r"/(?:home|media)/[a-z_][\w.-]*")

PASS, WARN, FAIL, INFO = "PASS", "WARN", "FAIL", "INFO"


class Item(NamedTuple):
    state: str
    public: str       # safe to publish: never contains raw command output
    local: str = ""   # full detail for the private report


def run_cmd(cmd: List[str]) -> Tuple[int, str]:
    """Run a read-only command without a shell."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        return proc.returncode, (proc.stdout or proc.stderr or "").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, f"ERROR: {exc}"


# --------------------------------------------------------------------------
# Sanitizing and leak checking
# --------------------------------------------------------------------------

def _word(text: str) -> str:
    return rf"(?<![A-Za-z0-9]){re.escape(text)}(?![A-Za-z0-9])"


def _is_ipv6(token: str) -> bool:
    try:
        return not ipaddress.IPv6Address(token).is_loopback and token != "::"
    except ValueError:
        return False


def sanitize_text(raw: str, username: str, hostname: str) -> str:
    """Replace identifiers with placeholders. The hostname goes first because it
    often contains the username."""
    text = raw
    if hostname:
        text = re.sub(_word(hostname), "<WORKSTATION_HOST>", text, flags=re.I)
    if username.lower() not in GENERIC_USERS:
        text = re.sub(rf"(?<![A-Za-z0-9]){re.escape(username)}_\w+", "<PRIVATE_LABEL>", text, flags=re.I)
        text = re.sub(_word(username), "<USER>", text, flags=re.I)
    text = UUID_RE.sub("<UUID>", text)
    text = MAC_RE.sub("<MAC>", text)
    text = IPV4_RE.sub(lambda m: m.group(0) if m.group(0) == "127.0.0.1" else "<IP>", text)
    text = IPV6_RE.sub(lambda m: "<IP>" if _is_ipv6(m.group(0)) else m.group(0), text)
    return " ".join(text.split())


def _is_private_ipv4(token: str) -> bool:
    try:
        addr = ipaddress.ip_address(token.split("/")[0])
    except ValueError:
        return False
    if str(addr).endswith(".0") or addr.is_loopback or addr.is_unspecified:
        return False
    return addr.is_private or addr in ipaddress.ip_network("100.64.0.0/10")


def load_private_patterns() -> Optional[List[str]]:
    try:
        lines = PRIVATE_PATTERNS.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    return [x.strip() for x in lines if x.strip() and not x.startswith("#")] or None


def find_leaks(text: str, username: str, hostname: str, private: List[str]) -> List[str]:
    """Return the kinds of identifier found (never the values themselves)."""
    kinds = set()
    if UUID_RE.search(text):
        kinds.add("UUID")
    if MAC_RE.search(text):
        kinds.add("MAC address")
    if HOME_RE.search(text):
        kinds.add("home or media path")
    if any(_is_private_ipv4(m) for m in IPV4_RE.findall(text)):
        kinds.add("private IPv4 address")
    if any(_is_ipv6(m) for m in IPV6_RE.findall(text)):
        kinds.add("IPv6 address")
    if username.lower() not in GENERIC_USERS and re.search(_word(username), text, re.I):
        kinds.add("username")
    if hostname and hostname != "localhost" and re.search(_word(hostname), text, re.I):
        kinds.add("hostname")
    if any(p.lower() in text.lower() for p in private):
        kinds.add("private pattern")
    return sorted(kinds)


def read_for_scan(path: Path) -> str:
    """Read a text file, or the text inside an Office file."""
    if path.suffix.lower() in {".xlsx", ".docx", ".pptx"}:
        with zipfile.ZipFile(path) as zf:
            return "\n".join(zf.read(n).decode("utf-8", "ignore")
                             for n in zf.namelist() if n.endswith((".xml", ".rels")))
    return path.read_text(encoding="utf-8", errors="ignore")


def files_to_scan() -> Optional[List[Path]]:
    """Files Git tracks or would add. Ignored files are left out."""
    rc, out = run_cmd(["git", "-C", str(REPO_ROOT), "ls-files", "-co", "--exclude-standard"])
    if rc != 0:
        return None
    return [p for p in (REPO_ROOT / x for x in out.splitlines()) if p.is_file()]


def leak_scan(username: str, hostname: str, extra: List[Path]) -> Tuple[List[str], List[str], int]:
    """Return (findings, problems, files scanned)."""
    findings, problems = [], []
    private = load_private_patterns()
    if private is None:
        problems.append("private pattern list not set up")
    files = files_to_scan()
    if files is None:
        problems.append("Git could not list the repository files")
        files = []
    scanned = 0
    for path in files + extra:
        try:
            text = read_for_scan(path)
        except (OSError, zipfile.BadZipFile) as exc:
            problems.append(f"could not read {path.name}: {type(exc).__name__}")
            continue
        scanned += 1
        for number, line in enumerate(text.splitlines(), 1):
            for kind in find_leaks(line, username, hostname, private or []):
                findings.append(f"{path.name}:{number}: {kind}")
    return findings, problems, scanned


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

def parse_sudoers(text: str) -> Tuple[List[str], List[str]]:
    """Return (problems, lines that need a person to review them)."""
    problems, review = [], []
    seen_rule = False
    for line in text.replace("\\\n", " ").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("Defaults"):
            if "!authenticate" in line:
                problems.append("password checks disabled by a Defaults line")
            continue
        match = re.match(r"^\S+\s+\S+\s*=\s*(?:\(([^)]*)\))?\s*(.+)$", line)
        if not match or "_Alias" in line:
            review.append(line)
            continue
        seen_rule = True
        runas = (match.group(1) or "root").replace(" ", "")
        if runas not in {"root", "root:root"}:
            problems.append(f"rule may run as {runas}")
        for command in match.group(2).split(","):
            command = " ".join(re.sub(r"^\s*(?:(?:NOPASSWD|PASSWD)\s*:\s*)*", "", command).split())
            if command not in ALLOWED_SUDO_COMMANDS:
                problems.append(f"unexpected command: {command}")
    if not seen_rule and not review:
        review.append("no rule found")
    return problems, review


def check_rsk01() -> List[Item]:
    items = []
    try:
        mode = stat.S_IMODE(KILLSWITCH_SCRIPT.stat().st_mode)
        items.append(Item(PASS if mode == 0o700 else FAIL,
                          f"kill switch script mode is {mode:04o}, expected 0700"))
    except OSError:
        items.append(Item(FAIL, "kill switch script not found", str(KILLSWITCH_SCRIPT)))

    rc, out = run_cmd(["sudo", "-n", "cat", SUDOERS_FILE])
    if rc != 0:
        items.append(Item(WARN, "sudoers rule not checked", out))
        return items
    problems, review = parse_sudoers(out)
    if problems:
        items.append(Item(FAIL, "sudoers rule does not match the approved scope",
                          "; ".join(problems)))
    elif review:
        items.append(Item(WARN, "sudoers rule needs manual review", "; ".join(review)))
    else:
        items.append(Item(PASS, "sudoers rule limited to the approved firewall commands"))
    rc, mode_out = run_cmd(["sudo", "-n", "stat", "-c", "%a", SUDOERS_FILE])
    if rc != 0:
        items.append(Item(WARN, "sudoers file mode not checked", mode_out))
    else:
        items.append(Item(PASS if mode_out == "440" else FAIL,
                          f"sudoers file mode is {mode_out}, expected 440"))
    return items


def parse_json_stream(text: str) -> List[dict]:
    decoder, pos, found = json.JSONDecoder(), 0, []
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        obj, pos = decoder.raw_decode(text, pos)
        found.append(obj)
    return found


def _matches_interpreter(op: dict) -> bool:
    data = str(op.get("data", ""))
    if op.get("operand") != "process.path":
        return False
    if op.get("type") == "regexp":
        try:
            return any(re.search(data, p) for p in INTERPRETER_SAMPLES)
        except re.error:
            return False
    return bool(INTERPRETER.match(data.rsplit("/", 1)[-1]))


def _narrows(op: dict) -> bool:
    return op.get("operand") in NARROWING and str(op.get("data", "")).strip() not in MATCH_ALL


def is_blanket_rule(rule: dict) -> bool:
    """True for an enabled, permanent allow rule covering all traffic, or traffic
    from a general-purpose interpreter or download tool with no limit on the
    command or destination. A user or port alone does not make a rule narrow."""
    if not rule.get("enabled", True) or rule.get("action") != "allow" or rule.get("duration") != "always":
        return False
    op = rule.get("operator") or {}
    if op.get("operand") == "true":
        return True
    if op.get("type") == "list":
        parts = op.get("list") or []
        return any(_matches_interpreter(p) for p in parts) and not any(_narrows(p) for p in parts)
    return _matches_interpreter(op)


def check_rsk02() -> List[Item]:
    items = []
    try:
        action = str(json.loads(OPENSNITCH_CONFIG.read_text(encoding="utf-8")).get("DefaultAction", "")).lower()
        items.append(Item(PASS if action == "deny" else FAIL,
                          "application firewall default is deny" if action == "deny"
                          else "application firewall default is not deny", f"DefaultAction={action}"))
    except FileNotFoundError:
        items.append(Item(FAIL, "application firewall configuration not found"))
    except (OSError, ValueError) as exc:
        items.append(Item(WARN, "application firewall default not checked", str(exc)))

    _, state = run_cmd(["systemctl", "is-active", "opensnitch"])
    items.append(Item(PASS if state == "active" else FAIL,
                      "application firewall service is " + ("active" if state == "active" else "not active"), state))

    rc, out = run_cmd(["sudo", "-n", "find", OPENSNITCH_RULES, "-type", "f", "-name", "*.json",
                       "-exec", "cat", "{}", "+"])
    if rc != 0:
        items.append(Item(WARN, "application firewall rules not checked", out))
        return items
    try:
        rules = parse_json_stream(out)
    except ValueError as exc:
        items.append(Item(WARN, "application firewall rules could not be read", str(exc)))
        return items
    blanket = [str(r.get("name", "unnamed")) for r in rules if is_blanket_rule(r)]
    items.append(Item(FAIL if blanket else PASS,
                      f"{len(blanket)} blanket interpreter or allow-all rules found",
                      f"{len(rules)} rules read; blanket: {blanket}"))
    return items


def broad_inbound_rules(ufw_out: str) -> List[str]:
    broad = []
    for line in ufw_out.splitlines():
        rule = line.split("#", 1)[0].rstrip()
        match = re.match(r"^(.*?)\s{2,}(?:ALLOW|LIMIT)(?: IN)?\s{2,}(.+)$", rule)
        if not match:
            continue
        target, source = match.group(1), match.group(2).strip()
        iface = re.search(r"\bon (\S+)", target)
        if source.startswith("Anywhere") and not (iface and iface.group(1) in TRUSTED_INBOUND_INTERFACES):
            broad.append(rule.strip())
    return broad


def check_rsk03() -> List[Item]:
    items = []
    rc, out = run_cmd(["sudo", "-n", "ufw", "status", "verbose"])
    if rc != 0:
        items.append(Item(WARN, "host firewall not checked", out))
    elif not re.search(r"^Status: active$", out, re.M):
        items.append(Item(FAIL, "host firewall is not active", out))
    else:
        items.append(Item(PASS, "host firewall is active"))
        default = re.search(r"^Default: (\w+) \(incoming\), (\w+) \(outgoing\)", out, re.M)
        if not default:
            items.append(Item(WARN, "default firewall policy could not be read"))
        else:
            good = default.group(1) in {"deny", "reject"}
            items.append(Item(PASS if good else FAIL, f"default inbound policy is {default.group(1)}"))
            items.append(Item(INFO, f"default outbound policy was {default.group(2)} at audit time"))
        broad = broad_inbound_rules(out)
        items.append(Item(FAIL if broad else PASS,
                          f"{len(broad)} inbound rules open to any source on untrusted interfaces",
                          "; ".join(broad)))

    # Ports published by Docker can bypass UFW, so UFW alone is not enough evidence.
    if shutil.which("docker"):
        rc, ports = run_cmd(["sudo", "-n", "docker", "ps", "--format", "{{.Names}} {{.Ports}}"])
        if rc != 0:
            items.append(Item(WARN, "container ports not checked", ports))
        else:
            exposed = [x for x in ports.splitlines() if re.search(r"(?:0\.0\.0\.0|\[::\]|:::?)\S*->", x)]
            items.append(Item(FAIL if exposed else PASS,
                              f"{len(exposed)} running containers publish ports on all interfaces",
                              "; ".join(exposed)))
    return items


KNOWN_IP_RULES = [re.compile(p) for p in (
    r"^\d+:\s+from all lookup (?:local|main|default)(?: suppress_prefixlength 0)?$",
    r"^52\d\d:\s+from all (?:fwmark \S+ )?(?:lookup (?:main|default|52)|unreachable)$",
    r"^\d+:\s+not from all fwmark \S+ lookup \S+$",
)]


def check_rsk04() -> List[Item]:
    items = []
    rc, out = run_cmd(["getent", "group", "vpn-bypass"])
    if rc == 2:
        items.append(Item(PASS, "no legacy VPN bypass group"))
    elif rc == 0:
        items.append(Item(FAIL, "legacy VPN bypass group exists", out))
    else:
        items.append(Item(WARN, "VPN bypass group not checked", out))
    for family, flag in (("IPv4", "-4"), ("IPv6", "-6")):
        rc, out = run_cmd(["ip", flag, "rule", "show"])
        if rc != 0:
            items.append(Item(WARN, f"{family} routing rules not checked", out))
            continue
        lines = [" ".join(x.split()) for x in out.splitlines() if x.strip()]
        unknown = [x for x in lines if not any(p.match(x) for p in KNOWN_IP_RULES)]
        items.append(Item(WARN if unknown else PASS,
                          f"{len(unknown)} {family} routing rules need review", " | ".join(unknown or lines)))
    return items


def walk_mounts(nodes: List[dict], luks: Optional[str] = None) -> List[Tuple[str, Optional[str]]]:
    """List (mountpoint, LUKS version covering it, or None if unencrypted)."""
    found = []
    for node in nodes:
        cover = luks
        if node.get("fstype") == "crypto_LUKS":
            cover = str(node.get("fsver") or "unknown")
        found += [(m, cover) for m in (node.get("mountpoints") or []) if m]
        found += walk_mounts(node.get("children") or [], cover)
    return found


def check_rsk05() -> List[Item]:
    rc, out = run_cmd(["lsblk", "-J", "-o", "NAME,FSTYPE,FSVER,MOUNTPOINTS"])
    try:
        if rc != 0:
            raise ValueError(out)
        mounts = walk_mounts(json.loads(out)["blockdevices"])
    except (ValueError, KeyError) as exc:
        return [Item(WARN, "disk encryption not checked", str(exc))]
    items = []
    root = [cover for mount, cover in mounts if mount == "/"]
    if not root:
        items.append(Item(WARN, "root filesystem not found in the disk list", out))
    elif root[0] is None:
        items.append(Item(FAIL, "root filesystem is not on an encrypted volume", out))
    elif root[0] == "2":
        items.append(Item(PASS, "root filesystem is on a LUKS2 volume"))
    elif root[0] == "unknown":
        items.append(Item(WARN, "root filesystem is encrypted, LUKS version not confirmed"))
    else:
        items.append(Item(FAIL, "root filesystem uses an older LUKS version"))
    skip = ("/boot", "/snap/", "/var/lib/snapd/", "[SWAP]", "/var/snap/")
    plain = [m for m, cover in mounts if cover is None and m != "/" and not m.startswith(skip)]
    items.append(Item(WARN if plain else PASS,
                      f"{len(plain)} other mounted data volumes are unencrypted", "; ".join(plain)))
    return items


def check_rsk06(username: str, hostname: str) -> List[Item]:
    findings, problems, scanned = leak_scan(username, hostname, [])
    items = [Item(FAIL if findings else PASS,
                  f"{len(findings)} possible identifiers in {scanned} publishable files", "; ".join(findings))]
    items += [Item(WARN, p.split(":")[0]) for p in problems]
    return items


def overall(items: List[Item]) -> str:
    states = {i.state for i in items}
    return FAIL if FAIL in states else WARN if WARN in states or PASS not in states else PASS


def summarize(items: List[Item], public: bool) -> str:
    parts = []
    for item in items:
        detail = f" ({item.local})" if item.local and not public else ""
        parts.append(f"[{item.state}] {item.public}{detail}")
    return "; ".join(parts)


CHECKS: List[Tuple[str, str, str]] = [
    ("RSK-01", "NIST SP 800-53 AC-6 / CIS 5.3", "Local Script Permissions & Sudoers Scope"),
    ("RSK-02", "NIST SP 800-53 SC-7, CM-7", "Application Firewall Default & Scoped Rules"),
    ("RSK-03", "NIST SP 800-53 SC-7(5) / CIS 3.5", "Host Firewall Inbound Scope & Default Policy"),
    ("RSK-04", "NIST SP 800-53 SC-8, AC-4", "VPN Bypass Remnants & Routing Rules"),
    ("RSK-05", "NIST SP 800-53 SC-28, MP-5", "Disk Encryption at Rest"),
    ("RSK-06", "NIST SP 800-53 CM-2, SI-12", "Identifier Leak Check of Publishable Files"),
]


def write_report(path: str, rows: List[Dict[str, str]]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only Linux workstation risk and compliance auditor")
    parser.add_argument("--local-out", default="local_compliance_evidence.csv",
                        help="full private report (default: %(default)s)")
    parser.add_argument("--public-out", default="sample_compliance_report.csv",
                        help="report that is safe to publish (default: %(default)s)")
    parser.add_argument("--leak-check", nargs="*", metavar="EXTRA_FILE",
                        help="only search the repository, plus any extra files, for private identifiers")
    args = parser.parse_args()
    username, hostname = getpass.getuser(), socket.gethostname()

    if args.leak_check is not None:
        findings, problems, scanned = leak_scan(username, hostname, [Path(p) for p in args.leak_check])
        for line in findings:
            print(f"FOUND  {line}")
        for line in problems:
            print(f"NOTE   {line}")
        blocked = any(not p.startswith("private pattern") for p in problems)
        print(f"{scanned} files scanned, {len(findings)} possible identifiers found")
        return 1 if findings or blocked else 0

    results = [check_rsk01(), check_rsk02(), check_rsk03(), check_rsk04(), check_rsk05(),
               check_rsk06(username, hostname)]
    now = datetime.datetime.now(datetime.timezone.utc)
    local_rows, public_rows = [], []
    for (risk, control, name), items in zip(CHECKS, results):
        common = {"risk_id": risk, "control_id": control, "check_name": name, "status": overall(items)}
        local_rows.append({"timestamp_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "host_identifier": hostname,
                           **common, "evidence_detail": " ".join(summarize(items, False).split())})
        public_rows.append({"timestamp_utc": now.strftime("%Y-%m-%dT00:00:00Z"),
                            "host_identifier": "<WORKSTATION_HOST>", **common,
                            "evidence_detail": sanitize_text(summarize(items, True), username, hostname)})
    write_report(args.local_out, local_rows)
    write_report(args.public_out, public_rows)

    print(f"Audit complete: {len(results)} controls")
    for row in local_rows:
        print(f"  [{row['status']}] {row['risk_id']} {row['check_name']}")
    print(f"Private report: {args.local_out}\nPublic report:  {args.public_out}")
    print("Read the public report before you commit it, including any FAIL or WARN.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
