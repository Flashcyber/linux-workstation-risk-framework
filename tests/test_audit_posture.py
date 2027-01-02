"""Regression tests. Fake identifiers are assembled at run time so the leak
check does not flag this file."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import audit_posture as ap  # noqa: E402
import cmdb_inventory as cmdb  # noqa: E402

IP = ".".join(["100", "99", "1", "2"])
LAN = ".".join(["192", "168", "50", "7"])
IP6 = ":".join(["fe80", "", "1c2d", "3e4f", "5a6b", "7c8d"])
UUID = "-".join(["0" * 8, "1" * 4, "2" * 4, "3" * 4, "4" * 12])
GOOD_SUDO = ("alex ALL=(root) NOPASSWD: /usr/sbin/ufw status verbose, "
             "/usr/sbin/ufw default allow outgoing, /usr/sbin/ufw default deny outgoing")
UFW = ("Status: active\nDefault: {inn} (incoming), deny (outgoing), disabled (routed)\n\n"
       "8096/tcp                   ALLOW IN    " + LAN[:-1] + "0/24        # media, not Anywhere\n"
       "Anywhere on tailscale0     ALLOW IN    Anywhere\n{extra}")


class Sanitizer(unittest.TestCase):
    def test_identifiers(self):
        host = "alex-Laptop-15XYZ"
        out = ap.sanitize_text(f"{host} alex alex_2t_header.img Alex_5T {IP} {IP6} {UUID} 12:30:45", "alex", host)
        for bad in ("15XYZ", "alex", "Alex", "2t", IP, IP6, UUID):
            self.assertNotIn(bad, out)
        self.assertIn("12:30:45", out)
        self.assertEqual(ap.sanitize_text("root filesystem", "root", ""), "root filesystem")

    def test_leaks(self):
        for text in (IP, LAN, IP6, UUID, "/ho" + "me/alex/x", "ALEX", "My-Label"):
            self.assertTrue(ap.find_leaks(text, "alex", "h0st", ["my-label"]), text)
        for text in ("127.0.0.1", "100.64.0.0/10", "0.0.0.0/0", "<LAN_SUBNET>/24", "alexander", "12:30:45"):
            self.assertFalse(ap.find_leaks(text, "alex", "h0st", []), text)


class Checks(unittest.TestCase):
    def rsk01(self, sudo, mode=0o700):
        with tempfile.TemporaryDirectory() as d:
            script = Path(d) / "s.sh"
            script.write_text("")
            script.chmod(mode)

            def fake(cmd):
                if sudo is None:
                    return 1, "sudo: a password is required"
                return (0, "440") if "stat" in cmd else (0, sudo)
            with mock.patch.object(ap, "KILLSWITCH_SCRIPT", script), mock.patch.object(ap, "run_cmd", fake):
                return ap.check_rsk01()

    def test_rsk01(self):
        self.assertEqual(ap.overall(self.rsk01(GOOD_SUDO)), "PASS")
        self.assertEqual(ap.overall(self.rsk01(None)), "WARN")
        self.assertEqual(ap.overall(self.rsk01(GOOD_SUDO, 0o777)), "FAIL")
        self.assertIn("0777", ap.summarize(self.rsk01(GOOD_SUDO, 0o777), True))
        for bad in ("alex ALL=(root) NOPASSWD: ALL, /usr/sbin/ufw status verbose",
                    "alex ALL=(ALL) NOPASSWD: /usr/sbin/ufw status verbose",
                    "alex ALL=(root) NOPASSWD: /usr/sbin/ufw"):
            self.assertEqual(ap.overall(self.rsk01(bad)), "FAIL", bad)

    def test_rsk02_rules(self):
        def rule(op, **kw):
            return {"name": "r", "enabled": True, "action": "allow", "duration": "always", "operator": op, **kw}
        py = {"type": "simple", "operand": "process.path", "data": "/usr/bin/python3.12"}
        cmd = {"type": "simple", "operand": "process.command", "data": "/usr/bin/python3 /usr/bin/app"}
        self.assertTrue(ap.is_blanket_rule(rule(py)))
        self.assertTrue(ap.is_blanket_rule(rule({**py, "type": "regexp", "data": "^/usr/bin/python.*"})))
        self.assertFalse(ap.is_blanket_rule(rule(py, enabled=False)))
        self.assertFalse(ap.is_blanket_rule(rule({"type": "list", "operand": "list", "list": [py, cmd]})))
        self.assertEqual(len(ap.parse_json_stream(json.dumps(rule(py)) + "\n" + json.dumps(rule(cmd)))), 2)

    def test_rsk02_compound_rules(self):
        """A user or port limit alone still leaves an interpreter rule broad."""
        def part(operand, data, kind="simple"):
            return {"type": kind, "operand": operand, "data": data}

        def blanket(*extra):
            parts = [part("process.path", "/usr/bin/python3.12"), *extra]
            return ap.is_blanket_rule({"enabled": True, "action": "allow", "duration": "always",
                                       "operator": {"type": "list", "operand": "list", "list": parts}})
        user, port = part("user.id", "1000"), part("dest.port", "443")
        self.assertTrue(blanket(user))
        self.assertTrue(blanket(user, port))
        self.assertTrue(blanket(user, part("dest.host", ".*", "regexp")))
        self.assertFalse(blanket(user, port, part("dest.host", r"^example\.com$", "regexp")))
        self.assertFalse(blanket(user, part("dest.port", "53"), part("dest.ip", "127.0.0.53")))

    def rsk03(self, ufw, docker=None):
        def fake(cmd):
            return (0, docker) if "docker" in cmd else (0, ufw) if ufw else (1, "no sudo")
        with mock.patch.object(ap, "run_cmd", fake), \
                mock.patch.object(ap.shutil, "which", return_value="/x" if docker is not None else None):
            return ap.overall(ap.check_rsk03())

    def test_rsk03(self):
        self.assertEqual(self.rsk03(UFW.format(inn="deny", extra="")), "PASS")
        self.assertEqual(self.rsk03(None), "WARN")
        self.assertEqual(self.rsk03(UFW.format(inn="allow", extra="")), "FAIL")
        self.assertEqual(self.rsk03(UFW.format(inn="deny", extra="22/tcp      ALLOW IN    Anywhere  # tailscale0")), "FAIL")
        good = UFW.format(inn="deny", extra="")
        self.assertEqual(self.rsk03(good, "web 0.0.0.0:443->443/tcp"), "FAIL")
        self.assertEqual(self.rsk03(good, "web 127.0.0.1:443->443/tcp, 80/tcp"), "PASS")

    def rsk05(self, devices):
        with mock.patch.object(ap, "run_cmd", return_value=(0, json.dumps({"blockdevices": devices}))):
            return ap.overall(ap.check_rsk05())

    def test_rsk05(self):
        root = {"name": "root", "fstype": "ext4", "mountpoints": ["/"]}
        lvm = {"name": "crypt", "fstype": "LVM2_member", "mountpoints": [None], "children": [root]}
        luks = {"name": "p3", "fstype": "crypto_LUKS", "fsver": "2", "mountpoints": [None], "children": [lvm]}
        usb = {"name": "sda", "fstype": "crypto_LUKS", "fsver": "2", "mountpoints": [None]}
        self.assertEqual(self.rsk05([luks, usb]), "PASS")
        self.assertEqual(self.rsk05([root, usb]), "FAIL")
        self.assertEqual(self.rsk05([{**luks, "fsver": "1"}]), "FAIL")
        self.assertEqual(self.rsk05([luks, {"name": "sdb", "fstype": "ext4", "mountpoints": ["/mnt/x"]}]), "WARN")

    def test_rsk04(self):
        v = "0: from all lookup local\n5210: from all fwmark 0x80000/0xff0000 lookup main\n5270: from all lookup 52\n" \
            "31000: not from all fwmark 0xca6c lookup 51820\n32766: from all lookup main\n"
        for extra, want in (("", "PASS"), ("100: from all lookup bypass", "WARN")):
            def fake(cmd):
                return (2, "") if cmd[0] == "getent" else (0, v + extra)
            with mock.patch.object(ap, "run_cmd", fake):
                self.assertEqual(ap.overall(ap.check_rsk04()), want)


class Inventory(unittest.TestCase):
    def test_user_timers(self):
        out = ("  followup-radar-check.timer loaded active   waiting Daily check\n"
               "\u25cf old-job.timer              loaded inactive dead    Old job\n")
        with mock.patch.object(cmdb, "run_cmd", return_value=(0, out)):
            found = cmdb.discover_user_timers()
        self.assertEqual(found["followup-radar-check"]["version"], "active")
        self.assertEqual(found["old-job"]["version"], "inactive")


if __name__ == "__main__":
    unittest.main()
