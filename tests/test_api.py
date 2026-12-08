"""API smoke tests: start LinkTest's server with a throw-away state folder and call its routes.

    python -m unittest discover -s tests -v
    python tests/test_api.py --dump out.json     (status + top-level keys of every route, to diff
                                                  before / after a refactor)

No network, iperf3 or admin rights needed; nothing is scanned or captured. The release workflow
runs these before it publishes a build.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

GET_ROUTES = [
    "/api/ping", "/api/status", "/api/events?since=0", "/api/settings", "/api/update/status", "/api/history",
    "/api/net/info", "/api/scan/events?since=0", "/api/scan/state", "/api/scan/csv", "/api/pings/targets",
    "/api/pings/samples?since=0", "/api/dns/servers", "/api/arp", "/api/wifi/state", "/api/wifi/history",
    "/api/wifi/csv", "/api/changelog", "/api/pcap/interfaces", "/api/pcap/status", "/api/pcap/list",
    "/api/inet/state", "/api/conninfo?local=1", "/api/tool/quality", "/api/tool/switchport", "/api/tool/programs",
]
# (path, body, expected status)
POST_ROUTES = [
    ("/api/heartbeat", {}, 200), ("/api/stop", {}, 200), ("/api/preview", {"opts": {"host": "192.0.2.1"}}, 200),
    ("/api/settings", {"patch": {"lastTab": "dns"}}, 200), ("/api/history/clear", {}, 200),
    ("/api/history/delete", {"id": "nope"}, 200), ("/api/update/prompted", {}, 200),
    ("/api/install", {}, 400), ("/api/install/stray", {"delete": True}, 200), ("/api/uninstall", {}, 400),
    ("/api/scan/stop", {}, 200), ("/api/pings/collapse", {"collapsed": False}, 200),
    ("/api/pings/reorder", {"ids": []}, 200), ("/api/wifi/stop", {}, 200), ("/api/pcap/stop", {}, 200),
    ("/api/arp/lookup", {"q": "127.0.0.1"}, 200), ("/api/export", {"name": "../x", "text": "a"}, 400),
    ("/api/pcap/rename", {"id": "nope", "name": "x"}, 400), ("/api/nothing/here", {}, 404),
]


class Server:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        env = dict(os.environ, XDG_CONFIG_HOME=self.tmp.name, LOCALAPPDATA=self.tmp.name, HOME=self.tmp.name)
        self.proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "linktest.py"), "--no-open", "--port",
                                      str(self.port)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                self.call("GET", "/api/ping")
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("LinkTest did not start")

    def call(self, method, path, body=None, headers=None):
        """(status, parsed JSON or None)"""
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw, status = r.read(), r.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
        try:
            return status, json.loads(raw.decode("utf-8"))
        except ValueError:
            return status, None

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.tmp.cleanup()


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = Server()

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_get_routes_answer_json(self):
        for path in GET_ROUTES:
            with self.subTest(path=path):
                status, data = self.srv.call("GET", path)
                self.assertEqual(status, 200, data)
                self.assertIsInstance(data, dict)

    def test_post_routes(self):
        for path, body, want in POST_ROUTES:
            with self.subTest(path=path):
                status, data = self.srv.call("POST", path, body)
                self.assertEqual(status, want, data)

    def test_version_matches_source(self):
        import re
        src = open(os.path.join(ROOT, "linktest.py"), encoding="utf-8").read()
        ver = re.search(r'^VERSION\s*=\s*"([^"]+)"', src, re.M).group(1)
        self.assertEqual(self.srv.call("GET", "/api/ping")[1]["version"], ver)
        self.assertIn(f"## {ver} ", open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8").read(),
                      "CHANGELOG.md has no section for this VERSION")

    def test_only_own_page_may_call_the_api(self):
        port = self.srv.port
        refused = [
            ("POST", "/api/settings", {"patch": {"iperfPath": "/x"}}, {"Origin": "http://evil.example", "Content-Type": "text/plain"}),
            ("POST", "/api/stop", {}, {"Origin": "null"}),
            ("GET", "/api/settings", None, {"Host": f"evil.example:{port}"}),
            ("GET", "/api/net/info", None, {"Sec-Fetch-Site": "cross-site"}),
        ]
        for method, path, body, headers in refused:
            with self.subTest(path=path, headers=headers):
                self.assertEqual(self.srv.call(method, path, body, headers)[0], 403)
        self.assertEqual(self.srv.call("POST", "/api/settings", {"patch": {}}, {"Origin": f"http://127.0.0.1:{port}"})[0], 200)
        self.assertFalse(self.srv.call("GET", "/api/settings")[1]["settings"].get("iperfPath"))

    def test_ping_monitor_round_trip(self):
        status, data = self.srv.call("POST", "/api/pings/add", {"host": "127.0.0.1", "kind": "tcp", "port": self.srv.port})
        self.assertEqual(status, 200, data)
        tid = data["target"]["id"]
        self.assertTrue(any(t["id"] == tid for t in self.srv.call("GET", "/api/pings/targets")[1]["targets"]))
        self.assertEqual(self.srv.call("POST", "/api/pings/remove", {"id": tid})[0], 200)

    def test_toolbox(self):
        st, d = self.srv.call("POST", "/api/tool/subnet", {"text": "192.168.1.37/24", "other": "192.168.2.9"})
        self.assertEqual((st, d["network"], d["usable"], d["other"]["same"]), (200, "192.168.1.0/24", 254, False))
        self.assertEqual(self.srv.call("POST", "/api/tool/subnet", {"text": "nonsense"})[0], 400)
        st, d = self.srv.call("POST", "/api/tool/port", {"host": "127.0.0.1", "ports": f"{self.srv.port},1"})
        self.assertEqual([r["state"] for r in d["rows"]], ["open", "closed"])
        self.assertEqual(self.srv.call("POST", "/api/tool/port", {"host": "127.0.0.1", "ports": "99999"})[0], 400)
        st, d = self.srv.call("POST", "/api/tool/port", {"host": "127.0.0.1", "ports": f"{self.srv.port},1", "proto": "both"})
        self.assertEqual([(r["port"], r["proto"]) for r in d["rows"]],
                         [(self.srv.port, "tcp"), (self.srv.port, "udp"), (1, "tcp"), (1, "udp")])
        self.assertEqual((d["rows"][0]["state"], d["rows"][1]["state"]), ("open", "closed"))
        self.assertEqual(self.srv.call("POST", "/api/tool/cert", {"target": "127.0.0.1:1"})[0], 400)
        st, d = self.srv.call("POST", "/api/whois", {"q": "192.168.1.1"})     # private: answered without the internet
        self.assertTrue(d["private"])

    def test_wake_changes_schedule(self):
        st, d = self.srv.call("POST", "/api/tool/wake", {"mac": "00-1a-2b-3c-4d-5e", "target": "127.0.0.1", "name": "pc", "remember": True})
        self.assertEqual((st, d["mac"], d["saved"][0]["name"]), (200, "00:1A:2B:3C:4D:5E", "pc"))
        self.assertEqual(self.srv.call("POST", "/api/tool/wake", {"mac": "nope"})[0], 400)
        self.assertEqual(self.srv.call("POST", "/api/tool/wake/forget", {"mac": "00:1A:2B:3C:4D:5E"})[1]["saved"], [])
        st, d = self.srv.call("GET", "/api/scan/changes?range=10.9.9.0/24")
        self.assertEqual((st, d["known"]), (200, False))
        self.assertEqual(self.srv.call("POST", "/api/inet/schedule", {"minutes": 60})[1]["scheduleMin"], 60)
        self.assertEqual(self.srv.call("POST", "/api/inet/schedule", {"minutes": 0})[1]["scheduleMin"], 0)

    def test_quality_score_and_mtu_input(self):
        sys.path.insert(0, ROOT)
        import toolbox
        good, poor = toolbox.quality_score(20, 2, 0)[1], toolbox.quality_score(200, 40, 5)[1]
        self.assertGreater(good, 4.2)
        self.assertLess(poor, 3.5)
        lossy = [(i / 20, None if i % 10 == 0 else 30.0) for i in range(200)]
        self.assertEqual(toolbox.LinkQuality._summarise("x", "x", lossy, 20, False)["lossPct"], 10.0)
        self.assertEqual(self.srv.call("POST", "/api/tool/mtu", {"host": ""})[0], 400)
        self.assertEqual(self.srv.call("POST", "/api/tool/snmp", {"host": "x"})[0], 404)   # the SNMP viewer was removed

    def test_switch_announcements_and_traffic_by_program(self):
        sys.path.insert(0, ROOT)
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import frames
        import neighbors
        import pcaptool
        import procnet
        lldp = neighbors.frame_neighbor(frames.lldp_frame())
        self.assertEqual((lldp["systemName"], lldp["portId"], lldp["vlan"], lldp["managementAddress"]),
                         ("sw-floor2-east", "Gi1/0/17", 120, "10.20.0.12"))
        cdp = neighbors.frame_neighbor(frames.cdp_frame())
        self.assertEqual((cdp["systemName"], cdp["portId"], cdp["vlan"]), ("core-sw1.example.com", "GigabitEthernet0/5", 30))
        self.assertIsNone(neighbors.frame_neighbor(b"\xff" * 12 + b"\x08\x00" + b"\0" * 40))
        summary = pcaptool.Dissector().summary(1, 0.0, frames.lldp_frame(), pcaptool.LINKTYPE_ETHERNET)
        self.assertTrue(pcaptool.SimpleFilter(proto="lldp").matches(summary))
        pk = [(0.0, "10.0.0.5", "8.8.8.8", 50000, 443, "tcp", 1000), (2.0, "8.8.8.8", "10.0.0.5", 443, 50000, "tcp", 9000),
              (3.0, "10.0.0.9", "10.0.0.255", 137, 137, "udp", 90)]
        res = procnet.attribute(pk, {("tcp", 50000): "browser"}, {"10.0.0.5"}, window=10)
        self.assertEqual([(p["name"], p["down"], p["up"]) for p in res["programs"]], [("browser", 9000, 1000)])
        self.assertEqual(res["seconds"], 10)

    def test_scan_change_log(self):
        sys.path.insert(0, ROOT)
        import scanlog
        old = {"10.0.0.5": {"mac": "aa:aa:aa:aa:aa:05", "name": "pc5", "vendor": None, "ports": [3389]},
               "10.0.0.9": {"mac": "aa:aa:aa:aa:aa:09", "name": "printer", "vendor": None, "ports": []}}
        new = {"10.0.0.5": {"mac": "bb:bb:bb:bb:bb:05", "name": "pc5", "vendor": None, "ports": [3389, 80]},
               "10.0.0.20": {"mac": None, "name": None, "vendor": None, "ports": []}}
        d = scanlog.diff(old, new)
        self.assertEqual(([x["ip"] for x in d["new"]], [x["ip"] for x in d["gone"]]), (["10.0.0.20"], ["10.0.0.9"]))
        self.assertEqual(len(d["changed"][0]["what"]), 2)

    def test_scripts_share_no_top_level_names(self):
        """The page's scripts share one global scope: a name declared twice stops the later file from loading."""
        import re
        seen = {}
        for name in ("app.js", "tools.js", "toolbox.js"):
            with open(os.path.join(ROOT, "ui", name), encoding="utf-8") as f:
                src = f.read()
            for ident in re.findall(r"^(?:const|let|var|function|async function)\s+([A-Za-z_$][\w$]*)", src, re.M):
                self.assertNotIn(ident, seen, f"{ident} is declared in both {seen.get(ident)} and {name}")
                seen[ident] = name

    def test_page_and_assets(self):
        for path in ("/", "/ui/app.js", "/ui/tools.js", "/ui/toolbox.js", "/ui/style.css"):
            with urllib.request.urlopen(f"http://127.0.0.1:{self.srv.port}{path}", timeout=10) as r:
                self.assertEqual(r.status, 200)
                self.assertGreater(len(r.read()), 500)


def dump(path: str) -> None:
    srv = Server()
    out = {}
    try:
        for p in GET_ROUTES:
            st, data = srv.call("GET", p)
            out["GET " + p] = [st, sorted(data) if isinstance(data, dict) else None]
        for p, body, _want in POST_ROUTES:
            st, data = srv.call("POST", p, body)
            out["POST " + p] = [st, sorted(data) if isinstance(data, dict) else None]
    finally:
        srv.stop()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print("wrote", path, len(out), "routes")



class SelfInstallTest(unittest.TestCase):
    """Keeping LinkTest on this PC (selfinstall.py): the decisions and the file handling. The
    Windows-only parts (shortcuts, Installed apps entry) are not covered here."""

    def setUp(self):
        sys.path.insert(0, ROOT)
        import selfinstall
        self.si = selfinstall
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.environ.get("LINKTEST_HOME_DIR")
        os.environ["LINKTEST_HOME_DIR"] = os.path.join(self.tmp.name, "home")

    def tearDown(self):
        if self.old is None:
            os.environ.pop("LINKTEST_HOME_DIR", None)
        else:
            os.environ["LINKTEST_HOME_DIR"] = self.old
        self.tmp.cleanup()

    def test_decide(self):
        d = self.si.decide
        base = dict(usable=True, at_home=False, home_exists=True, mine="0.21.0", theirs="0.21.0")
        self.assertEqual(d(**base), "redirect")
        self.assertEqual(d(**dict(base, theirs="0.22.0")), "redirect")
        self.assertEqual(d(**dict(base, theirs="0.20.9")), "upgrade")
        self.assertEqual(d(**dict(base, mine="0.21.10", theirs="0.21.9")), "upgrade")   # numbers, not text
        self.assertEqual(d(**dict(base, theirs="")), "upgrade")                         # unknown counts as old
        self.assertEqual(d(**dict(base, home_exists=False)), "run")
        self.assertEqual(d(**dict(base, at_home=True)), "home")
        self.assertEqual(d(**dict(base, portable=True)), "run")
        self.assertEqual(d(**dict(base, usable=False)), "run")

    def _exe(self, name, fill=b"x"):
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as f:
            f.write(fill * 1_100_000)
        return path

    def test_copy_and_version(self):
        si = self.si
        self.assertFalse(si.installed())
        self.assertEqual(si.installed_version(), "")
        src = self._exe("LinkTest-win64.exe", b"a")
        si.copy_to_home(src, "0.21.0")
        self.assertTrue(si.installed())
        self.assertEqual(si.installed_version(), "0.21.0")
        self.assertTrue(si.is_home(si.home_exe()))
        self.assertFalse(si.is_home(src))
        newer = self._exe("LinkTest (1).exe", b"b")
        si.copy_to_home(newer, "0.22.0")
        self.assertEqual(si.installed_version(), "0.22.0")
        with open(si.home_exe(), "rb") as f:
            self.assertEqual(f.read(1), b"b")
        self.assertEqual(sorted(os.listdir(si.home_dir())), sorted([os.path.basename(si.home_exe()), "version.txt"]))

    def test_only_spare_copies_are_deleted(self):
        si = self.si
        stray = self._exe("LinkTest-win64 (2).exe")
        si.copy_to_home(stray, "0.21.0")
        other = self._exe("report.exe")
        small = os.path.join(self.tmp.name, "linktest-notes.exe")
        open(small, "w").close()
        for path in (other, small, si.home_exe(), os.path.join(self.tmp.name, "missing-linktest.exe"), ""):
            self.assertFalse(si.stray_deletable(path), path)
            with self.assertRaises(si.InstallError):
                si.delete_stray(path)
        self.assertTrue(os.path.exists(other) and os.path.exists(si.home_exe()))
        self.assertTrue(si.stray_deletable(stray))
        si.delete_stray(stray)
        self.assertFalse(os.path.exists(stray))

    def test_not_offered_from_source(self):
        self.assertFalse(self.si.supported())
        with self.assertRaises(self.si.InstallError):
            self.si.install("0.21.0")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--dump":
        dump(sys.argv[2])
    else:
        unittest.main()
