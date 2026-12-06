"""What is using the network: connections per program, and (measured with a short capture) traffic per program.

  connections()      every TCP connection and UDP socket with the program that owns it
                     (Windows: GetExtendedTcpTable / GetExtendedUdpTable, no admin; Linux: ss)
  by_program()       the same, grouped by program
  ProgramTraffic     capture for N seconds, then add up the bytes of every packet by the local
                     port it used, and look the port up in the connection table sampled meanwhile

Windows does not tell an ordinary program how many bytes each process moved, so the byte counts need
the packet-capture engine (the same permission prompt as recording packets).
"""
from __future__ import annotations

import collections
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

import pcaptool as pc
import routes

IS_WIN = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")
TCP_STATES = {1: "closed", 2: "listening", 3: "connecting", 4: "connecting", 5: "connected", 6: "closing", 7: "closing",
              8: "closing", 9: "closing", 10: "closing", 11: "closing", 12: "closed"}


def supported() -> bool:
    return IS_WIN or (IS_LINUX and bool(shutil.which("ss")))


# ----------------------------------------------------------------------------
# Windows
# ----------------------------------------------------------------------------
def _win_process_names() -> dict[int, str]:
    import ctypes
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                    ("szExeFile", ctypes.c_wchar * 260)]

    k32 = ctypes.windll.kernel32
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)               # TH32CS_SNAPPROCESS
    out = {0: "System Idle", 4: "System"}
    if snap in (None, wintypes.HANDLE(-1).value):
        return out
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = k32.Process32FirstW(wintypes.HANDLE(snap), ctypes.byref(e))
        while ok:
            out[e.th32ProcessID] = e.szExeFile
            ok = k32.Process32NextW(wintypes.HANDLE(snap), ctypes.byref(e))
    finally:
        k32.CloseHandle(wintypes.HANDLE(snap))
    return out


def _win_table(fn_name: str, table_class: int, row_fmt: str) -> list[tuple]:
    import ctypes
    fn = getattr(ctypes.windll.iphlpapi, fn_name)
    size = ctypes.c_ulong(0)
    fn(None, ctypes.byref(size), False, 2, table_class, 0)   # AF_INET
    for _ in range(3):                                         # the table can grow between the two calls
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = ctypes.c_ulong(len(buf))
        if fn(buf, ctypes.byref(size), False, 2, table_class, 0) == 0:
            n = struct.unpack_from("<I", buf, 0)[0]
            step = struct.calcsize(row_fmt)
            return [struct.unpack_from(row_fmt, buf, 4 + i * step) for i in range(n)]
    return []


def _win_connections() -> list[dict]:
    names = _win_process_names()
    ip = lambda v: socket.inet_ntoa(struct.pack("<I", v))
    port = lambda v: socket.ntohs(v & 0xFFFF)
    out = []
    for state, la, lp, ra, rp, pid in _win_table("GetExtendedTcpTable", 5, "<6I"):      # TCP_TABLE_OWNER_PID_ALL
        out.append({"proto": "tcp", "laddr": ip(la), "lport": port(lp), "raddr": ip(ra) if state != 2 else "",
                    "rport": port(rp) if state != 2 else 0, "state": TCP_STATES.get(state, "other"), "pid": pid,
                    "name": names.get(pid) or f"process {pid}"})
    for la, lp, pid in _win_table("GetExtendedUdpTable", 1, "<3I"):                      # UDP_TABLE_OWNER_PID
        out.append({"proto": "udp", "laddr": ip(la), "lport": port(lp), "raddr": "", "rport": 0, "state": "open", "pid": pid,
                    "name": names.get(pid) or f"process {pid}"})
    return out


# ----------------------------------------------------------------------------
# Linux
# ----------------------------------------------------------------------------
_SS_USER = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')


def _split_hostport(s: str) -> tuple[str, int]:
    host, _, port = s.rpartition(":")
    host = host.strip("[]").split("%")[0]
    if host.startswith("::ffff:"):
        host = host[7:]
    return host, int(port) if port.isdigit() else 0


def _linux_connections() -> list[dict]:
    try:
        r = subprocess.run(["ss", "-H", "-t", "-u", "-n", "-a", "-p"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        proto, state = parts[0], parts[1]
        if proto not in ("tcp", "udp"):
            continue
        laddr, lport = _split_hostport(parts[4])
        raddr, rport = _split_hostport(parts[5])
        m = _SS_USER.search(line)
        listening = state in ("LISTEN", "UNCONN")
        out.append({"proto": proto, "laddr": laddr, "lport": lport, "raddr": "" if listening else raddr,
                    "rport": 0 if listening else rport,
                    "state": "listening" if state == "LISTEN" else "open" if state == "UNCONN" else "connected" if state == "ESTAB" else state.lower(),
                    "pid": int(m.group(2)) if m else None, "name": m.group(1) if m else "another user's program"})
    return out


def connections() -> list[dict]:
    if IS_WIN:
        return _win_connections()
    if IS_LINUX:
        return _linux_connections()
    return []


def _is_local_only(addr: str) -> bool:
    return addr.startswith("127.") or addr in ("::1", "localhost")


def by_program(conns: list[dict] | None = None) -> list[dict]:
    conns = connections() if conns is None else conns
    progs: dict = {}
    for c in conns:
        p = progs.setdefault(c["name"], {"name": c["name"], "pids": set(), "connections": 0, "peers": collections.Counter(),
                                         "listening": set(), "localOnly": 0})
        if c["pid"] is not None:
            p["pids"].add(c["pid"])
        if c["state"] == "listening" or (c["proto"] == "udp" and not c["raddr"]):
            if c["lport"]:
                p["listening"].add(f"{c['lport']}/{c['proto']}")
        elif c["raddr"]:
            if _is_local_only(c["raddr"]):
                p["localOnly"] += 1
            else:
                p["connections"] += 1
                p["peers"][c["raddr"]] += 1
    out = []
    for p in progs.values():
        out.append({"name": p["name"], "pids": sorted(p["pids"]), "connections": p["connections"], "localOnly": p["localOnly"],
                    "peers": [{"ip": ip, "count": n} for ip, n in p["peers"].most_common(6)], "peerCount": len(p["peers"]),
                    "listening": sorted(p["listening"], key=lambda s: int(s.split("/")[0]))[:12]})
    return sorted(out, key=lambda p: (-p["connections"], -len(p["listening"]), p["name"].lower()))


# ----------------------------------------------------------------------------
# Traffic per program (needs a capture)
# ----------------------------------------------------------------------------
def attribute(packets, port_owner: dict, local_ips: set, window: float = 0.0) -> dict:
    """packets: (ts, src, dst, sport, dport, proto 'tcp'/'udp', length). -> {program: stats}.
    Rates are averaged over `window` (how long was measured), or first-to-last packet if that is longer."""
    progs: dict = {}
    first = last = None
    for ts, src, dst, sport, dport, proto, length in packets:
        first = ts if first is None else first
        last = ts
        if src in local_ips and dst in local_ips:
            continue                                   # this computer talking to itself
        if src in local_ips:
            lport, peer, direction = sport, dst, "up"
        elif dst in local_ips:
            lport, peer, direction = dport, src, "down"
        else:
            continue                                   # someone else's traffic (broadcasts, a mirror port)
        name = port_owner.get((proto, lport)) or "Unknown (too short-lived to identify, or the system)"
        p = progs.setdefault(name, {"name": name, "down": 0, "up": 0, "packets": 0, "peers": collections.Counter()})
        p[direction] += length
        p["packets"] += 1
        p["peers"][peer] += length
    span = max((last - first) if first is not None and last is not None else 0.0, window, 0.5)
    rows = []
    for p in progs.values():
        rows.append({"name": p["name"], "down": p["down"], "up": p["up"], "packets": p["packets"],
                     "downBps": p["down"] * 8 / span, "upBps": p["up"] * 8 / span,
                     "peers": [{"ip": ip, "bytes": b} for ip, b in p["peers"].most_common(4)]})
    rows.sort(key=lambda r: -(r["down"] + r["up"]))
    return {"programs": rows, "seconds": round(span, 1), "down": sum(r["down"] for r in rows), "up": sum(r["up"] for r in rows)}


class ProgramTraffic:
    def __init__(self, app):
        self.app = app
        self.cid: str | None = None
        self.started = 0.0
        self.seconds = 15.0
        self.result: dict | None = None
        self.port_owner: dict = {}
        self._sampler: threading.Thread | None = None
        self.message = ""

    def _sample_loop(self, cid: str) -> None:
        while self.cid == cid:
            try:
                for c in connections():
                    if c["lport"]:
                        self.port_owner[(c["proto"], c["lport"])] = c["name"]
            except Exception:
                pass
            time.sleep(1.0)

    def start(self, seconds: float = 15, iface_id: str = "") -> dict:
        cap = self.app.capture
        if not supported():
            raise RuntimeError("Listing programs' connections is not available on this system yet.")
        if cap.running():
            raise RuntimeError("A packet capture is running. Stop it first (Packet capture tab); the two cannot run together.")
        ifaces = [i for i in cap.interfaces() if not i.get("loopback")]
        iface = next((i for i in ifaces if i["id"] == iface_id), None) or next((i for i in ifaces if i.get("primary")), None) \
            or (ifaces[0] if ifaces else None)
        if iface is None:
            raise RuntimeError("No network connection was found to measure on.")
        self.seconds = max(5.0, min(float(seconds or 15), 60.0))
        saved = self.app.settings.get("captureOpts")
        res = cap.start({"iface": iface["id"], "filter": {"proto": "any"}, "duration": self.seconds, "maxMB": 300,
                         "name": "Traffic by program"})
        if saved is not None:
            self.app.settings["captureOpts"] = saved
        else:
            self.app.settings.pop("captureOpts", None)
        self.cid, self.started, self.result, self.port_owner = res["id"], time.time(), None, {}
        self.iface = iface["label"]
        self.message = res.get("message") or ""
        self._sampler = threading.Thread(target=self._sample_loop, args=(self.cid,), daemon=True, name="procnet-sample")
        self._sampler.start()
        return self.state()

    def stop(self) -> None:
        if self.cid and self.app.capture.running():
            self.app.capture.stop()

    def _packets(self, path: str):
        dis = pc.Dissector()
        for ts, data, lt, orig in pc.PcapReader(path).iter_packets():
            try:
                s = dis.summary(0, ts, data, lt)
            except Exception:
                continue
            if s.get("sport") is None or not s.get("src"):
                continue
            proto = "udp" if s.get("flags") == "" and s.get("proto") not in ("TCP", "HTTP", "TLS") else "tcp"
            yield ts, s["src"], s["dst"], s["sport"], s["dport"], proto, orig or len(data)

    def state(self) -> dict:
        cap = self.app.capture
        if not self.cid:
            return {"running": False, "result": self.result, "supported": supported()}
        cur = cap.current or {}
        mine = cur.get("id") == self.cid
        if mine and cap.running():
            return {"running": True, "elapsed": round(time.time() - self.started, 1), "seconds": self.seconds,
                    "message": self.message, "helperState": cur.get("helperState"), "supported": True}
        cid, self.cid = self.cid, None                      # also stops the sampler
        err = cur.get("error") if mine else None
        try:
            path = cap.path_for(cid)
            local = {i["ip"] for i in self.app.netinfo.interfaces() if i.get("ip")}
            res = attribute(self._packets(path), self.port_owner, local, min(self.seconds, time.time() - self.started))
        except Exception as e:
            res = {"programs": [], "seconds": 0, "down": 0, "up": 0}
            err = err or f"The captured traffic could not be read ({e})."
        res.update(error=err, ts=time.time(), iface=getattr(self, "iface", ""))
        if not res["programs"] and not err:
            res["text"] = "No traffic to or from this computer was seen while measuring."
        self.result = res
        try:
            cap.delete(cid)
        except (RuntimeError, ValueError):
            pass
        return {"running": False, "result": self.result, "supported": True}


@routes.get("/api/tool/programs")
def _programs(h, app, q):
    if not supported():
        return h._json({"supported": False, "programs": [],
                        "note": "Listing programs' connections is not available on this system yet (Windows and Linux only)."})
    return h._json({"supported": True, "programs": by_program(), "traffic": app.progtraffic.state()})


@routes.post("/api/tool/programs/measure")
def _measure(h, app, body):
    return h._json(app.progtraffic.start(body.get("seconds") or 15, str(body.get("iface") or "")))


@routes.post("/api/tool/programs/stop")
def _stop(h, app, body):
    app.progtraffic.stop()
    return h._json({"ok": True})

