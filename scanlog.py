"""Network change log: remember each scan and say what changed since the last one of that range.

After every finished (not cancelled) scan the devices that answered are saved per range in
<state>/scans.json, and compared with the previous scan of the same range:
  new       a device that was not there last time
  gone      a device that answered last time and not now
  changed   same address, but a different hardware (MAC) address, name, or set of open ports
The last 30 comparisons per range are kept so "when did this appear?" can be answered later.
"""
from __future__ import annotations

import json
import os
import threading
import time

import routes

KEEP_SETS = 30
KEEP_RANGES = 40


def snapshot(hosts) -> dict:
    """{ip: {mac, name, vendor, ports}} for the devices that answered."""
    out = {}
    for h in hosts:
        if not h.get("alive"):
            continue
        out[h["ip"]] = {"mac": (h.get("mac") or "").lower() or None, "name": h.get("hostname") or h.get("netbios") or None,
                        "vendor": h.get("vendor") or None, "ports": sorted(int(p) for p in (h.get("ports") or []))}
    return out


def diff(old: dict, new: dict, same_ports: bool = True) -> dict:
    """What differs between two snapshots. Ports are only compared when both scans checked the same ones."""
    def label(ip, d):
        return {"ip": ip, "mac": d.get("mac"), "name": d.get("name"), "vendor": d.get("vendor")}
    added = [label(ip, d) for ip, d in new.items() if ip not in old]
    gone = [label(ip, d) for ip, d in old.items() if ip not in new]
    changed = []
    for ip, d in new.items():
        o = old.get(ip)
        if o is None:
            continue
        what = []
        if o.get("mac") and d.get("mac") and o["mac"] != d["mac"]:
            what.append(f"hardware address changed from {o['mac']} to {d['mac']} (a different device now has this address)")
        if o.get("name") and d.get("name") and o["name"].lower() != d["name"].lower():
            what.append(f"name changed from {o['name']} to {d['name']}")
        if same_ports:
            opened = sorted(set(d.get("ports") or []) - set(o.get("ports") or []))
            closed = sorted(set(o.get("ports") or []) - set(d.get("ports") or []))
            if opened:
                what.append("newly open: port " + ", ".join(map(str, opened)))
            if closed:
                what.append("no longer open: port " + ", ".join(map(str, closed)))
        if what:
            changed.append({**label(ip, d), "what": what})
    key = lambda r: tuple(int(x) if x.isdigit() else 0 for x in r["ip"].split("."))
    return {"new": sorted(added, key=key), "gone": sorted(gone, key=key), "changed": sorted(changed, key=key)}


class ScanLog:
    def __init__(self, state_dir: str):
        self.path = os.path.join(state_dir, "scans.json")
        self.lock = threading.Lock()
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            self.data = data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            self.data = {}

    def record(self, scanner) -> None:
        """Scanner.on_done: store this scan and its differences from the previous one."""
        opts = scanner.opts or {}
        rng = str(opts.get("range") or "").strip()
        if not rng:
            return
        with scanner.lock:
            snap = snapshot(scanner.hosts.values())
        ports = sorted(opts.get("ports") or [])
        now = time.time()
        with self.lock:
            entry = self.data.get(rng) or {"sets": []}
            prev = entry.get("last")
            if prev:
                d = diff(prev["hosts"], snap, same_ports=prev.get("ports") == ports)
                d.update(ts=now, prevTs=prev["ts"], devices=len(snap), portsCompared=prev.get("ports") == ports)
                entry["sets"] = (entry.get("sets") or [])[-(KEEP_SETS - 1):] + [d]
            entry["last"] = {"ts": now, "hosts": snap, "ports": ports}
            self.data[rng] = entry
            if len(self.data) > KEEP_RANGES:        # forget the ranges scanned longest ago
                for old in sorted(self.data, key=lambda r: self.data[r]["last"]["ts"])[:-KEEP_RANGES]:
                    del self.data[old]
            self._save()

    def changes(self, rng: str) -> dict:
        with self.lock:
            entry = self.data.get(str(rng or "").strip())
            if not entry:
                return {"range": rng, "known": False, "sets": []}
            sets = entry.get("sets") or []
            return {"range": rng, "known": True, "lastScan": entry["last"]["ts"], "devices": len(entry["last"]["hosts"]),
                    "latest": sets[-1] if sets else None, "sets": sets[::-1]}

    def forget(self, rng: str) -> None:
        with self.lock:
            self.data.pop(str(rng or "").strip(), None)
            self._save()

    def _save(self) -> None:
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f)
            os.replace(tmp, self.path)
        except OSError:
            pass


@routes.get("/api/scan/changes")
def _changes(h, app, q):
    rng = (q.get("range") or [""])[0] or (app.scanner.opts or {}).get("range", "")
    return h._json(app.scanlog.changes(rng))


@routes.post("/api/scan/changes/forget")
def _forget(h, app, body):
    app.scanlog.forget(str(body.get("range") or ""))
    return h._json({"ok": True})
