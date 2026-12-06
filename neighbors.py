"""Which switch port is this computer plugged into? (LLDP / CDP)

Managed switches announce themselves on every port about twice a minute: LLDP (the standard,
ethertype 0x88CC) and/or CDP (Cisco, to 01:00:0C:CC:CC:CC). The announcement names the switch, the
port, and usually the VLAN. Hearing it means listening to raw Ethernet frames, so this uses the
packet-capture engine: Npcap on Windows (the built-in capture only sees IP packets), root on Linux.

  parse_lldp / parse_cdp     one frame's payload -> dict
  frame_neighbor             a whole captured frame -> neighbour dict or None
  SwitchPortFinder           start a short filtered capture, read what arrives, stop and tidy up
"""
from __future__ import annotations

import os
import time

import pcaptool as pc
import routes

ETH_LLDP = 0x88CC
CDP_MAC = bytes.fromhex("01000ccccccc")
LISTEN_S = 70           # announcements come every 30 s (LLDP default) or 60 s (CDP default)

LLDP_CAPS = ["other", "repeater", "switch", "wireless access point", "router", "telephone", "cable modem", "station"]
CDP_CAPS = ["router", "bridge", "source-route bridge", "switch", "host", "IGMP", "repeater", "phone"]


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02X}" for x in b)


def _text(b: bytes) -> str:
    return b.decode("utf-8", "replace").strip("\0 \r\n")


def parse_lldp(p: bytes) -> dict | None:
    out: dict = {"protocol": "LLDP"}
    i = 0
    while i + 2 <= len(p):
        head = (p[i] << 8) | p[i + 1]
        t, ln = head >> 9, head & 0x1FF
        v = p[i + 2:i + 2 + ln]
        i += 2 + ln
        if t == 0:
            break
        if t == 1 and v:                                     # chassis id
            out["chassisId"] = _mac(v[1:]) if v[0] == 4 and len(v) == 7 else _text(v[1:])
        elif t == 2 and v:                                   # port id
            out["portId"] = _mac(v[1:]) if v[0] == 3 and len(v) == 7 else _text(v[1:])
        elif t == 4:
            out["portDescription"] = _text(v)
        elif t == 5:
            out["systemName"] = _text(v)
        elif t == 6:
            out["systemDescription"] = _text(v)
        elif t == 7 and len(v) >= 4:
            enabled = (v[2] << 8) | v[3]
            out["capabilities"] = [name for bit, name in enumerate(LLDP_CAPS) if enabled & (1 << bit)]
        elif t == 8 and len(v) >= 6 and v[1] == 1 and v[0] >= 5:   # management address, IPv4
            out["managementAddress"] = ".".join(str(x) for x in v[2:6])
        elif t == 127 and len(v) >= 4:
            oui, sub = v[:3], v[3]
            if oui == b"\x00\x80\xc2" and sub == 1 and len(v) >= 6:        # 802.1 port VLAN id
                out["vlan"] = (v[4] << 8) | v[5]
            elif oui == b"\x00\x80\xc2" and sub == 3 and len(v) >= 7:      # 802.1 VLAN name
                out.setdefault("vlanNames", {})[(v[4] << 8) | v[5]] = _text(v[7:7 + v[6]])
            elif oui == b"\x00\x12\x0f" and sub == 4 and len(v) >= 6:      # 802.3 maximum frame size
                out["maxFrame"] = (v[4] << 8) | v[5]
            elif oui == b"\x00\x12\xbb" and sub == 2 and len(v) >= 7:      # LLDP-MED network policy (voice VLAN)
                flags = int.from_bytes(v[5:8] if len(v) >= 8 else v[5:7] + b"\0", "big")
                vid = (flags >> 9) & 0xFFF
                if vid and v[4] in (1, 2):
                    out["voiceVlan"] = vid
    if "chassisId" not in out and "systemName" not in out:
        return None
    return out


def parse_cdp(p: bytes) -> dict | None:
    if len(p) < 4:
        return None
    out: dict = {"protocol": "CDP"}
    i = 4
    while i + 4 <= len(p):
        t, ln = (p[i] << 8) | p[i + 1], (p[i + 2] << 8) | p[i + 3]
        if ln < 4:
            break
        v = p[i + 4:i + ln]
        i += ln
        if t == 1:
            out["systemName"] = _text(v)
        elif t == 3:
            out["portId"] = _text(v)
        elif t == 4 and len(v) >= 4:
            caps = int.from_bytes(v[:4], "big")
            out["capabilities"] = [name for bit, name in enumerate(CDP_CAPS) if caps & (1 << bit)]
        elif t == 5:
            out["systemDescription"] = _text(v).split("\n")[0][:200]
        elif t == 6:
            out["platform"] = _text(v)
        elif t == 0x0A and len(v) >= 2:
            out["vlan"] = (v[0] << 8) | v[1]
        elif t == 0x0E and len(v) >= 3:                      # VoIP VLAN reply
            out["voiceVlan"] = (v[1] << 8) | v[2]
        elif t in (2, 0x16) and len(v) >= 13 and "managementAddress" not in out:
            # address list: count(4), then proto type(1) len(1) proto(len) addr len(2) addr
            j = 4
            if v[j] == 1 and v[j + 1] == 1 and v[j + 2] == 0xCC and v[j + 3:j + 5] == b"\x00\x04":
                out["managementAddress"] = ".".join(str(x) for x in v[j + 5:j + 9])
    if "systemName" not in out and "portId" not in out:
        return None
    return out


def frame_neighbor(data: bytes, linktype: int = pc.LINKTYPE_ETHERNET) -> dict | None:
    """A captured frame -> the neighbour it announces (None when it is not LLDP / CDP)."""
    dec = pc.link_decap(data, linktype)
    if dec is None:
        return None
    etype, off, smac, dmac, _vlans = dec
    nb = None
    if etype == ETH_LLDP:
        nb = parse_lldp(data[off:])
    elif dmac == CDP_MAC and data[off:off + 8] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
        nb = parse_cdp(data[off + 8:])
    if nb is not None and smac:
        nb["sourceMac"] = _mac(smac)
    return nb


def describe(nb: dict) -> str:
    port = nb.get("portDescription") or nb.get("portId") or "an unnamed port"
    if nb.get("portDescription") and nb.get("portId") and nb["portId"] not in nb["portDescription"] and ":" not in nb["portId"]:
        port = f"{nb['portId']} ({nb['portDescription']})"
    return (f"Port {port} on {nb.get('systemName') or nb.get('chassisId') or 'an unnamed switch'}" +
            (f", VLAN {nb['vlan']}" if nb.get("vlan") else ""))


def read_neighbors(path: str) -> list[dict]:
    """Every distinct neighbour announced in a capture file (which may still be growing)."""
    found: dict = {}
    if not os.path.isfile(path):
        return []
    try:
        for _ts, data, lt, _orig in pc.PcapReader(path).iter_packets():
            nb = frame_neighbor(data, lt if lt is not None else pc.LINKTYPE_ETHERNET)
            if nb:
                key = (nb["protocol"], nb.get("chassisId") or nb.get("systemName"), nb.get("portId"))
                found[key] = nb
    except (OSError, ValueError):
        pass
    out = list(found.values())
    for nb in out:
        nb["summary"] = describe(nb)
    # the same switch port announced by both protocols: LLDP first (it carries more)
    return sorted(out, key=lambda n: n["protocol"] != "LLDP")


class SwitchPortFinder:
    """Drives one short capture; the UI polls state()."""

    def __init__(self, app):
        self.app = app
        self.cid: str | None = None
        self.started = 0.0
        self.first_seen: float | None = None
        self.result: dict | None = None
        self.message = ""

    def interfaces(self) -> list[dict]:
        return [i for i in self.app.capture.interfaces() if not i.get("loopback")]

    def start(self, iface_id: str = "") -> dict:
        cap = self.app.capture
        if cap.running():
            raise RuntimeError("A packet capture is running. Stop it first (Packet capture tab); the two cannot run together.")
        ifaces = self.interfaces()
        iface = next((i for i in ifaces if i["id"] == iface_id), None) or next((i for i in ifaces if i.get("primary")), None) \
            or (ifaces[0] if ifaces else None)
        if iface is None:
            raise RuntimeError("No network connection was found to listen on.")
        if iface["engine"] == "rawsock":
            raise RuntimeError("Hearing a switch's announcements needs Npcap, a free capture driver "
                               "(npcap.com; it also comes with Wireshark). Windows' built-in capture only sees "
                               "internet (IP) traffic, not these. Install Npcap, restart LinkTest and try again.")
        saved = self.app.settings.get("captureOpts")
        res = cap.start({"iface": iface["id"], "filter": {"proto": "lldp"}, "duration": LISTEN_S, "maxMB": 5,
                         "name": "Switch port check"})
        if saved is not None:
            self.app.settings["captureOpts"] = saved          # do not change what the Capture tab remembers
        else:
            self.app.settings.pop("captureOpts", None)
        self.cid, self.started, self.first_seen, self.result = res["id"], time.time(), None, None
        self.message = res.get("message") or ""
        self.iface = iface["label"]
        return self.state()

    def stop(self) -> None:
        if self.cid and self.app.capture.running():
            self.app.capture.stop()

    def state(self) -> dict:
        cap = self.app.capture
        if not self.cid:
            return {"running": False, "result": self.result}
        try:
            path = cap.path_for(self.cid)
        except ValueError:
            self.cid = None
            return {"running": False, "result": self.result}
        cur = cap.current or {}
        mine = cur.get("id") == self.cid
        running = mine and cap.running()
        neighbors = read_neighbors(path)
        if neighbors and self.first_seen is None:
            self.first_seen = time.time()
        if running and self.first_seen and time.time() - self.first_seen > 2.5:
            cap.stop()                                        # heard it: no need to wait out the minute
        if not running:
            err = cur.get("error") if mine else None
            self.result = {"neighbors": neighbors, "iface": getattr(self, "iface", ""), "listened": round(time.time() - self.started),
                           "error": err, "ts": time.time()}
            if not neighbors and not err:
                self.result["text"] = ("No switch announced itself in over a minute. The switch is unmanaged or has LLDP / CDP "
                                       "turned off, or this computer is on Wi-Fi or behind a phone, dock or small switch that "
                                       "does not pass the announcements on.")
            try:
                cap.delete(self.cid)                          # a scratch capture: keep the list clean
            except (RuntimeError, ValueError):
                pass
            self.cid = None
            return {"running": False, "result": self.result}
        return {"running": True, "elapsed": round(time.time() - self.started), "listenFor": LISTEN_S, "neighbors": neighbors,
                "message": self.message, "helperState": cur.get("helperState"), "iface": getattr(self, "iface", "")}


@routes.get("/api/tool/switchport")
def _state(h, app, q):
    st = app.switchport.state()
    if q.get("ifaces"):
        st["interfaces"] = [{"id": i["id"], "label": i["label"], "engine": i["engine"], "primary": i.get("primary")}
                            for i in app.switchport.interfaces()]
    return h._json(st)


@routes.post("/api/tool/switchport/start")
def _start(h, app, body):
    return h._json(app.switchport.start(str(body.get("iface") or "")))


@routes.post("/api/tool/switchport/stop")
def _stop(h, app, body):
    app.switchport.stop()
    return h._json({"ok": True})
