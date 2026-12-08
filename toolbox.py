"""Small network tools behind the Toolbox and Internet tabs.

  port_check    is a TCP / UDP port open on a host?
  cert_check    the certificate an HTTPS (TLS) server presents, and whether it is trusted
  subnet_calc   network, range and mask for an address / prefix
  conn_info     this computer's connection: adapter, gateway, DNS, DHCP lease, public address, NAT

Everything is standard library and needs no admin rights. Routes are registered at the bottom.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
import sys
import threading
import time

import nettools as nt
import routes

IS_WIN = sys.platform == "win32"
CGNAT = ipaddress.ip_network("100.64.0.0/10")

# What to say to a UDP service so that it answers (an empty datagram is usually ignored).
UDP_PROBES = {
    53: bytes.fromhex("12340100000100000000000007657861 6d706c6503636f6d0000010001".replace(" ", "")),   # DNS: A example.com
    123: b"\x1b" + b"\0" * 47,                                                                        # NTP client request
    161: bytes.fromhex("302902010104067075626c6963a01c02047a69a1b3020100020100300e300c06082b060102010101000500"),  # SNMP get sysDescr
    1900: b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",
    5353: bytes.fromhex("000000000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c0001"),
}


# ----------------------------------------------------------------------------
# Port checker
# ----------------------------------------------------------------------------
def parse_ports(text) -> list[int]:
    ports: list[int] = []
    for part in str(text or "").replace(";", ",").replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        lo, _, hi = part.partition("-")
        try:
            a, b = int(lo), int(hi or lo)
        except ValueError:
            raise ValueError(f"'{part}' is not a port number.") from None
        if not (1 <= a <= 65535 and 1 <= b <= 65535) or b < a:
            raise ValueError("Ports are numbers from 1 to 65535.")
        ports.extend(range(a, b + 1))
        if len(ports) > 100:
            raise ValueError("Check at most 100 ports at a time (the Scan tab handles whole networks).")
    if not ports:
        raise ValueError("Type a port number, for example 443.")
    return list(dict.fromkeys(ports))


def _udp_check(ip: str, port: int, timeout: float) -> tuple[str, str]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout / 2)
        s.connect((ip, port))            # connected: an ICMP "port unreachable" comes back as an error
        probe = UDP_PROBES.get(port, b"\r\n")
        for _ in range(2):
            try:
                s.send(probe)
                data = s.recv(2048)
                return "open", f"answered ({len(data)} bytes)"
            except (ConnectionRefusedError, ConnectionResetError):
                return "closed", "the host says nothing is listening on this port"
            except socket.timeout:
                continue
            except OSError as e:
                return "error", str(e)
        return "unknown", ("no answer: either open but silent, or a firewall is dropping it "
                           "(UDP cannot tell these apart)")
    finally:
        s.close()


def port_check(host: str, ports_text, proto: str = "tcp", timeout_ms: int = 3000) -> dict:
    host = str(host or "").strip()
    if not host:
        raise ValueError("Type an address or a name.")
    host = host.split("://", 1)[-1].split("/", 1)[0]
    if host.count(":") == 1 and not ports_text:          # host:port typed in one box
        host, ports_text = host.split(":")
    ports = parse_ports(ports_text)
    proto = str(proto).lower()
    proto = proto if proto in ("udp", "both") else "tcp"
    try:
        ip = nt.resolve4(host)
    except Exception:
        raise ValueError(f"The name {host} could not be looked up.") from None
    tcp_rows: dict[int, dict] = {}
    udp_rows: dict[int, dict] = {}
    if proto in ("tcp", "both"):
        states = nt.tcp_probe(ip, ports, timeout_ms)
        for p in ports:
            st = states.get(p, "timeout")
            tcp_rows[p] = {"port": p, "proto": "tcp", "state": {"open": "open", "refused": "closed", "timeout": "filtered"}.get(st, "error"),
                           "detail": {"open": "something is listening and accepted the connection",
                                      "refused": "the host answered, but nothing is listening on this port",
                                      "timeout": "no answer: a firewall is dropping it, or the host is off or unreachable"}.get(st, "could not test"),
                           "service": nt.PORT_NAMES.get(p)}
    if proto in ("udp", "both"):
        import concurrent.futures
        # side by side, not one after another: a silent UDP port takes the whole timeout to give up
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(ports))) as pool:
            for p, (st, detail) in zip(ports, pool.map(lambda q: _udp_check(ip, q, timeout_ms / 1000), ports)):
                udp_rows[p] = {"port": p, "proto": "udp", "state": st, "detail": detail, "service": nt.PORT_NAMES.get(p)}
    rows = [r for p in ports for r in (tcp_rows.get(p), udp_rows.get(p)) if r]     # both: TCP then UDP for each port
    return {"host": host, "ip": ip, "proto": proto, "rows": rows}


# ----------------------------------------------------------------------------
# Certificate checker
# ----------------------------------------------------------------------------
def _why_untrusted(msg: str) -> str:
    m = msg.lower()
    if "expired" in m:
        return "The certificate has expired."
    if "not yet valid" in m:
        return "The certificate is not valid yet (check this computer's clock too)."
    if "self-signed" in m or "self signed" in m:
        return "The certificate is self-signed: no recognised authority vouches for it."
    if "hostname mismatch" in m or "doesn't match" in m or "ip address mismatch" in m:
        return "The certificate was issued for a different name than the one you typed."
    if "unable to get local issuer" in m or "unable to get issuer" in m:
        return ("This computer does not recognise who issued the certificate: a private / company authority, "
                "or the server is not sending its intermediate certificate.")
    return "This computer does not trust the certificate: " + msg


def cert_days_left(host: str, port: int = 443, timeout: float = 6) -> int | None:
    """Days until the server's certificate expires (None when it cannot be read)."""
    try:
        return cert_check(f"{host}:{port}", timeout)["daysLeft"]
    except Exception:
        return None


def cert_check(target: str, timeout: float = 8) -> dict:
    import pcapproto
    t = str(target or "").strip()
    if not t:
        raise ValueError("Type a site, for example example.com.")
    t = t.split("://", 1)[-1].split("/", 1)[0]
    host, _, port_s = t.partition(":")
    try:
        port = int(port_s) if port_s else 443
    except ValueError:
        raise ValueError("The port after the colon must be a number.") from None
    try:
        ip = nt.resolve4(host)
    except Exception:
        raise ValueError(f"The name {host} could not be looked up.") from None

    def handshake(ctx):
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                return s.getpeercert(True), s.version(), (s.cipher() or ("",))[0]

    loose = ssl.create_default_context()
    loose.check_hostname = False
    loose.verify_mode = ssl.CERT_NONE
    try:
        der, version, cipher = handshake(loose)
    except ssl.SSLError as e:
        raise RuntimeError(f"{host}:{port} did not complete a secure (TLS) connection: {e.reason or e}.") from e
    except (OSError, socket.timeout) as e:
        raise RuntimeError(f"Could not connect to {host}:{port} ({e.strerror or e}).") from e
    trusted, problem = True, ""
    try:
        handshake(ssl.create_default_context())
    except ssl.SSLCertVerificationError as e:
        trusted, problem = False, _why_untrusted(e.verify_message or str(e))
    except (ssl.SSLError, OSError) as e:
        trusted, problem = False, f"The trust check could not be completed ({e})."
    c = pcapproto.parse_x509(der) or {}
    na, nb = c.get("certificate.not_valid_after"), c.get("certificate.not_valid_before")
    days = int((na - time.time()) // 86400) if isinstance(na, (int, float)) else None
    if days is not None and days < 0:
        level, verdict = "bad", f"Expired {-days} day{'s' if days != -1 else ''} ago."
    elif not trusted:
        level, verdict = "bad", problem
    elif days is not None and days <= 14:
        level, verdict = "warn", f"Trusted, but it expires in {days} day{'s' if days != 1 else ''}. Renew it now."
    elif days is not None and days <= 30:
        level, verdict = "warn", f"Trusted; expires in {days} days."
    else:
        level, verdict = "good", "Trusted" + (f"; expires in {days} days." if days is not None else ".")
    old_tls = version in ("TLSv1", "TLSv1.1", "SSLv3")
    return {"host": host, "port": port, "ip": ip, "trusted": trusted, "problem": problem, "level": level,
            "verdict": verdict, "daysLeft": days, "notBefore": nb, "notAfter": na,
            "subject": pcapproto.cert_cn(c.get("certificate.subject") or "") or c.get("certificate.subject"),
            "subjectFull": c.get("certificate.subject"), "issuer": pcapproto.cert_cn(c.get("certificate.issuer") or "") or c.get("certificate.issuer"),
            "issuerFull": c.get("certificate.issuer"), "names": (c.get("san.dns") or []) + (c.get("san.ip") or []),
            "key": " ".join(str(x) for x in (c.get("certificate.key_type"), c.get("certificate.key_length")) if x),
            "sigAlg": c.get("certificate.sig_alg"), "serial": c.get("certificate.serial"),
            "fingerprint": c.get("fingerprint"), "tls": version, "cipher": cipher,
            "tlsNote": "This server still accepts an old, weak TLS version." if old_tls else ""}


# ----------------------------------------------------------------------------
# Subnet calculator
# ----------------------------------------------------------------------------
def subnet_calc(text: str, other: str = "") -> dict:
    t = " ".join(str(text or "").replace(",", " ").split())
    if not t:
        raise ValueError("Type an address and its size, for example 192.168.1.37/24.")
    if " " in t:                         # "10.0.0.5 255.255.252.0"
        a, m = t.split(" ", 1)
        t = f"{a}/{m.replace(' ', '')}"
    if "/" not in t:
        raise ValueError("Add the network size: a prefix such as /24, or a mask such as 255.255.255.0.")
    try:
        iface = ipaddress.ip_interface(t)
    except ValueError:
        raise ValueError("That is not an address with a valid prefix or mask.") from None
    net = iface.network
    v4 = net.version == 4
    n = net.num_addresses
    if v4 and net.prefixlen <= 30:
        first, last, usable = net.network_address + 1, net.broadcast_address - 1, n - 2
    else:                                # /31, /32 and IPv6: every address is usable
        first, last, usable = net.network_address, net.broadcast_address, n
    ip = iface.ip
    kind = ("private (local networks only)" if ip.is_private and not ip.is_loopback and not ip.is_link_local
            else "loopback (this computer itself)" if ip.is_loopback
            else "link-local (self-assigned: no DHCP server answered)" if ip.is_link_local
            else "shared carrier address (CGNAT)" if v4 and ip in CGNAT
            else "multicast" if ip.is_multicast else "public (internet)")
    out = {"address": str(ip), "network": str(net), "prefix": net.prefixlen, "mask": str(net.netmask),
           "wildcard": str(net.hostmask) if v4 else None, "first": str(first), "last": str(last),
           "broadcast": str(net.broadcast_address) if v4 and net.prefixlen <= 30 else None,
           "addresses": n, "usable": usable, "kind": kind, "version": net.version,
           "role": ("the network address itself" if v4 and net.prefixlen <= 30 and ip == net.network_address
                    else "the broadcast address" if v4 and net.prefixlen <= 30 and ip == net.broadcast_address
                    else "a usable address")}
    if net.prefixlen < net.max_prefixlen and n <= 2 ** 40:
        halves = list(net.subnets(prefixlen_diff=1))
        out["halves"] = [str(h) for h in halves]
    o = str(other or "").strip().split("/")[0]
    if o:
        try:
            oip = ipaddress.ip_address(o)
        except ValueError:
            raise ValueError("The second address is not a valid IP address.") from None
        same = oip.version == net.version and oip in net
        out["other"] = {"address": str(oip), "same": same,
                        "text": (f"{oip} is in the same network: the two reach each other directly."
                                 if same else f"{oip} is in a different network: traffic between them goes through a router.")}
    return out


# ----------------------------------------------------------------------------
# This connection
# ----------------------------------------------------------------------------
def _win_dhcp() -> dict:
    """{adapter ip: {dhcp, server, obtained, expires}} from GetAdaptersInfo (IPv4)."""
    import ctypes

    class IpAddrString(ctypes.Structure):
        pass
    IpAddrString._fields_ = [("Next", ctypes.POINTER(IpAddrString)), ("IpAddress", ctypes.c_char * 16),
                             ("IpMask", ctypes.c_char * 16), ("Context", ctypes.c_ulong)]

    class AdapterInfo(ctypes.Structure):
        pass
    AdapterInfo._fields_ = [
        ("Next", ctypes.POINTER(AdapterInfo)), ("ComboIndex", ctypes.c_ulong), ("AdapterName", ctypes.c_char * 260),
        ("Description", ctypes.c_char * 132), ("AddressLength", ctypes.c_uint), ("Address", ctypes.c_ubyte * 8),
        ("Index", ctypes.c_ulong), ("Type", ctypes.c_uint), ("DhcpEnabled", ctypes.c_uint),
        ("CurrentIpAddress", ctypes.c_void_p), ("IpAddressList", IpAddrString), ("GatewayList", IpAddrString),
        ("DhcpServer", IpAddrString), ("HaveWins", ctypes.c_int), ("PrimaryWinsServer", IpAddrString),
        ("SecondaryWinsServer", IpAddrString), ("LeaseObtained", ctypes.c_longlong), ("LeaseExpires", ctypes.c_longlong)]

    size = ctypes.c_ulong(0)
    iphlp = ctypes.windll.iphlpapi
    iphlp.GetAdaptersInfo(None, ctypes.byref(size))
    if not size.value:
        return {}
    buf = ctypes.create_string_buffer(size.value)
    if iphlp.GetAdaptersInfo(buf, ctypes.byref(size)) != 0:
        return {}
    out = {}
    a = ctypes.cast(buf, ctypes.POINTER(AdapterInfo))
    while a:
        info = a.contents
        ip = info.IpAddressList.IpAddress.decode("ascii", "replace")
        if ip and ip != "0.0.0.0":
            out[ip] = {"dhcp": bool(info.DhcpEnabled), "server": info.DhcpServer.IpAddress.decode("ascii", "replace") or None,
                       "obtained": info.LeaseObtained or None, "expires": info.LeaseExpires or None,
                       "adapter": info.Description.decode("mbcs", "replace")}
        a = info.Next
    return out


def nat_check(pinger, public_ip: str | None, local_ip: str | None) -> dict:
    """Look at the first hops towards the internet for signs of a second router or carrier NAT."""
    hops = []
    for ttl in range(1, 5):
        try:
            r = pinger.ping("1.1.1.1", 1200, ttl)
        except Exception:
            break
        if r.status == "ok":
            hops.append("1.1.1.1")
            break
        hops.append(r.responder if r.status in ("ttl_expired", "unreachable") else None)
    seen = [h for h in hops if h]
    private = []
    cgnat = False
    for h in seen:
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            continue
        if ip in CGNAT:
            cgnat = True
        elif ip.is_private:
            private.append(h)
    if public_ip and local_ip and public_ip == local_ip:
        level, text = "info", "This computer has the public address itself: it is connected straight to the internet, with no router in between."
    elif cgnat or (public_ip and ipaddress.ip_address(public_ip) in CGNAT):
        level, text = "warn", ("Your provider shares one public address between customers (carrier-grade NAT). "
                               "Hosting a service or forwarding a port from outside will not work without the provider's help.")
    elif len(private) >= 2 and not (private[1].startswith("10.") and not private[0].startswith("10.")):
        level, text = "warn", (f"There may be two routers in a row (double NAT): the first two hops, {private[0]} and {private[1]}, "
                               "are both private addresses. Port forwarding and some games / VPNs can have trouble; "
                               "putting the second router in bridge or access-point mode fixes it.")
    elif not seen:
        level, text = "info", "The routers on the way did not answer, so the NAT check could not be made."
    else:
        level, text = "good", "One router between this computer and the internet (ordinary NAT)."
    return {"hops": hops, "level": level, "text": text}


def conn_info(app, with_public: bool = True) -> dict:
    ifaces = app.netinfo.interfaces()
    primary = next((i for i in ifaces if i.get("primary")), ifaces[0] if ifaces else {})
    out = {"hostname": socket.gethostname(), "interface": primary, "interfaces": ifaces,
           "dnsServers": app.netinfo.dns_servers(), "dhcp": None, "public": None, "nat": None}
    if IS_WIN:
        try:
            out["dhcp"] = _win_dhcp().get(primary.get("ip") or "")
        except Exception:
            out["dhcp"] = None
    if with_public:
        import inettools
        try:
            tr = inettools.public_trace()
            pub = {"ip": tr["ip"], "country": tr["loc"]}
            try:
                w = inettools.whois(tr["ip"], timeout=8)
                pub.update(provider=w.get("owner"), network=w.get("name"), range=w.get("range"))
            except Exception:
                pass
            out["public"] = pub
        except Exception as e:
            out["public"] = {"error": f"The public address could not be read: {inettools._net_error(e)}."}
        try:
            out["nat"] = nat_check(app.pinger, (out["public"] or {}).get("ip"), primary.get("ip"))
        except Exception:
            out["nat"] = None
    return out


# ----------------------------------------------------------------------------
# MTU / largest packet test
# ----------------------------------------------------------------------------
MTU_KNOWN = {1500: "the standard for Ethernet and most internet connections",
             1492: "typical of PPPoE (many DSL and some fibre connections)",
             1480: "typical of a tunnel (6in4, IP-in-IP)", 1476: "typical of a GRE tunnel",
             1472: "typical of some tunnels", 1460: "typical of some cloud networks",
             1450: "typical of VXLAN / container networks", 1420: "typical of WireGuard",
             1400: "typical of a VPN", 1380: "typical of some VPNs", 1280: "the IPv6 minimum; a tunnel or VPN is squeezing the path",
             9000: "jumbo frames, used on some storage and server networks"}


def mtu_test(pinger, host: str, progress=None) -> dict:
    """Largest packet that reaches `host` without being split (path MTU), by pinging with
    "don't fragment" set and searching for the biggest size that still gets an answer."""
    if pinger is None:
        raise RuntimeError("Ping is not available on this computer, so the packet size cannot be tested.")
    host = str(host or "").strip()
    if not host:
        raise ValueError("Type an address or a name to test towards, for example the far end of your VPN.")
    try:
        ip = nt.resolve4(host)
    except ValueError as e:
        raise ValueError(str(e)) from None
    base = pinger.ping(ip, 1500, 64, 32)
    if base.status == "no_backend":
        raise RuntimeError("Ping is not permitted for this user on this computer.")
    if base.status != "ok":
        raise RuntimeError(f"{host} does not answer pings at all, so there is nothing to measure against. "
                           "Pick a device on the far side that answers (a server or the router there).")
    probes = []

    def fits(payload: int) -> tuple[bool, str, str | None]:
        """(fits, why, who said no). Two tries, because a lost packet looks like 'too big'."""
        last = None
        for _ in range(2):
            r = pinger.ping(ip, 1200, 64, payload, df=True)
            last = r
            if r.status == "ok":
                break
            if r.status == "too_big":
                break
        ok = last.status == "ok"
        probes.append({"mtu": payload + 28, "ok": ok, "status": last.status})
        if progress:
            progress(len(probes))
        return ok, last.status, last.responder

    ok, status, who0 = fits(1472)
    silent = status == "timeout"   # big packets vanish without a "too big" message (a black hole)
    reporter = who0 if status == "too_big" else None
    if ok:
        best, hi = 1472, None
        ok2, st2, _w = fits(1473)
        if ok2:                               # more than 1500 fits: look for jumbo frames
            lo, hi = 1473, 8973
            okj, _s, _w = fits(8972)
            if okj:
                best = 8972
            else:
                while hi - lo > 1:
                    mid = (lo + hi) // 2
                    if fits(mid)[0]:
                        lo = mid
                    else:
                        hi = mid
                best = lo
    else:
        if status == "error":
            raise RuntimeError("This computer could not send large test pings, so the packet size cannot be measured here.")
        lo, hi = 548, 1472                    # 576-byte packets must always pass
        if not fits(lo)[0]:
            raise RuntimeError(f"{host} answers small pings but not 576-byte ones with \"don't fragment\" set; "
                               "something on the way drops them, so the size cannot be measured.")
        while hi - lo > 1:
            mid = (lo + hi) // 2
            okm, stm, who = fits(mid)
            if okm:
                lo = mid
            else:
                hi = mid
                if stm == "too_big":
                    reporter = who or reporter
                elif stm == "timeout":
                    silent = True
        best = lo
    mtu = best + 28
    known = MTU_KNOWN.get(mtu)
    if mtu >= 1500:
        level = "good"
        text = (f"Packets of up to {mtu} bytes reach {host} in one piece" + (f": {known}." if known else ".") +
                (" Nothing on the way is shrinking them." if mtu == 1500 else ""))
    else:
        level = "warn"
        text = (f"The largest packet that reaches {host} in one piece is {mtu} bytes, less than the usual 1500" +
                (f" ({known})." if known else ". Something on the way (a VPN, tunnel or PPPoE link) takes up the difference."))
        if silent and not reporter:
            text += (" Bigger packets simply disappear instead of being reported back (a \"black hole\"): connections "
                     "can stall on large transfers or pages that half load. Lowering the MTU on the VPN / adapter to "
                     f"{mtu} (or the TCP MSS to {mtu - 40}) fixes that.")
        elif reporter:
            text += f" The router at {reporter} reports it, so most programs adapt by themselves."
    return {"host": host, "ip": ip, "mtu": mtu, "payload": best, "mss": mtu - 40, "known": known, "level": level,
            "text": text, "blackHole": bool(silent and not reporter), "reporter": reporter, "probes": probes}


# ----------------------------------------------------------------------------
# Link quality (calls / video): loss, delay, jitter over a stream of pings
# ----------------------------------------------------------------------------
def quality_score(avg: float, jitter: float, loss_pct: float) -> tuple[float, float]:
    """(R-factor, MOS) from a simplified ITU E-model, as used to rate voice calls."""
    eff = avg + 2 * jitter + 10
    r = 93.2 - (eff / 40 if eff < 160 else (eff - 120) / 10) - 2.5 * loss_pct
    r = max(0.0, min(100.0, r))
    mos = 1 + 0.035 * r + 7e-6 * r * (r - 60) * (100 - r)
    return round(r, 1), round(max(1.0, min(4.5, mos)), 2)


class LinkQuality:
    """One test at a time: `rate` pings a second for `seconds`, like a voice call's packet stream."""

    def __init__(self, pinger):
        self.pinger = pinger
        self.lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.cancel = threading.Event()
        self.live: dict = {"phase": "idle"}
        self.last: dict | None = None

    def running(self) -> bool:
        return bool(self.thread and self.thread.is_alive())

    def state(self) -> dict:
        return {"running": self.running(), "live": dict(self.live), "last": self.last}

    def start(self, host: str, seconds: float = 15, rate: int = 20) -> None:
        if self.running():
            raise RuntimeError("A test is already running.")
        if self.pinger is None:
            raise RuntimeError("Ping is not available on this computer.")
        host = str(host or "").strip()
        if not host:
            raise ValueError("Type an address or a name to test towards.")
        ip = nt.resolve4(host)
        seconds = max(5.0, min(float(seconds or 15), 120.0))
        rate = max(5, min(int(rate or 20), 50))
        if getattr(self.pinger, "name", "") == "ping-cli":
            rate = min(rate, 10)                 # one process per ping: keep it gentle
        self.cancel.clear()
        self.live = {"phase": "running", "host": host, "sent": 0, "received": 0, "progress": 0}
        self.thread = threading.Thread(target=self._run, args=(host, ip, seconds, rate), name="link-quality", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.cancel.set()

    def _run(self, host: str, ip: str, seconds: float, rate: int) -> None:
        import concurrent.futures
        total = int(seconds * rate)
        results: list = [None] * total            # (sent at, rtt or None)
        timeout_ms = 1000

        def one(n: int):
            t = time.perf_counter()
            try:
                r = self.pinger.ping(ip, timeout_ms, 64, 160)      # 160 bytes: about one voice packet
                results[n] = (t, r.rtt_ms if r.status == "ok" else None)
            except Exception:
                results[n] = (t, None)

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(64, rate * 2)) as pool:
            for n in range(total):
                if self.cancel.is_set():
                    total = n
                    break
                due = t0 + n / rate
                delay = due - time.perf_counter()
                if delay > 0:
                    time.sleep(delay)
                pool.submit(one, n)
                if n % max(1, rate // 4) == 0:
                    done = [r for r in results[:n] if r is not None]
                    got = [r[1] for r in done if r[1] is not None]
                    self.live = {"phase": "running", "host": host, "sent": n + 1, "received": len(got),
                                 "progress": round((n + 1) / max(1, int(seconds * rate)), 3),
                                 "avg": round(sum(got[-rate:]) / len(got[-rate:]), 1) if got else None,
                                 "recent": [round(x, 1) if x is not None else None for _t, x in done[-120:]]}
        done = [r for r in results[:total] if r is not None]
        self.last = self._summarise(host, ip, done, rate, self.cancel.is_set())
        self.live = {"phase": "idle"}

    @staticmethod
    def _summarise(host: str, ip: str, done: list, rate: int, cancelled: bool) -> dict:
        import statistics
        sent = len(done)
        rtts = [r for _t, r in done if r is not None]
        out = {"host": host, "ip": ip, "ts": time.time(), "sent": sent, "received": len(rtts), "rate": rate,
               "cancelled": cancelled, "series": [round(r, 1) if r is not None else None for _t, r in done][-1500:]}
        if sent == 0:
            out.update(level="bad", text="No pings were sent.")
            return out
        loss = 100.0 * (sent - len(rtts)) / sent
        out["lossPct"] = round(loss, 2)
        run = worst = 0
        for _t, r in done:                        # longest run of pings lost in a row
            run = run + 1 if r is None else 0
            worst = max(worst, run)
        out["worstGapMs"] = round(worst * 1000 / rate)
        if not rtts:
            out.update(level="bad", text=f"{host} did not answer any of the {sent} pings.")
            return out
        srt = sorted(rtts)
        jitter = statistics.mean(abs(a - b) for a, b in zip(rtts, rtts[1:])) if len(rtts) > 1 else 0.0
        arrivals = [(t + r / 1000) for t, r in done if r is not None]
        late = sum(1 for a, b in zip(arrivals, arrivals[1:]) if b < a)       # answered out of order
        out.update(avg=round(statistics.mean(rtts), 1), min=round(srt[0], 1), max=round(srt[-1], 1),
                   p95=round(srt[int(0.95 * (len(srt) - 1))], 1), jitter=round(jitter, 1), outOfOrder=late)
        r, mos = quality_score(out["avg"], out["jitter"], loss)
        out.update(r=r, mos=mos)
        if mos >= 4.0 and loss < 1:
            level, text = "good", "Excellent for voice and video calls."
        elif mos >= 3.6:
            level, text = "good", "Good for calls; most people will not notice any problem."
        elif mos >= 3.1:
            level, text = "warn", "Usable for calls, but expect occasional choppy audio or frozen video."
        else:
            level, text = "bad", "Poor for calls: audio will break up and video will freeze."
        if level == "good" and (loss >= 2 or jitter >= 30):     # the score is kinder than people's ears
            level, text = "warn", "Usable for calls, but expect occasional choppy audio or frozen video."
        why = []
        if loss >= 1:
            why.append(f"{loss:.1f}% of packets were lost" + (f", up to {out['worstGapMs']} ms in a row" if worst > 1 else ""))
        if out["jitter"] >= 20:
            why.append(f"the delay varies a lot (jitter {out['jitter']} ms)")
        if out["avg"] >= 150:
            why.append(f"the delay is long ({out['avg']} ms), so people talk over each other")
        if late:
            why.append(f"{late} answers arrived out of order")
        out.update(level=level, text=text + (" " + "; ".join(why).capitalize() + "." if why else ""))
        return out


# ----------------------------------------------------------------------------
# SNMP device viewer (switch / router interfaces)
# ----------------------------------------------------------------------------
_SNMP_PREV: dict = {}       # (host, community) -> (time, {ifIndex: (in octets, out octets)}) for rates between refreshes
_IF = "1.3.6.1.2.1.2.2.1."
_IFX = "1.3.6.1.2.1.31.1.1.1."


def _snmp_int(v) -> int | None:
    return int.from_bytes(v, "big") if isinstance(v, (bytes, bytearray)) and v else (0 if v == b"" else None)


def _snmp_text(v) -> str:
    return v.decode("utf-8", "replace").strip("\0 ").strip() if isinstance(v, (bytes, bytearray)) else ""


def snmp_device(host: str, community: str = "public", timeout: float = 1.5) -> dict:
    host = str(host or "").strip()
    if not host:
        raise ValueError("Type the address of a switch, router or other SNMP device.")
    community = str(community or "public")
    try:
        ip = nt.resolve4(host)
    except ValueError as e:
        raise ValueError(str(e)) from None
    c = nt.SnmpClient(ip, community, timeout)
    name = c.get("1.3.6.1.2.1.1.5.0")
    descr = c.get("1.3.6.1.2.1.1.1.0")
    if name is None and descr is None:
        raise RuntimeError(f"{host} did not answer SNMP with the community \"{community}\". Check that SNMP (v2c) is "
                           "switched on in the device, that the community is right, and that it allows this computer.")
    up = _snmp_int(c.get("1.3.6.1.2.1.1.3.0"))
    cols: dict[str, dict[int, bytes]] = {}

    def col(key: str, oid: str):
        d = {}
        for o, v in c.walk(oid, limit=4000):
            try:
                d[int(o.rsplit(".", 1)[1])] = v
            except ValueError:
                pass
        cols[key] = d

    for key, oid in (("descr", _IF + "2"), ("type", _IF + "3"), ("speed", _IF + "5"), ("mac", _IF + "6"), ("admin", _IF + "7"),
                     ("oper", _IF + "8"), ("in", _IF + "10"), ("inDisc", _IF + "13"), ("inErr", _IF + "14"),
                     ("out", _IF + "16"), ("outDisc", _IF + "19"), ("outErr", _IF + "20"),
                     ("name", _IFX + "1"), ("hcIn", _IFX + "6"), ("hcOut", _IFX + "10"), ("hiSpeed", _IFX + "15"),
                     ("alias", _IFX + "18")):
        col(key, oid)
    now = time.time()
    prev_t, prev = _SNMP_PREV.get((ip, community), (None, {}))
    counters = {}
    rows = []
    for idx in sorted(cols["descr"] or cols["name"]):
        g = lambda k: cols[k].get(idx)
        hc = g("hcIn") is not None
        cin, cout = _snmp_int(g("hcIn") if hc else g("in")), _snmp_int(g("hcOut") if hc else g("out"))
        counters[idx] = (cin, cout)
        speed = (_snmp_int(g("hiSpeed")) or 0) * 1_000_000 or (_snmp_int(g("speed")) or 0)
        rate_in = rate_out = None
        if prev_t and idx in prev and now - prev_t >= 1 and cin is not None and prev[idx][0] is not None:
            wrap = 2 ** 64 if hc else 2 ** 32
            rate_in = ((cin - prev[idx][0]) % wrap) * 8 / (now - prev_t)
            rate_out = ((cout - prev[idx][1]) % wrap) * 8 / (now - prev_t)
        mac = g("mac")
        rows.append({"index": idx, "name": _snmp_text(g("name")) or _snmp_text(g("descr")), "descr": _snmp_text(g("descr")),
                     "alias": _snmp_text(g("alias")), "type": _snmp_int(g("type")),
                     "up": _snmp_int(g("oper")) == 1, "enabled": _snmp_int(g("admin")) == 1, "speed": speed or None,
                     "mac": ":".join(f"{b:02X}" for b in mac) if mac and len(mac) == 6 and any(mac) else None,
                     "inBytes": cin, "outBytes": cout, "inBps": rate_in, "outBps": rate_out,
                     "errors": (_snmp_int(g("inErr")) or 0) + (_snmp_int(g("outErr")) or 0),
                     "discards": (_snmp_int(g("inDisc")) or 0) + (_snmp_int(g("outDisc")) or 0)})
    _SNMP_PREV[(ip, community)] = (now, counters)
    if len(_SNMP_PREV) > 20:
        _SNMP_PREV.pop(next(iter(_SNMP_PREV)))
    return {"host": host, "ip": ip, "name": _snmp_text(name), "descr": _snmp_text(descr),
            "location": _snmp_text(c.get("1.3.6.1.2.1.1.6.0")), "contact": _snmp_text(c.get("1.3.6.1.2.1.1.4.0")),
            "uptimeS": up / 100 if up is not None else None, "interfaces": rows, "ratesSince": now - prev_t if prev_t else None,
            "up": sum(1 for r in rows if r["up"]), "total": len(rows)}


# ----------------------------------------------------------------------------
# Wake-on-LAN
# ----------------------------------------------------------------------------
def parse_mac(text: str) -> bytes:
    hexs = "".join(c for c in str(text or "") if c in "0123456789abcdefABCDEF")
    if len(hexs) != 12 or any(c not in "0123456789abcdefABCDEF:-. " for c in str(text).strip()):
        raise ValueError("A hardware (MAC) address looks like 00:1A:2B:3C:4D:5E.")
    return bytes.fromhex(hexs)


def wake(mac_text: str, netinfo=None, target: str | None = None) -> dict:
    """Send the Wake-on-LAN "magic packet" (6 x FF, then the MAC 16 times) as a broadcast on every
    network this computer is on, to UDP ports 9 and 7. `target` sends to one address instead
    (a directed broadcast such as 192.168.5.255, for a network behind a router that allows it)."""
    mac = parse_mac(mac_text)
    packet = b"\xff" * 6 + mac * 16
    dests: list[tuple[str | None, str]] = []          # (local address to send from, destination)
    if target:
        try:
            ipaddress.ip_address(target.strip())
        except ValueError:
            raise ValueError("The broadcast address is not a valid IP address.") from None
        dests.append((None, target.strip()))
    else:
        for i in (netinfo.interfaces() if netinfo else []):
            try:
                net = ipaddress.ip_network(i.get("fullNetwork") or i.get("network"), strict=False)
            except (ValueError, TypeError):
                continue
            if i.get("ip") and net.version == 4:
                dests.append((i["ip"], str(net.broadcast_address)))
                dests.append((i["ip"], "255.255.255.255"))
        if not dests:
            dests.append((None, "255.255.255.255"))
    sent = []
    for src, dst in dests:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if src:
                try:
                    s.bind((src, 0))                 # leave through that adapter
                except OSError:
                    pass
            for port in (9, 7):
                s.sendto(packet, (dst, port))
            if dst not in sent:
                sent.append(dst)
        except OSError:
            continue
        finally:
            s.close()
    if not sent:
        raise RuntimeError("The wake-up packet could not be sent on any network connection.")
    return {"mac": ":".join(f"{b:02X}" for b in mac), "sentTo": sent}


# ----------------------------------------------------------------------------
# DHCP server check
# ----------------------------------------------------------------------------
DHCP_MAGIC = b"\x63\x82\x53\x63"


def dhcp_discover_packet(xid: int, mac: bytes) -> bytes:
    # BOOTP request, Ethernet, broadcast flag set so every server answers to 255.255.255.255
    head = bytes([1, 1, 6, 0]) + xid.to_bytes(4, "big") + b"\0\0" + b"\x80\x00" + b"\0" * 16 + mac + b"\0" * 10
    head += b"\0" * 192 + DHCP_MAGIC
    opts = bytes([53, 1, 1]) + bytes([61, 7, 1]) + mac + bytes([55, 6, 1, 3, 6, 15, 51, 54]) + b"\xff"
    return head + opts


def parse_dhcp_reply(data: bytes, xid: int | None = None) -> dict | None:
    if len(data) < 240 or data[0] != 2 or data[236:240] != DHCP_MAGIC:
        return None
    if xid is not None and int.from_bytes(data[4:8], "big") != xid:
        return None
    ip4 = lambda b: ".".join(str(x) for x in b[:4])
    out = {"offered": ip4(data[16:20]), "type": None, "server": None}
    i = 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(data):
            break
        ln = data[i + 1]
        v = data[i + 2:i + 2 + ln]
        if code == 53 and v:
            out["type"] = {2: "offer", 5: "ack", 6: "nak"}.get(v[0], str(v[0]))
        elif code == 54 and ln >= 4:
            out["server"] = ip4(v)
        elif code == 1 and ln >= 4:
            out["mask"] = ip4(v)
        elif code == 3 and ln >= 4:
            out["router"] = ip4(v)
        elif code == 6 and ln >= 4:
            out["dns"] = [ip4(v[k:k + 4]) for k in range(0, ln - 3, 4)]
        elif code == 51 and ln == 4:
            out["leaseSeconds"] = int.from_bytes(v, "big")
        elif code == 15:
            out["domain"] = v.rstrip(b"\0").decode("ascii", "replace")
        i += 2 + ln
    return out


def dhcp_check(netinfo, wait: float = 4.0, vendors=None, _dest: tuple | None = None, _port: int = 68) -> dict:
    """Ask "is there a DHCP server?" on every network connection and list everyone who offers an address.

    Nothing is taken: only DISCOVER is sent, and the offers are left to expire. More than one
    server on the same network usually means a rogue router handing out wrong addresses."""
    import os as _os
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", _port))
    except PermissionError:
        raise RuntimeError("Listening for DHCP answers (UDP port 68) needs administrator rights on this system. "
                           "On Linux, run LinkTest with sudo for this one check.") from None
    except OSError as e:
        raise RuntimeError(f"Could not listen for DHCP answers on UDP port 68 ({e.strerror or e}).") from None
    xid = int.from_bytes(_os.urandom(4), "big")
    ifaces = [i for i in netinfo.interfaces() if i.get("ip")]
    arp = {}
    try:
        primary_mac = next((i["mac"] for i in ifaces if i.get("primary") and i.get("mac")), None)
        mac = parse_mac(primary_mac) if primary_mac else b"\x02" + _os.urandom(5)     # locally administered
        packet = dhcp_discover_packet(xid, mac)
        sent = 0
        for i in ifaces or [{"ip": None}]:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                try:
                    s.bind((i["ip"] or "", _port))
                except OSError:
                    s.bind((i["ip"] or "", 0))
                s.sendto(packet, _dest or ("255.255.255.255", 67))
                sent += 1
            except OSError:
                pass
            finally:
                s.close()
        if not sent:
            raise RuntimeError("The DHCP request could not be sent on any network connection.")
        servers: dict[str, dict] = {}
        end = time.time() + wait
        while True:
            left = end - time.time()
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                break
            except OSError:
                continue
            r = parse_dhcp_reply(data, xid)
            if r and r.get("type") in ("offer", "ack"):
                key = r.get("server") or addr[0]
                r["from"] = addr[0]
                servers.setdefault(key, r)
        try:
            arp = netinfo.arp_table()
        except Exception:
            arp = {}
    finally:
        sock.close()
    rows = []
    for key, r in servers.items():
        m = arp.get(key) or arp.get(r["from"])
        r["serverMac"] = m
        r["vendor"] = vendors.lookup(m) if (vendors and m) else None
        rows.append(r)
    if not rows:
        level, text = "warn", ("No DHCP server answered. If this computer has a working address it is set by hand, "
                               "a firewall on this computer hid the answer, or the server only answers known devices.")
    elif len(rows) == 1:
        level, text = "good", f"One DHCP server answered ({rows[0].get('server') or rows[0]['from']}), as it should be."
    else:
        level, text = "bad", (f"{len(rows)} DHCP servers answered. Unless you set up two on purpose, one of them is a rogue "
                              "(often a second router plugged in the wrong way round) and will hand devices wrong addresses.")
    return {"servers": rows, "level": level, "text": text}


# ----------------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------------
@routes.post("/api/tool/port")
def _port(h, app, body):
    return h._json(port_check(body.get("host"), body.get("ports"), body.get("proto") or "tcp"))


@routes.post("/api/tool/cert")
def _cert(h, app, body):
    return h._json(cert_check(body.get("target")))


@routes.post("/api/tool/subnet")
def _subnet(h, app, body):
    return h._json(subnet_calc(body.get("text"), body.get("other") or ""))


@routes.post("/api/tool/mtu")
def _mtu(h, app, body):
    return h._json(mtu_test(app.pinger, body.get("host")))


@routes.get("/api/tool/quality")
def _quality_state(h, app, q):
    return h._json(app.quality.state())


@routes.post("/api/tool/quality/start")
def _quality_start(h, app, body):
    app.quality.start(body.get("host"), body.get("seconds") or 15)
    return h._json({"ok": True})


@routes.post("/api/tool/quality/stop")
def _quality_stop(h, app, body):
    app.quality.stop()
    return h._json({"ok": True})


@routes.post("/api/tool/snmp")
def _snmp(h, app, body):
    comm = str(body.get("community") or "").strip() or "public"
    res = snmp_device(body.get("host"), comm)
    app.settings["snmpViewer"] = {"host": res["host"], "community": comm}
    app.save_settings()
    return h._json(res)


@routes.post("/api/tool/wake")
def _wake(h, app, body):
    res = wake(body.get("mac"), app.netinfo, (body.get("target") or "").strip() or None)
    name = str(body.get("name") or "").strip()[:60]
    if body.get("remember"):
        saved = [w for w in (app.settings.get("wolSaved") or []) if w.get("mac") != res["mac"]]
        app.settings["wolSaved"] = ([{"mac": res["mac"], "name": name}] + saved)[:30]
        app.save_settings()
    return h._json({**res, "saved": app.settings.get("wolSaved") or []})


@routes.post("/api/tool/wake/forget")
def _wake_forget(h, app, body):
    app.settings["wolSaved"] = [w for w in (app.settings.get("wolSaved") or []) if w.get("mac") != body.get("mac")]
    app.save_settings()
    return h._json({"saved": app.settings["wolSaved"]})


@routes.post("/api/tool/dhcp")
def _dhcp(h, app, body):
    return h._json(dhcp_check(app.netinfo, vendors=app.vendors))


@routes.get("/api/conninfo")
def _conninfo(h, app, q):
    return h._json(conn_info(app, with_public=not q.get("local")))
