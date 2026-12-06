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
    proto = "udp" if str(proto).lower() == "udp" else "tcp"
    try:
        ip = nt.resolve4(host)
    except Exception:
        raise ValueError(f"The name {host} could not be looked up.") from None
    rows = []
    if proto == "tcp":
        states = nt.tcp_probe(ip, ports, timeout_ms)
        for p in ports:
            st = states.get(p, "timeout")
            rows.append({"port": p, "state": {"open": "open", "refused": "closed", "timeout": "filtered"}.get(st, "error"),
                         "detail": {"open": "something is listening and accepted the connection",
                                    "refused": "the host answered, but nothing is listening on this port",
                                    "timeout": "no answer: a firewall is dropping it, or the host is off or unreachable"}.get(st, "could not test"),
                         "service": nt.PORT_NAMES.get(p)})
    else:
        for p in ports[:20]:
            st, detail = _udp_check(ip, p, timeout_ms / 1000)
            rows.append({"port": p, "state": st, "detail": detail, "service": nt.PORT_NAMES.get(p)})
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
