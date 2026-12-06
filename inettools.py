"""Internet-side tools: internet speed test, public address / connection info, who-owns lookup.

They talk to two public services, both over HTTPS through the system proxy settings:
  * Cloudflare's speed test endpoints (speed.cloudflare.com: __down, __up, cdn-cgi/trace)
  * RDAP, the registries' successor to whois (rdap.org redirects to the right registry)
Nothing else in LinkTest needs the internet (apart from its own updates).

Routes are registered at the bottom (routes.py); state lives in InternetSpeed.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import statistics
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import routes

# LINKTEST_SPEED_URL / LINKTEST_RDAP_URL point tests at local stand-ins
SPEED_URL = (os.environ.get("LINKTEST_SPEED_URL") or "https://speed.cloudflare.com/").rstrip("/") + "/"
RDAP_URL = (os.environ.get("LINKTEST_RDAP_URL") or "https://rdap.org/").rstrip("/") + "/"
UA = {"User-Agent": "LinkTest"}
STREAMS = 4                 # parallel connections, like browser speed tests
DOWN_CHUNK = 25_000_000     # bytes asked for per download request
UP_CHUNK = 1_000_000        # bytes sent per upload request (small, so progress is smooth)


def _open(url: str, data: bytes | None = None, timeout: float = 15):
    req = urllib.request.Request(url, data=data, headers={**UA, **({"Content-Type": "application/octet-stream"} if data else {})})
    return urllib.request.urlopen(req, timeout=timeout)


def _net_error(e: Exception) -> str:
    if isinstance(e, urllib.error.HTTPError):
        return f"the service answered {e.code}"
    reason = getattr(e, "reason", e)
    if isinstance(reason, socket.timeout) or isinstance(e, (socket.timeout, TimeoutError)):
        return "no answer in time"
    if isinstance(reason, socket.gaierror):
        return "its name could not be looked up (no internet, or DNS is not working)"
    return str(reason) or type(e).__name__


# ----------------------------------------------------------------------------
# Public address
# ----------------------------------------------------------------------------
def public_trace(timeout: float = 8) -> dict:
    """{ip, loc (country code), colo (Cloudflare site that answered)} from cdn-cgi/trace."""
    with _open(SPEED_URL + "cdn-cgi/trace", timeout=timeout) as r:
        text = r.read(4000).decode("utf-8", "replace")
    kv = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    return {"ip": kv.get("ip") or "", "loc": kv.get("loc") or "", "colo": kv.get("colo") or ""}


# ----------------------------------------------------------------------------
# Who owns an address or domain (RDAP)
# ----------------------------------------------------------------------------
def _vcard(entity: dict) -> dict:
    out = {}
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if len(item) >= 4 and item[0] in ("fn", "email", "tel", "org"):
            v = item[3]
            out.setdefault(item[0], v if isinstance(v, str) else " ".join(str(x) for x in v if x))
        elif len(item) >= 4 and item[0] == "adr":
            label = (item[1] or {}).get("label")
            if label:
                out.setdefault("address", ", ".join(x.strip() for x in str(label).splitlines() if x.strip()))
    return out


def _entities(obj: dict, depth: int = 0) -> list[dict]:
    out = []
    for e in obj.get("entities") or []:
        card = _vcard(e)
        if card:
            out.append({"roles": e.get("roles") or [], **card})
        if depth < 2:
            out.extend(_entities(e, depth + 1))
    return out


def whois(query: str, timeout: float = 15) -> dict:
    """Owner details for an IP address or a domain name, from RDAP."""
    q = query.strip().lower()
    q = q.split("://", 1)[-1].split("/", 1)[0] if "://" in q else q
    if not q:
        raise ValueError("Type an IP address or a domain name.")
    try:
        ip = ipaddress.ip_address(q)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_private or ip.is_loopback or ip.is_link_local):
        return {"query": q, "kind": "ip", "private": True,
                "summary": "This is a private address: it belongs to a local network, not to anyone on the internet."}
    if ip is None:
        q = q.split(":")[0].strip(".")
        if "." not in q or " " in q:
            raise ValueError("That does not look like an IP address or a domain name.")
    url = RDAP_URL + ("ip/" if ip is not None else "domain/") + urllib.parse.quote(q)
    try:
        with _open(url, timeout=timeout) as r:
            d = json.loads(r.read(2_000_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"query": q, "kind": "ip" if ip is not None else "domain", "notFound": True,
                    "summary": "No registration was found for that."}
        raise RuntimeError(f"The registry lookup failed: {_net_error(e)}.") from e
    except (OSError, ValueError) as e:
        raise RuntimeError(f"The registry lookup failed: {_net_error(e)}.") from e
    ents = _entities(d)
    def who(*roles):
        return next((e for e in ents if any(r in e["roles"] for r in roles) and (e.get("fn") or e.get("org"))), None)
    events = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in d.get("events") or []}
    out = {"query": q, "kind": "ip" if ip is not None else "domain", "handle": d.get("handle"),
           "events": events, "contacts": ents[:8], "source": d.get("port43") or urllib.parse.urlparse(url).netloc}
    if ip is not None:
        owner = who("registrant") or who("administrative") or who("technical", "abuse")
        cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in d.get("cidr0_cidrs") or []]
        out.update(name=d.get("name"), owner=(owner or {}).get("fn") or (owner or {}).get("org") or d.get("name"),
                   range=f"{d.get('startAddress')} - {d.get('endAddress')}", cidr=cidrs, country=d.get("country"),
                   type=d.get("type"), abuse=(who("abuse") or {}).get("email"))
        out["summary"] = f"{q} belongs to {out['owner'] or 'an unnamed network'}" + (f" ({out['country']})" if out["country"] else "") + "."
    else:
        registrar = who("registrar")
        registrant = who("registrant")
        out.update(name=d.get("ldhName") or q, registrar=(registrar or {}).get("fn"),
                   owner=(registrant or {}).get("fn") or (registrant or {}).get("org"),
                   status=d.get("status") or [], nameservers=[n.get("ldhName", "").lower() for n in d.get("nameservers") or []],
                   registered=events.get("registration"), expires=events.get("expiration"),
                   abuse=(who("abuse") or {}).get("email"))
        bits = [f"registered {out['registered']}" if out["registered"] else "", f"expires {out['expires']}" if out["expires"] else "",
                f"through {out['registrar']}" if out["registrar"] else ""]
        out["summary"] = f"{out['name']}: " + (", ".join(b for b in bits if b) or "registered") + "."
    return out


# ----------------------------------------------------------------------------
# Internet speed test
# ----------------------------------------------------------------------------
def speed_verdict(down: float, up: float, ping: float | None, jitter: float | None) -> dict:
    """Plain-language reading of the numbers (Mbit/s, ms)."""
    if down >= 300:
        level, text = "good", "Very fast: many people can stream, call and download at the same time."
    elif down >= 50:
        level, text = "good", "Fast: several 4K streams and video calls at once are no problem."
    elif down >= 15:
        level, text = "ok", "Fine for a few people: HD streaming, video calls and browsing."
    elif down >= 4:
        level, text = "warn", "Slow: one HD stream or video call at a time; large downloads take a while."
    else:
        level, text = "bad", "Very slow: web pages load, but video and calls will struggle."
    notes = []
    if up < 3:
        notes.append("Upload is low, so sending files and your own video in calls will be poor.")
    elif up < 10 and down >= 50:
        notes.append("Upload is much lower than download (normal for cable and DSL); big uploads and backups are slow.")
    if ping is not None and ping > 100:
        notes.append("The delay is high; calls and games will feel laggy.")
    if jitter is not None and jitter > 30:
        notes.append("The delay varies a lot (jitter), which makes calls choppy.")
    return {"level": level, "text": text, "notes": notes}


class InternetSpeed:
    """One test at a time, in a thread; the UI polls state(). Results are kept in inet_history.json."""
    KEEP = 2000

    def __init__(self, state_dir: str, settings: dict | None = None):
        self.settings = settings if settings is not None else {}
        self._sched_last = 0.0
        self.path = os.path.join(state_dir, "inet_history.json")
        self.lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.cancel = threading.Event()
        self.live: dict = {"phase": "idle"}
        self.last: dict | None = None
        self.history: list = []
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            self.history = data if isinstance(data, list) else []
        except (OSError, ValueError):
            pass

        threading.Thread(target=self._scheduler, name="inet-schedule", daemon=True).start()

    def running(self) -> bool:
        return bool(self.thread and self.thread.is_alive())

    # -- schedule: repeat the test every N minutes while LinkTest is running (also in the tray) --
    def schedule_minutes(self) -> int:
        try:
            m = int(self.settings.get("inetScheduleMin") or 0)
        except (TypeError, ValueError):
            return 0
        return m if 5 <= m <= 1440 else 0

    def _last_run(self) -> float:
        return max(self._sched_last, self.history[-1]["ts"] if self.history else 0.0)

    def _scheduler(self) -> None:
        while True:
            time.sleep(20)
            m = self.schedule_minutes()
            if m and not self.running() and time.time() - self._last_run() >= m * 60:
                self._sched_last = time.time()      # also when it fails: try again next interval, not every 20 s
                self.start(source="schedule")

    def state(self) -> dict:
        m = self.schedule_minutes()
        return {"running": self.running(), "live": dict(self.live), "last": self.last, "history": self.history[-500:],
                "scheduleMin": m, "nextAt": (self._last_run() or time.time()) + m * 60 if m else None}

    def start(self, seconds: float = 8.0, source: str = "manual") -> bool:
        if self.running():
            return False
        self.cancel.clear()
        self.live = {"phase": "starting"}
        self.thread = threading.Thread(target=self._run, args=(max(3.0, min(float(seconds), 20.0)), source),
                                       name="inet-speed", daemon=True)
        self.thread.start()
        return True

    def stop(self) -> None:
        self.cancel.set()

    # -- phases --------------------------------------------------------------
    def _latency(self, n: int = 8) -> tuple[float | None, float | None]:
        """(median round trip, jitter) in ms. One kept-open connection, so a sample is a single
        request/reply and not a new TLS handshake; through a proxy that is not possible, so each
        sample opens a connection and the delay reads higher."""
        times = []
        u = urllib.parse.urlparse(SPEED_URL)
        proxied = bool(urllib.request.getproxies().get(u.scheme)) and not urllib.request.proxy_bypass(u.hostname or "")
        conn = None
        if not proxied:
            import http.client
            cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
            try:
                conn = cls(u.hostname, u.port, timeout=6)
                conn.request("GET", u.path + "__down?bytes=0", headers=UA)
                conn.getresponse().read()          # warm-up: pays for the handshake
            except OSError:
                conn = None
        for _ in range(n):
            if self.cancel.is_set():
                break
            t0 = time.perf_counter()
            try:
                if conn is not None:
                    conn.request("GET", u.path + "__down?bytes=0", headers=UA)
                    conn.getresponse().read()
                else:
                    with _open(SPEED_URL + "__down?bytes=0", timeout=6) as r:
                        r.read(1)
            except OSError:
                conn = None
                continue
            times.append((time.perf_counter() - t0) * 1000)
        if conn is not None:
            conn.close()
        self.proxied = proxied
        if len(times) < 2:
            return (times[0] if times else None), None
        times.sort()
        best = times[:max(2, len(times) * 3 // 4)]        # the slowest are connection set-up noise
        jitter = statistics.mean(abs(a - b) for a, b in zip(best, best[1:]))
        return round(statistics.median(best), 1), round(jitter, 1)

    def _transfer(self, phase: str, seconds: float) -> float:
        """Run STREAMS parallel transfers for `seconds`; returns Mbit/s over the steady part."""
        counter = [0]
        stop = threading.Event()
        errors: list[str] = []
        payload = os.urandom(UP_CHUNK) if phase == "upload" else None

        def worker():
            while not stop.is_set() and not self.cancel.is_set():
                try:
                    if phase == "download":
                        with _open(f"{SPEED_URL}__down?bytes={DOWN_CHUNK}", timeout=15) as r:
                            while not stop.is_set() and not self.cancel.is_set():
                                chunk = r.read(65536)
                                if not chunk:
                                    break
                                with self.lock:
                                    counter[0] += len(chunk)
                    else:
                        with _open(SPEED_URL + "__up", data=payload, timeout=30) as r:
                            r.read()
                        with self.lock:
                            counter[0] += len(payload)
                except Exception as e:   # one stream failing must not end the test
                    errors.append(_net_error(e))
                    if len(errors) > 12:
                        return
                    time.sleep(0.3)

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(STREAMS)]
        t0 = time.perf_counter()
        for t in threads:
            t.start()
        warm = min(1.5, seconds / 4)          # ignore the ramp-up when computing the result
        warm_bytes, warm_t, last_bytes, last_t = 0, None, 0, t0
        while True:
            time.sleep(0.25)
            now = time.perf_counter()
            with self.lock:
                done = counter[0]
            if warm_t is None and now - t0 >= warm:
                warm_bytes, warm_t = done, now
            inst = (done - last_bytes) * 8 / 1e6 / max(now - last_t, 1e-6)
            last_bytes, last_t = done, now
            avg = (done - warm_bytes) * 8 / 1e6 / (now - warm_t) if warm_t and now > warm_t else inst
            self.live = {**self.live, "phase": phase, "mbps": round(avg, 2), "now": round(inst, 2),
                         "progress": round(min(1.0, (now - t0) / seconds), 3)}
            if now - t0 >= seconds or self.cancel.is_set() or not any(t.is_alive() for t in threads):
                break
        stop.set()
        end = time.perf_counter()
        with self.lock:
            done = counter[0]
        if done == 0:
            raise RuntimeError(errors[0] if errors else "no data moved")
        base_t, base_b = (warm_t, warm_bytes) if warm_t and end - warm_t > 0.5 else (t0, 0)
        return round((done - base_b) * 8 / 1e6 / (end - base_t), 2)

    def _run(self, seconds: float, source: str) -> None:
        res: dict = {"ts": time.time(), "source": source}
        try:
            self.live = {"phase": "connecting"}
            try:
                tr = public_trace()
                res.update(ip=tr["ip"], server=tr["colo"], country=tr["loc"])
            except Exception as e:
                raise RuntimeError(f"Could not reach the test service: {_net_error(e)}.") from e
            self.live = {"phase": "latency", "ip": res.get("ip"), "server": res.get("server")}
            res["ping"], res["jitter"] = self._latency()
            res["proxied"] = bool(getattr(self, "proxied", False))   # the delay then includes the proxy
            self.live = {**self.live, "ping": res["ping"], "jitter": res["jitter"]}
            if not self.cancel.is_set():
                res["down"] = self._transfer("download", seconds)
                self.live = {**self.live, "down": res["down"]}
            if not self.cancel.is_set():
                res["up"] = self._transfer("upload", seconds)
                self.live = {**self.live, "up": res["up"]}
            if self.cancel.is_set():
                res["cancelled"] = True
            else:
                res["verdict"] = speed_verdict(res["down"], res["up"], None if res["proxied"] else res.get("ping"),
                                               res.get("jitter"))
        except Exception as e:
            res["error"] = str(e) if isinstance(e, RuntimeError) else f"The test failed: {_net_error(e)}."
        self.last = res
        self.live = {"phase": "idle"}
        if "down" in res and "up" in res and not res.get("cancelled"):
            with self.lock:
                self.history.append({k: res.get(k) for k in ("ts", "down", "up", "ping", "jitter", "server", "source", "proxied")})
                self.history = self.history[-self.KEEP:]
                self._save()

    def _save(self) -> None:
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.history, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def clear(self) -> None:
        with self.lock:
            self.history = []
            self._save()


# ----------------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------------
@routes.get("/api/inet/state")
def _inet_state(h, app, q):
    return h._json(app.inet.state())


@routes.post("/api/inet/start")
def _inet_start(h, app, body):
    if not app.inet.start(body.get("seconds") or 8):
        raise RuntimeError("A test is already running.")
    return h._json({"ok": True})


@routes.post("/api/inet/stop")
def _inet_stop(h, app, body):
    app.inet.stop()
    return h._json({"ok": True})


@routes.post("/api/inet/clear")
def _inet_clear(h, app, body):
    app.inet.clear()
    return h._json({"ok": True})


@routes.post("/api/inet/schedule")
def _inet_schedule(h, app, body):
    try:
        m = int(body.get("minutes") or 0)
    except (TypeError, ValueError):
        m = 0
    app.settings["inetScheduleMin"] = m if 5 <= m <= 1440 else 0
    app.save_settings()
    return h._json(app.inet.state())


@routes.post("/api/whois")
def _whois(h, app, body):
    return h._json(whois(str(body.get("q") or "")))
