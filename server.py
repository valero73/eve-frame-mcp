"""EVE frame-grab MCP server (read-only, EVE window only).

Streamable HTTP MCP endpoint at /mcp. Security controls (Blue Team review):
- Fail-closed bind: literal 127.0.0.1 or a literal 100.64.0.0/10 address only.
  If that address is not on a local interface, exit non-zero. No fallback.
- Bearer token from the Authorization header only, compared with
  hmac.compare_digest. Failed auth is rate-limited and locked out.
- Disable flag checked on every request (present by default = off).
- Strict Host/Origin allowlist, request body cap.
- Access log: time, source IP, tool, auth ok/fail. No token, no image data.
"""
from __future__ import annotations

import asyncio
import datetime as _dt
import hashlib
import hmac
import ipaddress
import json
import logging
import logging.handlers
import os
import socket
import sys
import threading
import time
from pathlib import Path

import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.utilities.types import Image as MCPImage
from mcp.server.transport_security import TransportSecuritySettings

import eve_capture

APP_DIR = Path(__file__).resolve().parent
CONFIG_PATH = APP_DIR / "config.json"
STATE_DIR = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / ".local" / "share")) / "eve-frame-mcp"
TOKEN_PATH = STATE_DIR / "token"
DISABLE_FLAG = STATE_DIR / "disabled"
PID_FILE = STATE_DIR / "server.pid"
ACCESS_LOG = STATE_DIR / "access.log"

PRIVATE_VPN_NET = ipaddress.ip_network("100.64.0.0/10")
MAX_FRAMES = 5
MAX_INTERVAL = 2.0

log = logging.getLogger("eve-frame-mcp")


# ------------------------------------------------------------------ config
def load_config() -> dict:
    cfg = {
        "bind_host": "127.0.0.1",
        "port": 48080,
        "allowed_host_headers": [],
        "allowed_origins": [],
        "max_long_edge": 1280,
        "jpeg_quality": 80,
        "refuse_if_overlapped": True,
        "max_request_bytes": 65536,
        "auth_fail_limit": 5,
        "auth_fail_window_seconds": 60,
        "auth_lockout_seconds": 300,
        "access_log_max_bytes": 262144,
        "access_log_backups": 3,
    }
    if CONFIG_PATH.exists():
        cfg.update(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))
    return cfg


class BindError(Exception):
    pass


def validate_bind(host: str, port: int) -> str:
    """Return the literal bind IP, or raise BindError. Never falls back."""
    if not isinstance(host, str):
        raise BindError("bind_host must be a string IP literal")
    try:
        ip = ipaddress.ip_address(host.strip())
    except ValueError:
        raise BindError("bind_host %r is not an IP literal (hostnames are refused)" % host)
    if ip.version != 4:
        raise BindError("bind_host %s is IPv6; only 127.0.0.1 or a 100.x IPv4 is allowed" % ip)
    if not (str(ip) == "127.0.0.1" or ip in PRIVATE_VPN_NET):
        raise BindError("bind_host %s is not 127.0.0.1 or in 100.64.0.0/10; refusing to start" % ip)
    if not isinstance(port, int) or not (40000 <= port <= 49999):
        raise BindError("port %r is not in the 40000-49999 range" % port)
    # Confirm the address is actually assigned locally by binding a probe socket.
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((str(ip), 0))
    except OSError as e:
        raise BindError("bind_host %s is not on a local interface (%s); refusing to start" % (ip, e.strerror or e))
    finally:
        probe.close()
    return str(ip)


# ------------------------------------------------------------------ token
def load_token() -> bytes:
    if not TOKEN_PATH.exists():
        raise SystemExit("token file missing: %s (run setup first)" % TOKEN_PATH)
    tok = TOKEN_PATH.read_text(encoding="utf-8").strip()
    if len(tok) < 32:
        raise SystemExit("token file is too short; rotate the token")
    return tok.encode("utf-8")


def _digest(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


class AuthLimiter:
    def __init__(self, limit: int, window: float, lockout: float):
        self.limit, self.window, self.lockout = limit, window, lockout
        self.fails: dict[str, list[float]] = {}
        self.locked: dict[str, float] = {}
        self.lock = threading.Lock()

    def is_locked(self, ip: str) -> bool:
        with self.lock:
            until = self.locked.get(ip, 0)
            if until and time.monotonic() < until:
                return True
            if until:
                self.locked.pop(ip, None)
            return False

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        with self.lock:
            arr = [t for t in self.fails.get(ip, []) if now - t < self.window]
            arr.append(now)
            self.fails[ip] = arr
            if len(arr) >= self.limit:
                self.locked[ip] = now + self.lockout
                self.fails[ip] = []


# ------------------------------------------------------------------ logging
def make_access_logger(cfg: dict) -> logging.Logger:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    lg = logging.getLogger("eve-frame-mcp.access")
    lg.setLevel(logging.INFO)
    lg.propagate = False
    if not lg.handlers:
        h = logging.handlers.RotatingFileHandler(
            ACCESS_LOG, maxBytes=int(cfg["access_log_max_bytes"]),
            backupCount=int(cfg["access_log_backups"]), encoding="utf-8")
        h.setFormatter(logging.Formatter("%(message)s"))
        lg.addHandler(h)
    return lg


def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


# ------------------------------------------------------------------ security middleware
class SecurityMiddleware:
    def __init__(self, app, cfg: dict, token: bytes, allowed_hosts: set[str], allowed_origins: set[str], access):
        self.app = app
        self.cfg = cfg
        self.token_digest = _digest(token)
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.allowed_origins = {o.lower() for o in allowed_origins}
        self.access = access
        self.limiter = AuthLimiter(int(cfg["auth_fail_limit"]), float(cfg["auth_fail_window_seconds"]),
                                   float(cfg["auth_lockout_seconds"]))
        self.max_body = int(cfg["max_request_bytes"])

    def _log(self, ip: str, tool: str, auth: str, status: int) -> None:
        self.access.info("%s src=%s tool=%s auth=%s status=%s" % (_now(), ip, tool, auth, status))

    async def _deny(self, send, status: int, msg: str, extra_headers=None) -> None:
        body = json.dumps({"error": msg}).encode()
        headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {}
        for k, v in scope.get("headers", []):
            headers.setdefault(k.decode("latin-1").lower(), v.decode("latin-1"))
        client = scope.get("client")
        ip = client[0] if client else "-"
        path = scope.get("path", "")

        host = headers.get("host", "").lower()
        if host not in self.allowed_hosts:
            self._log(ip, "-", "n/a", 421)
            return await self._deny(send, 421, "invalid host")
        origin = headers.get("origin")
        if origin is not None and origin.lower() not in self.allowed_origins:
            self._log(ip, "-", "n/a", 403)
            return await self._deny(send, 403, "invalid origin")

        # Kill switch: disable flag checked on every request.
        if DISABLE_FLAG.exists():
            self._log(ip, "-", "n/a", 503)
            return await self._deny(send, 503, "disabled")

        if path != "/mcp":
            self._log(ip, "-", "n/a", 404)
            return await self._deny(send, 404, "not found")

        # Token: Authorization header only. Query strings are never consulted.
        if self.limiter.is_locked(ip):
            self._log(ip, "-", "locked", 429)
            return await self._deny(send, 429, "too many failed attempts", [(b"retry-after", b"300")])
        auth = headers.get("authorization", "")
        presented = b""
        if auth[:7].lower() == "bearer ":
            presented = auth[7:].strip().encode("utf-8")
        if not hmac.compare_digest(_digest(presented), self.token_digest) or not presented:
            self.limiter.record_failure(ip)
            self._log(ip, "-", "fail", 401)
            return await self._deny(send, 401, "unauthorized", [(b"www-authenticate", b"Bearer")])

        # Body cap; buffer so we can name the tool in the access log.
        body = bytearray()
        messages = []
        while True:
            m = await receive()
            if m["type"] != "http.request":
                messages.append(m)
                break
            body.extend(m.get("body", b""))
            if len(body) > self.max_body:
                self._log(ip, "-", "ok", 413)
                return await self._deny(send, 413, "request too large")
            if not m.get("more_body", False):
                break
        tool = "-"
        try:
            payload = json.loads(bytes(body) or b"null")
            items = payload if isinstance(payload, list) else [payload]
            names = []
            for it in items:
                if isinstance(it, dict):
                    meth = it.get("method", "")
                    if meth == "tools/call":
                        names.append(str((it.get("params") or {}).get("name", "?"))[:64])
                    elif meth:
                        names.append(str(meth)[:64])
            tool = ",".join(names) or "-"
        except Exception:
            tool = "unparsed"

        replay = [{"type": "http.request", "body": bytes(body), "more_body": False}] + messages
        idx = {"i": 0}

        async def replay_receive():
            if idx["i"] < len(replay):
                m = replay[idx["i"]]
                idx["i"] += 1
                return m
            return await receive()

        status_box = {"s": 0}

        async def send_wrapper(m):
            if m["type"] == "http.response.start":
                status_box["s"] = m["status"]
            await send(m)

        try:
            await self.app(scope, replay_receive, send_wrapper)
        finally:
            self._log(ip, tool, "ok", status_box["s"])


# ------------------------------------------------------------------ MCP tools
mcp = FastMCP(
    "eve-frame-mcp",
    instructions=("Read-only view of the EVE Online client window on this machine. "
                  "Captures the EVE window only, max 1 fps, max 1280px long edge. No input."),
    stateless_http=True,
    json_response=True,
    streamable_http_path="/mcp",
)

_CFG: dict = {}


def _disabled_check() -> None:
    if DISABLE_FLAG.exists():
        raise RuntimeError("disabled")


@mcp.tool()
def status() -> dict:
    """Report whether EVE is running and the EVE window capture state. No image."""
    _disabled_check()
    st = eve_capture.eve_status()
    st.update({
        "max_fps": 1,
        "max_long_edge": min(int(_CFG.get("max_long_edge", 1280)), eve_capture.MAX_LONG_EDGE),
        "max_frames_per_call": MAX_FRAMES,
        "capture_method": "PrintWindow(PW_RENDERFULLCONTENT) on the EVE window HWND",
        "stores_frames": False,
    })
    return st


@mcp.tool()
def get_latest_frame():
    """Return a JPEG of the EVE client window only (error if EVE is missing, minimized, or overlapped)."""
    _disabled_check()
    fr = eve_capture.capture_eve_frame(
        max_long_edge=int(_CFG.get("max_long_edge", 1280)),
        jpeg_quality=int(_CFG.get("jpeg_quality", 80)),
        refuse_if_overlapped=bool(_CFG.get("refuse_if_overlapped", True)),
    )
    return MCPImage(data=fr.jpeg, format="jpeg")


@mcp.tool()
async def get_frames(count: int = 3, interval_seconds: float = 1.0):
    """Return up to 5 JPEGs of the EVE window, 1-2 s apart (min 1 s = max 1 fps)."""
    _disabled_check()
    count = max(1, min(int(count), MAX_FRAMES))
    interval = max(1.0, min(float(interval_seconds), MAX_INTERVAL))
    out: list[MCPImage] = []
    for i in range(count):
        if i:
            await asyncio.sleep(interval)
        _disabled_check()
        fr = await asyncio.to_thread(
            eve_capture.capture_eve_frame,
            int(_CFG.get("max_long_edge", 1280)),
            int(_CFG.get("jpeg_quality", 80)),
            bool(_CFG.get("refuse_if_overlapped", True)),
        )
        out.append(MCPImage(data=fr.jpeg, format="jpeg"))
    return out


# ------------------------------------------------------------------ main
def main() -> int:
    global _CFG
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("uvicorn.access").disabled = True  # our own access log; avoid double logs
    cfg = load_config()
    _CFG = cfg
    try:
        bind_ip = validate_bind(cfg.get("bind_host"), cfg.get("port"))
    except BindError as e:
        log.error("fail-closed bind check: %s", e)
        return 2
    port = int(cfg["port"])
    token = load_token()

    allowed_hosts = {"%s:%d" % (bind_ip, port)}
    if bind_ip == "127.0.0.1":
        allowed_hosts.add("localhost:%d" % port)
    for h in cfg.get("allowed_host_headers", []):
        allowed_hosts.add(str(h).lower())
    allowed_origins = {"http://%s" % h for h in allowed_hosts}
    allowed_origins.update(str(o).lower() for o in cfg.get("allowed_origins", []))

    # Inner MCP transport security: exact host list, protection on.
    mcp.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=sorted(allowed_hosts),
        allowed_origins=sorted(allowed_origins),
    )

    if sys.platform == "win32":
        eve_capture.set_dpi_awareness()

    access = make_access_logger(cfg)
    app = SecurityMiddleware(mcp.streamable_http_app(), cfg, token, allowed_hosts, allowed_origins, access)

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(str(os.getpid()), encoding="ascii")
    log.info("eve-frame-mcp listening on %s:%d (path /mcp); disabled_flag=%s",
             bind_ip, port, DISABLE_FLAG.exists())
    try:
        uvicorn.run(app, host=bind_ip, port=port, log_level="warning", access_log=False,
                    proxy_headers=False, server_header=False, date_header=False)
    finally:
        try:
            if PID_FILE.read_text(encoding="ascii").strip() == str(os.getpid()):
                PID_FILE.unlink()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
