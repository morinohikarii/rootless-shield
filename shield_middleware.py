"""Shield middleware — the app side of Rootless Shield.

Drop this file next to your app and check every request against the
blocklist that shield.py writes. No root, no firewall, no restart needed:
the blocklist is re-read whenever its mtime changes.

Plain WSGI example::

    from shield_middleware import is_blocked, block_response

    def app(environ, start_response):
        ip = environ.get("REMOTE_ADDR", "")
        if is_blocked(ip, "blocklist.json"):
            status, headers, body = block_response()
            start_response(status, headers)
            return [body]
        ...

Flask example::

    from flask import request, abort
    from shield_middleware import is_blocked

    @app.before_request
    def _shield():
        if is_blocked(request.remote_addr, "blocklist.json"):
            abort(429)

FastAPI / Starlette example::

    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import PlainTextResponse
    from shield_middleware import is_blocked

    class ShieldMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            if is_blocked(request.client.host, "blocklist.json"):
                return PlainTextResponse(
                    "Too many requests - try again later.", status_code=429)
            return await call_next(request)
"""

import json
import os
import time

_cache = {"path": None, "mtime": 0, "data": {}}


def load_blocklist(path):
    """Read the blocklist, cached until the file changes."""
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return {}
    if _cache["path"] == path and _cache["mtime"] == mtime:
        return _cache["data"]
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    _cache.update({"path": path, "mtime": mtime,
                   "data": data if isinstance(data, dict) else {}})
    return _cache["data"]


def is_blocked(ip, blocklist_path="blocklist.json"):
    """True if the IP is currently blocked (block not yet expired)."""
    now = time.time()
    entry = load_blocklist(blocklist_path).get(ip)
    if not entry:
        return False
    until = entry.get("until", 0)
    return until == 0 or until > now


def block_response():
    """(status, headers, body) for a plain WSGI 429 answer."""
    return ("429 Too Many Requests",
            [("Content-Type", "text/plain; charset=utf-8"),
             ("Retry-After", "60")],
            "Too many requests - try again later.".encode())
