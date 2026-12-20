"""The dashboard: static files of `app/ui/`, served without a token (stage-2 spec, "Dashboard").

`/dashboard` is the page (`index.html`); `/dashboard/<path>` and `/<path>` serve its assets, so
relative and absolute references from the page both work. Nothing here reads state.
"""
import mimetypes
import os
import re

from .errors import not_found
from .router import Response, route

UI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")
SAFE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png",
         ".ico": "image/x-icon", ".txt": "text/plain; charset=utf-8"}

PLACEHOLDER = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title></head>
<body><main><h1>Exposure dashboard</h1><p>The dashboard page is not installed.</p></main></body></html>
"""


def _file(relative: str) -> Response:
    if SAFE.fullmatch(relative) is None:
        raise not_found("no such file")
    path = os.path.realpath(os.path.join(UI_DIR, relative))
    if not path.startswith(os.path.realpath(UI_DIR) + os.sep) or not os.path.isfile(path):
        raise not_found("no such file")
    with open(path, "rb") as handle:
        data = handle.read()
    kind = TYPES.get(os.path.splitext(path)[1].lower()) or mimetypes.guess_type(path)[0] \
        or "application/octet-stream"
    return Response(200, content_type=kind, raw=data)


def _index() -> Response:
    try:
        return _file("index.html")
    except Exception:
        return Response(200, content_type="text/html; charset=utf-8",
                        raw=PLACEHOLDER.encode("utf-8"))


@route("GET", r"/dashboard/?", None)
def dashboard(req, app):
    return _index()


@route("GET", r"/dashboard/(.+)", None)
def dashboard_asset(req, app):
    return _file(req.groups[0])


@route("GET", r"/([A-Za-z0-9_-]+\.[A-Za-z0-9]+)", None)
def root_asset(req, app):
    return _file(req.groups[0])
