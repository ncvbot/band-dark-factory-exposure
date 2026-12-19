"""HTTP plumbing: parse a request, authenticate, route, run under the lock, write the answer."""
import json
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl

from . import router
from .errors import ApiError, not_found
from .router import Request, Response

MAX_BODY = 512 * 1024 * 1024


class ExposureServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True

    def __init__(self, address, app):
        self.app = app
        super().__init__(address, Handler)


def authenticate(app, headers):
    value = headers.get("Authorization")
    if value is None:
        raise ApiError(401, "unauthenticated", "a bearer token is required")
    scheme, _, token = value.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise ApiError(401, "unauthenticated", "a bearer token is required")
    caller = app.state.authenticate(token)
    if caller is None:
        raise ApiError(401, "unauthenticated", "unknown token")
    return caller


def dispatch(app, method, target, headers, body) -> Response:
    path, _, query_text = target.partition("?")
    found, groups = router.match(method, path)
    if found is None:
        if groups:
            raise ApiError(405, "method_not_allowed", "method not allowed")
        raise not_found("no such endpoint")
    roles, handler = found
    req = Request(method, path, parse_qsl(query_text, keep_blank_values=True), headers, body,
                  groups=groups)
    seq = 0
    try:
        with app.lock:
            try:
                if roles is None:
                    return handler(req, app)
                caller = authenticate(app, headers)
                if caller.role not in roles:
                    raise ApiError(403, "forbidden", "this caller may not make this call")
                req.caller = caller
                return handler(req, app)
            finally:
                seq = app.journal.written
    finally:
        # Every answer, read or write, waits until all it could depend on is on disk; callers
        # that wait together share one flush.
        app.journal.sync(seq)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _read_body(self) -> bytes:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            chunks = []
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline().strip():
                        pass
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(chunks)
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > MAX_BODY:
            raise ValueError("bad length")
        return self.rfile.read(length) if length else b""

    def _handle(self):
        try:
            body = self._read_body()
        except (ValueError, OSError):
            self.close_connection = True
            return self._send(Response(422, json.dumps(
                {"error": {"code": "validation_failed", "message": "unreadable body"}})))
        try:
            response = dispatch(self.server.app, self.command, self.path, self.headers, body)
        except ApiError as err:
            response = Response(err.status, json.dumps(err.body()))
        except Exception as err:  # never let a bug close the connection without an answer
            traceback.print_exc(file=sys.stderr)
            response = Response(500, json.dumps({"error": {"code": "internal_error",
                                                           "message": type(err).__name__}}))
        self._send(response)

    def _send(self, response: Response):
        if response.status == 204:
            data = b""
        else:
            data = response.raw if response.raw is not None else response.text.encode("utf-8")
        self.send_response(response.status)
        if response.status != 204:
            self.send_header("Content-Type", response.content_type)
            if response.raw is not None:
                self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle


def serve(app, port: int):
    server = ExposureServer(("0.0.0.0", port), app)
    server.serve_forever()
