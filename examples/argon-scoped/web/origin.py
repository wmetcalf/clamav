from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == "/never":
            self.server.reached = True
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            body = bytearray()
            while True:
                size = int(self.rfile.readline(8192).split(b";")[0], 16)
                if not size:
                    if self.rfile.readline(8192) != b"\r\n":
                        return self.send_error(400)
                    break
                if size < 0 or len(body) + size > 8 * 1024 * 1024:
                    return self.send_error(413)
                body.extend(self.rfile.read(size))
                if self.rfile.read(2) != b"\r\n":
                    return self.send_error(400)
            body = bytes(body)
        else:
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        payload = {
            "/echo": body,
            "/proof": b"reached"
            if getattr(self.server, "reached", False)
            else b"untouched",
            "/encoding": (self.headers.get("Accept-Encoding") or "absent").encode(),
            "/cookies": (self.headers.get("Cookie") or "absent").encode(),
            "/long": b"x" * 65530 + b"ARGON_RESPONSE_MARKER",
            "/response": b"ARGON_RESPONSE_MARKER",
            "/review": b"CROSS_MARKER",
            "/unrelated": b"CROSS_MARKER",
            "/receipt": b"ARGON_RECEIPT",
            "/binary": b"\x00\x80hello",
        }.get(self.path, b"")
        if self.path == "/oversize":
            payload = b"a" * (8 * 1024 * 1024 + 1)
        self.send_response(200 if payload else 204)
        if self.path == "/response-header":
            self.send_header("X-Example", "ARGON_HEADER_MARKER")
        if payload:
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            try:
                self.wfile.write(payload)
            except (ConnectionResetError, BrokenPipeError):
                pass

    do_GET = do_POST

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", 8183), Handler).serve_forever()
