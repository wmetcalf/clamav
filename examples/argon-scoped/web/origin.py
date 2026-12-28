from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        payload = {
            "/response": b"ARGON_RESPONSE_MARKER",
            "/review": b"CROSS_MARKER",
            "/unrelated": b"CROSS_MARKER",
            "/receipt": b"ARGON_RECEIPT",
            "/binary": b"\x00\x80hello",
        }.get(self.path, b"")
        self.send_response(200 if payload else 204)
        if self.path == "/response-header":
            self.send_header("X-Example", "ARGON_HEADER_MARKER")
        if payload:
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", 8183), Handler).serve_forever()
