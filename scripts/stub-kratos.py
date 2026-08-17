import json
import os
import http.server

HOST = os.environ.get("STUB_HOST", "127.0.0.1")
PORT = int(os.environ.get("STUB_PORT", "4433"))


class Handler(http.server.BaseHTTPRequestHandler):
    def respond(self):
        body = json.dumps(
            {
                "upstream": "stub-kratos",
                "method": self.command,
                "path": self.path,
                "headers": dict(self.headers),
            },
            indent=2,
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = respond
    do_POST = respond
    do_PUT = respond
    do_DELETE = respond
    do_OPTIONS = respond

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"stub-kratos listening on {HOST}:{PORT}", flush=True)
    http.server.HTTPServer((HOST, PORT), Handler).serve_forever()
