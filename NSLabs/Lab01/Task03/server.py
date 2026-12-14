import json
import os
import secrets
import ssl
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "0.0.0.0"
TLS_PORT = 8443
MTLS_PORT = 8444
PASSWORD = "netsec"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CERT_FILE = os.path.join(BASE_DIR, "server.crt")
KEY_FILE = os.path.join(BASE_DIR, "server.key")
CA_FILE = os.path.join(BASE_DIR, "ca.crt")

sessions = {}
sessions_lock = threading.Lock()


class TLSServer(ThreadingHTTPServer):

    def __init__(self, address, handler, context):
        super().__init__(address, handler)
        self.socket = context.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def finish_request(self, request, client_address):
        try:
            request.settimeout(10)
            request.do_handshake()
        except (ssl.SSLError, OSError) as e:
            print(f"[!] Handshake rifiutato da {client_address[0]}: {e}")
            return
        super().finish_request(request, client_address)


class BaseHandler(BaseHTTPRequestHandler):

    def send_body(self, status, body, content_type, extra_headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, status, obj, extra_headers=None):
        self.send_body(status, json.dumps(obj), "application/json", extra_headers)

    def send_text(self, status, text):
        self.send_body(status, text, "text/plain; charset=utf-8")

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        return self.rfile.read(length) if length > 0 else b""


class AppHandler(BaseHandler):

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self.send_json(200, {"status": "ok"})
        if path == "/me":
            return self.me()
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/login":
            return self.login()
        return self.send_json(404, {"error": "not found"})

    def login(self):
        try:
            data = json.loads(self.read_body())
        except ValueError:
            return self.send_json(400, {"error": "malformed json"})

        if not isinstance(data, dict):
            return self.send_json(400, {"error": "invalid body"})

        user = data.get("user")
        password = data.get("password")
        if not isinstance(user, str) or user == "" or not isinstance(password, str):
            return self.send_json(400, {"error": "invalid body"})

        if not secrets.compare_digest(password.encode(), PASSWORD.encode()):
            return self.send_json(401, {"error": "invalid credentials"})

        token = secrets.token_urlsafe(32)
        with sessions_lock:
            sessions[token] = user

        cookie = f"session={token}; Path=/; Secure; HttpOnly; SameSite=Strict"
        return self.send_json(200, {"user": user}, [("Set-Cookie", cookie)])

    def me(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except Exception:
            return self.send_json(401, {"error": "unauthorized"})

        morsel = cookies.get("session")
        if morsel is None:
            return self.send_json(401, {"error": "unauthorized"})

        with sessions_lock:
            user = sessions.get(morsel.value)
        if user is None:
            return self.send_json(401, {"error": "unauthorized"})

        return self.send_json(200, {"user": user})


class MTLSHandler(BaseHandler):

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path != "/whoami":
            return self.send_text(404, "not found")

        cert = self.connection.getpeercert()
        cn = None
        for rdn in cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    cn = value
        if cn is None:
            return self.send_text(403, "no common name")
        return self.send_text(200, cn)


def make_tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    return ctx


def make_mtls_context():
    ctx = make_tls_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(CA_FILE)
    return ctx


def main():
    https_server = TLSServer((HOST, TLS_PORT), AppHandler, make_tls_context())
    mtls_server = TLSServer((HOST, MTLS_PORT), MTLSHandler, make_mtls_context())

    threading.Thread(target=https_server.serve_forever, daemon=True).start()
    threading.Thread(target=mtls_server.serve_forever, daemon=True).start()

    print(f"HTTPS in ascolto su {HOST}:{TLS_PORT}")
    print(f"mTLS in ascolto su {HOST}:{MTLS_PORT}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nChiusura server")
    finally:
        https_server.shutdown()
        mtls_server.shutdown()
        https_server.server_close()
        mtls_server.server_close()


if __name__ == "__main__":
    main()