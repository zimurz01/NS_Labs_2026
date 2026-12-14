import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ONION_HOST = "127.0.0.1"
ONION_PORT = 8085
VPN_HOST = "0.0.0.0"
VPN_PORT = 8090
MAX_TOKEN_SIZE = 4096

state = {"token": None}
state_lock = threading.Lock()


class BaseHandler(BaseHTTPRequestHandler):

    def send_text(self, status, text):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def clean_path(self):
        return self.path.split("?", 1)[0]


class OnionHandler(BaseHandler):

    def do_GET(self):
        if self.clean_path() == "/":
            return self.send_text(200, "Benvenuto sull'onion service\n")
        return self.send_text(404, "not found\n")

    def do_POST(self):
        if self.clean_path() != "/claim":
            return self.send_text(404, "not found\n")

        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return self.send_text(400, "bad content-length\n")
        if length <= 0 or length > MAX_TOKEN_SIZE:
            return self.send_text(400, "invalid token size\n")

        token = self.rfile.read(length).decode("utf-8", errors="replace").strip()
        if token == "":
            return self.send_text(400, "empty token\n")

        with state_lock:
            state["token"] = token
        print(f"[onion] Nuovo token ricevuto: {token}")
        return self.send_text(200, "ok\n")


class VPNHandler(BaseHandler):

    def do_GET(self):
        if self.clean_path() != "/claim":
            return self.send_text(404, "not found\n")

        with state_lock:
            token = state["token"]
        if token is None:
            return self.send_text(404, "no token yet\n")
        return self.send_text(200, token)


def main():
    onion_server = ThreadingHTTPServer((ONION_HOST, ONION_PORT), OnionHandler)
    vpn_server = ThreadingHTTPServer((VPN_HOST, VPN_PORT), VPNHandler)

    threading.Thread(target=onion_server.serve_forever, daemon=True).start()
    threading.Thread(target=vpn_server.serve_forever, daemon=True).start()

    print(f"Backend dell'onion service su {ONION_HOST}:{ONION_PORT}")
    print(f"Endpoint di verifica su {VPN_HOST}:{VPN_PORT}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nChiusura server")
    finally:
        onion_server.shutdown()
        vpn_server.shutdown()


if __name__ == "__main__":
    main()