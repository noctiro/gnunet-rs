"""Serve a small official GNS REST fixture over private simulator HTTPS."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import ssl
from threading import Thread


ANSWERS = {
    "record.gnu": (200, [{
        "record_type": "A", "value": "192.0.2.17", "absolute_expiration": -1,
        "is_relative_expiration": False, "is_maintenance": False, "is_private": False,
        "is_supplemental": False, "is_shadow": False,
    }]),
    "empty.gnu": (200, []),
    "missing.gnu": (404, []),
}


def endpoint(name):
    return f"/gns/{name}?record_type=A"


@contextmanager
def https_fixture(run, log, scratch):
    ca, key, csr, cert, extensions = (scratch / name for name in
                                     ("ca.pem", "server.key", "server.csr", "server.pem", "server.ext"))
    openssl = "/usr/bin/openssl"
    run(log, openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
        "-subj", "/CN=GNUnet simulator fixture CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", scratch / "ca.key", "-out", ca)
    run(log, openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
        "-subj", "/CN=127.0.0.1", "-keyout", key, "-out", csr)
    extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                          "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n", encoding="utf-8")
    run(log, openssl, "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", scratch / "ca.key",
        "-CAcreateserial", "-sha256", "-days", "1", "-extfile", extensions, "-out", cert)

    requests = []
    responses = {endpoint(name): (name, status, records) for name, (status, records) in ANSWERS.items()}

    class Request(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            if self.path not in responses or self.headers.get("Accept") != "application/json":
                self.send_error(400)
                return
            name, status, records = responses[self.path]
            data = json.dumps({"record_name": name, "data": records}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt, *args):
            print("GNS HTTPS: " + (fmt % args), file=log, flush=True)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)

    class FixtureServer(HTTPServer):
        def get_request(self):
            connection, address = super().get_request()
            try:
                connection.settimeout(2)
                return context.wrap_socket(connection, server_side=True), address
            except OSError:
                connection.close()
                raise

    with FixtureServer(("127.0.0.1", 0), Request) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1})
        worker.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}", ca
        finally:
            server.shutdown()
            worker.join()
    if requests != list(responses):
        raise RuntimeError(f"Unexpected GNS HTTPS requests: {requests!r}")
