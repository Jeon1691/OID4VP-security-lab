"""Local TLS transport tests only; no conformance server, wallet or suite is used."""
import contextlib
import http.server
import importlib.util
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.error

SUITE = Path(__file__).resolve().parents[1]


def load_script(name, relative_path):
    spec = importlib.util.spec_from_file_location(name, SUITE / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RedirectHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/done")
        else:
            self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        # Keep the expected local connection failures out of unittest output.
        return None


@contextlib.contextmanager
def serve_tls(cert, key, handler, *, standin=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    if standin is None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    else:
        server = standin.TlsThreadingServer(("127.0.0.1", 0), handler, context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def certificate(directory, name):
    cert, key = directory / f"{name}.cert.pem", directory / f"{name}.key.pem"
    # Mirrors the local nginx image's self-signed certificate format.
    subprocess.run(
        ["openssl", "req", "-x509", "-nodes", "-days", "1", "-newkey", "rsa:2048",
         "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )
    return cert, key


class ClientTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.driver = load_script("oidf_driver", "driver/run_plan.py")
        cls.standin = load_script("oidf_standin", "standin/standin.py")
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.cert, cls.key = certificate(Path(temporary.name), "trusted")
        cls.other, _ = certificate(Path(temporary.name), "other")

    def test_clients_verify_ca_hostname_and_never_follow_redirects(self):
        with serve_tls(self.cert, self.key, RedirectHandler) as port:
            for module in (self.driver, self.standin):
                with self.subTest(client=module.__name__):
                    opener = module.suite_opener(self.cert)
                    with opener.open(f"https://localhost:{port}/done", timeout=3) as response:
                        self.assertEqual(response.status, 200)
                    with self.assertRaises(urllib.error.URLError) as wrong_host:
                        opener.open(f"https://127.0.0.1:{port}/done", timeout=3)
                    self.assertIsInstance(wrong_host.exception.reason, ssl.SSLCertVerificationError)
                    untrusted_opener = module.suite_opener(self.other)
                    with self.assertRaises(urllib.error.URLError) as untrusted:
                        untrusted_opener.open(f"https://localhost:{port}/done", timeout=3)
                    self.assertIsInstance(untrusted.exception.reason, ssl.SSLCertVerificationError)
                    with self.assertRaises(urllib.error.HTTPError) as redirect:
                        opener.open(f"https://localhost:{port}/redirect", timeout=3)
                    with redirect.exception as response:
                        self.assertEqual(response.code, 302)

    def test_standin_error_body_has_explicit_browser_controls(self):
        opener = self.standin.suite_opener(self.cert)
        with serve_tls(self.cert, self.key, self.standin.Handler, standin=self.standin) as port:
            with self.assertRaises(urllib.error.HTTPError) as result:
                opener.open(f"https://localhost:{port}/unknown", timeout=3)
            with result.exception as response:
                self.assertEqual(response.code, 404)
                self.assertEqual(response.headers["Content-Type"], "text/plain")
                self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
                self.assertIn("default-src 'none'", response.headers["Content-Security-Policy"])
                self.assertEqual(response.read(), b"not found")


if __name__ == "__main__":
    unittest.main()
