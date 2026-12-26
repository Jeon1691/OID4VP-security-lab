"""Local stand-in regressions. No running suite is needed."""
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / "standin" / "standin.py"
spec = importlib.util.spec_from_file_location("oidf_standin", SCRIPT)
standin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(standin)


class StandinTests(unittest.TestCase):
    def test_ca_and_leaf_key_usage(self):
        pki = standin.Pki(("localhost",))
        for cert, ca in ((pki.ca, True), (pki.leaf, False), (pki.tls, False), (pki.iss_cert, False)):
            with self.subTest(subject=cert.subject):
                usage = cert.extensions.get_extension_for_class(standin.x509.KeyUsage)
                self.assertTrue(usage.critical)
                self.assertEqual(usage.value.digital_signature, not ca)
                self.assertEqual(usage.value.key_cert_sign, ca)
                self.assertEqual(usage.value.crl_sign, ca)

    def test_api_preserves_empty_raw_and_json_requests(self):
        cases = [
            (None, standin.JSON, None, None),
            (b"data:image/png;base64,AA==", standin.PLAIN_TEXT, b"data:image/png;base64,AA==", "text/plain"),
            ({"plan": "plain"}, standin.JSON, b'{"plan": "plain"}', "application/json"),
        ]
        for body, ctype, data, header in cases:
            with self.subTest(body=body), patch.object(standin, "suite_open") as opened:
                opened.return_value = io.BytesIO(b'{"ok": true}')
                self.assertEqual(standin.api("POST", "/api/test", body, ctype), {"ok": True})
                request = opened.call_args.args[0]
                self.assertEqual(request.data, data)
                self.assertEqual(request.get_header("Content-type"), header)

    def test_post_uses_stored_redirect_only_for_positive_modules(self):
        redirect = "https://host.docker.internal:18443/done/server-generated"
        cases = [
            ("happy-flow", redirect, 200, json.dumps({"redirect_uri": redirect}).encode()),
            ("happy-flow", None, 200, b"{}"),
            ("invalid", redirect, 400, b'{"error":"invalid_request"}'),
        ]
        for module, uri, status, body in cases:
            session = {"module": module, "redirect_uri": uri}
            handler = Mock(path="/response/session", headers={}, rfile=io.BytesIO())
            with (self.subTest(module=module, redirect=uri),
                  patch.dict(standin.SESSIONS, {"session": session}),
                  patch.object(standin, "CAPTURES", [])):
                standin.Handler.do_POST(handler)
                handler._send.assert_called_once_with(status, body, "application/json")


if __name__ == "__main__":
    unittest.main()
