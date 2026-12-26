"""Offline driver regressions. Exercise recorded C3/C4 data without editing the evidence."""
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zlib

DRIVER = Path(__file__).resolve().parents[1] / "driver" / "run_plan.py"
spec = importlib.util.spec_from_file_location("run_plan", DRIVER)
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
ARCHIVE = Path("evidence/oidf/20261125T044623Z-61dbb05")
PLAIN_TEXT = "text/plain"


class DriverTests(unittest.TestCase):
    def test_png_font_wrapping_blank_lines_and_non_ascii_fallback(self):
        # Compare scanlines, not compressed bytes, so a different zlib build is harmless.
        lines = ["".join(chr(i) for i in range(32, 127)) + "abc" * 9, "", "ⓐ"]
        text = "\n".join(lines)
        png = io.BytesIO(driver.render_png(lines, text))
        self.assertEqual(png.read(8), driver.PNG_SIGNATURE)
        chunks = {}
        while chunk_header := png.read(8):
            length, kind = struct.unpack(">I4s", chunk_header)
            chunks[kind] = png.read(length)
            self.assertEqual(struct.unpack(">I", png.read(4))[0], zlib.crc32(kind + chunks[kind]))
        self.assertEqual(chunks[b"iTXt"], b"Description" + bytes(5) + text.encode())
        pixels = zlib.decompress(chunks[b"IDAT"])
        self.assertEqual(hashlib.sha256(pixels).hexdigest(),
                         "53763f116ce0327e351f0b3e9fd52f0c7349092ab5cc59ce8d9f42780b59c151")

    def test_suite_api_distinguishes_absent_raw_and_json_bodies(self):
        for body, expected in [(None, None), (b"", b""), (b"raw", b"raw"), ({"a": 1}, b'{"a": 1}')]:
            with self.subTest(body=body), patch.object(driver, "suite_open") as send:
                send.return_value = io.BytesIO(b'{"ok": true}')
                self.assertEqual(driver.suite_api("POST", "/test", body, PLAIN_TEXT), {"ok": True})
                req = send.call_args.args[0]
                self.assertEqual(req.data, expected)
                self.assertEqual(req.get_header("Content-type"), None if body is None else PLAIN_TEXT)

    def test_first_complete_response_header_in_log(self):
        def compact(header):
            return driver.b64u(json.dumps(header).encode()) + ".a.b.c.d"

        log = [{"number": 1, "malformed": "ey.a.b.c.d", "partial": compact({"enc": "a"})}]
        self.assertIsNone(driver.response_jwe_header(log))
        fields = {"alg": "a", "enc": "b", "kid": "first"}
        log += [{"value": compact({**fields, "epk": {}, "extra": True})},
                {"value": compact({"enc": "second", "epk": {}})}]
        self.assertEqual(driver.response_jwe_header(log), fields)

    def test_summaries_match_archived_plans(self):
        source = driver.ROOT / ARCHIVE
        with tempfile.TemporaryDirectory() as tmp, patch.object(driver, "ROOT", Path(tmp).resolve()):
            run = driver.ROOT / ARCHIVE
            for key in driver.PLANS:
                (run / key).mkdir(parents=True)
                for name in (driver.MANIFEST_FILENAME, driver.RESULTS_FILENAME):
                    shutil.copyfile(source / key / name, run / key / name)
            with contextlib.redirect_stdout(io.StringIO()):
                driver.cmd_summarize(SimpleNamespace(run_dir=run))
            for name in ("summary.md", driver.RESULTS_FILENAME):
                self.assertEqual((run / name).read_bytes(), (source / name).read_bytes())


class ModuleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        (self.out / "logs").mkdir()
        self.endpoint = driver.SUITE + "/authorize"
        self.session = {"authorization_request": self.endpoint + "?request=1", "session_id": "s",
                        "client_id": "client", "result_uri": "/result"}
        self.lab = Mock(port=18444, last_tls={"version": "TLSv1.3"})
        self.lab.request.side_effect = [(201, json.dumps(self.session)), (200, b'{"state":"consumed"}')]
        self.runner = {"exposed": {"authorization_endpoint": self.endpoint}}
        self.info = {"status": "FINISHED", "result": "REVIEW"}

    def run_happy_flow(self, states, responses):
        issuer = json.loads((driver.FIXTURES / "lab_issuer.jwk").read_text())
        response = SimpleNamespace(url=self.session["authorization_request"], status=200)
        with patch.object(driver, "suite_api", side_effect=responses) as api, \
                patch.object(driver, "wait_state", side_effect=states), \
                patch.object(driver, "suite_open", return_value=contextlib.nullcontext(response)):
            record = driver.run_module(driver.MODULE_PREFIX + "happy-flow", "p", self.lab, self.out, issuer)
            return record, api

    def test_waiting_for_screenshot_uploads_the_saved_png(self):
        record, api = self.run_happy_flow(
            ["WAITING", "WAITING", "FINISHED"],
            [{"id": "t"}, self.runner, {"browser": {"uploadsRequired": 1}},
             [{"upload": "slot"}], None, self.info, []])
        png = (self.out / record["screenshot"]).read_bytes()
        api.assert_any_call("POST", "/api/log/t/images/slot", b"data:image/png;base64," + base64.b64encode(png),
                            PLAIN_TEXT)
        self.assertEqual(record["lab_result"], {"state": "consumed"})
        self.assertEqual(record["final_state"], "FINISHED")
        self.assertTrue(record["as_expected"])
        self.assertEqual(json.loads((self.out / record["log"]).read_text()), [])

    def test_waiting_without_upload_stops_runner(self):
        record, api = self.run_happy_flow(
            ["WAITING", "WAITING", "INTERRUPTED"],
            [{"id": "t"}, self.runner, {}, None, {"result": "FAILED"}, []])
        api.assert_any_call("DELETE", "/api/runner/t")
        self.assertNotIn("screenshot", record)
        self.assertEqual(record["final_state"], "INTERRUPTED")
        self.assertFalse(record["as_expected"])

    def test_already_finished_module_does_not_start_a_session(self):
        record, _ = self.run_happy_flow(["FINISHED"], [{"id": "t"}, self.runner, self.info, []])
        self.lab.request.assert_not_called()
        self.assertIn("did not wait", record["note"])

    def test_unexpected_authorization_destination_is_rejected(self):
        self.runner["exposed"]["authorization_endpoint"] += "/other"
        with self.assertRaisesRegex(SystemExit, "lab authorization_request"):
            self.run_happy_flow(["WAITING"], [{"id": "t"}, self.runner])


if __name__ == "__main__":
    unittest.main()
