"""Exercise fixture downloads with local bytes in place of network responses."""
import hashlib
import io
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


class FixtureFetchTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.out = Path(scratch.name) / "sources"
        self.fixture = runpy.run_path(str(Path(__file__).with_name("ecdh_es_fixtures.py")))
        self.argv = ["ecdh_es_fixtures.py", "fetch", str(self.out)]
        self.raw = b"pinned fixture source\n"
        self.url = "https://example.invalid/source"
        self.name = "source.txt"
        self.fixture["SOURCES"].clear()
        self.fixture["SOURCES"][self.name] = (self.url, hashlib.sha256(self.raw).hexdigest())

    def test_publishes_exact_bytes_only_in_a_new_directory(self):
        with patch("urllib.request.urlopen", return_value=io.BytesIO(self.raw)) as request:
            self.fixture["main"](self.argv)
            with self.assertRaises(FileExistsError):
                self.fixture["main"](self.argv)
            request.assert_called_once_with(self.url)
        self.assertEqual((self.out / self.name).read_bytes(), self.raw)
        self.assertEqual(self.fixture["read_pinned"](self.out, self.name), self.raw.decode())

    def test_mismatched_download_is_never_published(self):
        with patch("urllib.request.urlopen", return_value=io.BytesIO(b"changed")):
            with self.assertRaisesRegex(SystemExit, "did not match the pinned digest"):
                self.fixture["main"](self.argv)
        self.assertEqual(list(self.out.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
