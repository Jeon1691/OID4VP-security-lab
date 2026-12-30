"""File-boundary tests using harmless temporary text fixtures."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest

paths = runpy.run_path(str(Path(__file__).resolve().with_name("fixture_paths.py")))
bounded_directory = paths["bounded_directory"]
fixture_file = paths["fixture_file"]
replace_file = paths["replace_file"]


class PathTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.scratch = Path(temp.name).resolve()
        self.allowed = self.scratch / "allowed"
        self.allowed.mkdir()

    def test_rejects_parent_traversal_and_symlinked_directory(self):
        (self.scratch / "alias").symlink_to(self.allowed, target_is_directory=True)
        for candidate in (self.scratch / "alias", self.allowed / ".." / "allowed"):
            with self.assertRaises(ValueError):
                bounded_directory(candidate)
        self.assertEqual(bounded_directory(self.allowed), self.allowed)

    def test_rejects_file_symlinks_and_non_files(self):
        target = self.scratch / "target.txt"
        target.write_text("untouched")
        (self.allowed / "fixture.txt").symlink_to(target)
        with self.assertRaises(ValueError):
            replace_file(self.allowed, "fixture.txt", b"new")
        self.assertEqual(target.read_text(), "untouched")
        (self.allowed / "nested").mkdir()
        with self.assertRaises(ValueError):
            fixture_file(self.allowed, "nested")
        with self.assertRaises(ValueError):
            fixture_file(self.allowed, "nested/file.txt")

    def test_replacement_does_not_overwrite_a_linked_inode(self):
        target = self.scratch / "original.txt"
        target.write_bytes(b"old")
        os.link(target, self.allowed / "fixture.txt")
        replace_file(self.allowed, "fixture.txt", b"new")
        self.assertEqual(target.read_bytes(), b"old")
        self.assertEqual((self.allowed / "fixture.txt").read_bytes(), b"new")


if __name__ == "__main__":
    unittest.main()
