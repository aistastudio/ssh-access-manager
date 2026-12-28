"""Synthetic marker reads for the disposable interruption controller."""
import importlib.util
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch


if any(importlib.util.find_spec(name) is None for name in ("fcntl", "pwd")):
    raise unittest.SkipTest("receipt interruption controller requires fcntl and pwd")

SPEC = importlib.util.spec_from_file_location(
    "receipt_interruption",
    Path(__file__).resolve().parents[1] / "scripts/fixtures/receipt_interruption.py",
)
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)

MARKER_PATH = Path("/fixture/synthetic-marker.json")
MARKER = b'{"phase":"committed","plan_digest":"' + b"a" * 64 + b'"}\n'


def marker_entry(**changes):
    fields = dict(st_dev=1, st_ino=10, st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o644,
                  st_nlink=1, st_size=len(MARKER), st_mtime_ns=100, st_ctime_ns=200)
    fields.update(changes)
    return fixture.identity(SimpleNamespace(**fields))


class CommittedMarker(unittest.TestCase):
    def assert_conflict(self):
        with self.assertRaises(SystemExit) as error:
            fixture.verify_committed_marker(MARKER_PATH, MARKER, marker_entry())
        self.assertEqual(error.exception.code, 24)

    def test_accepts_ctime_change_from_publication(self):
        published = marker_entry(st_ctime_ns=300)
        with patch.object(fixture, "read_file", return_value=(MARKER, published)) as read:
            self.assertEqual(fixture.verify_committed_marker(MARKER_PATH, MARKER, marker_entry()), published)
        read.assert_called_once_with(MARKER_PATH, 0, 0o644, 4096)

    def test_rejects_same_length_changed_bytes_with_unchanged_metadata(self):
        foreign = MARKER.replace(b"a" * 64, b"b" * 64)
        with patch.object(fixture, "read_file", return_value=(foreign, marker_entry())):
            self.assert_conflict()

    def test_rejects_independent_inode_and_mtime_changes_with_unchanged_bytes(self):
        for field, value in (("st_ino", 11), ("st_mtime_ns", 101)):
            with self.subTest(field=field), patch.object(
                fixture, "read_file", return_value=(MARKER, marker_entry(**{field: value})),
            ):
                self.assert_conflict()

    def test_rejects_unsafe_reads(self):
        for error in (FileNotFoundError, PermissionError, ValueError):
            with self.subTest(error=error.__name__), patch.object(fixture, "read_file", side_effect=error):
                self.assert_conflict()
