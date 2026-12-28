"""Check the default permissions and compatibility of local database state."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from defense.local_store import connect_local_store


class LocalStoreTests(unittest.TestCase):
    def test_new_file_is_private_and_existing_data_stays_available(self):
        with TemporaryDirectory() as name:
            path = Path(name) / "pilot.db"
            original = os.umask(0o022)
            try:
                db = connect_local_store(path)
            finally:
                os.umask(original)
            try:
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(db.execute("PRAGMA trusted_schema").fetchone(), (0,))
                db.execute("CREATE TABLE review (id INTEGER)")
                db.execute("INSERT INTO review VALUES (1)")
            finally:
                db.close()

            db = connect_local_store(path)
            try:
                self.assertEqual(db.execute("SELECT id FROM review").fetchall(), [(1,)])
            finally:
                db.close()

    def test_database_final_component_must_be_a_regular_file(self):
        with TemporaryDirectory() as name:
            path = Path(name) / "link.db"
            path.symlink_to(Path(name) / "other.db")
            with self.assertRaises(OSError):
                connect_local_store(path)
