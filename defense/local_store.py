"""Open operator-owned SQLite state with private defaults."""

import os
import sqlite3
import stat


def connect_local_store(path, *, timeout=5):
    """Create private files and preserve existing state and access modes."""
    location = os.fspath(path)
    if location not in ("", ":memory:", b"", b":memory:"):
        try:
            fd = os.open(location, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            # The containing directory remains under operator control.
            if not stat.S_ISREG(os.stat(location, follow_symlinks=False).st_mode):
                raise OSError("local database path must be a regular file") from None
        else:
            os.close(fd)
    db = sqlite3.connect(location, timeout=timeout, isolation_level=None)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
    except sqlite3.Error:
        db.close()
        raise
    return db
