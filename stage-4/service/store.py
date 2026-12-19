"""Append-only journal on disk (spec §2: every response stays true after a crash).

One JSON line per accepted record; each append is flushed and fsynced before the
response is sent. A torn last line (crash mid-write) was never acknowledged and is
dropped on load. Reset and import replace the file atomically.
"""

import json
import os


class Journal:
    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self.path = os.path.join(directory, "journal.jsonl")
        self._f = None

    def load(self):
        """Return the stored records, truncating any torn tail."""
        records = []
        if not os.path.exists(self.path):
            return records
        good = 0
        with open(self.path, "rb") as f:
            data = f.read()
        pos = 0
        while pos < len(data):
            nl = data.find(b"\n", pos)
            if nl < 0:
                break
            try:
                records.append(json.loads(data[pos:nl].decode("utf-8")))
            except (ValueError, UnicodeDecodeError):
                break
            pos = nl + 1
            good = pos
        if good != len(data):
            with open(self.path, "r+b") as f:
                f.truncate(good)
                f.flush()
                os.fsync(f.fileno())
        return records

    def _open(self):
        if self._f is None:
            fresh = not os.path.exists(self.path)
            self._f = open(self.path, "ab")
            if fresh:
                self._fsync_dir()
        return self._f

    def _fsync_dir(self):
        dfd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def append(self, record):
        f = self._open()
        f.write(json.dumps(record, separators=(",", ":")).encode("utf-8") + b"\n")
        f.flush()
        os.fsync(f.fileno())

    def replace(self, records):
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as f:
            for r in records:
                f.write(json.dumps(r, separators=(",", ":")).encode("utf-8") + b"\n")
            f.flush()
            os.fsync(f.fileno())
        if self._f is not None:
            self._f.close()
            self._f = None
        os.replace(tmp, self.path)
        self._fsync_dir()
