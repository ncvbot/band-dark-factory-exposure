"""Durable journal: one JSON record per line, flushed to disk before any answer.

A record is {"ev": <state event or null>, "idem": [scope, key, fingerprint, status, body] or null}.
A record torn by a kill is dropped when the journal is opened: its answer was never sent.
"""
import json
import os


class Journal:
    FILE = "journal.log"

    def __init__(self, data_dir: str):
        self.dir = data_dir
        self.path = os.path.join(data_dir, self.FILE)
        os.makedirs(data_dir, exist_ok=True)
        self.fd = None
        self.records = 0

    # -- reading -----------------------------------------------------------------
    def load(self):
        """Every complete record in order; cuts off a torn tail, then opens for appends."""
        records = []
        good = 0
        if os.path.exists(self.path):
            with open(self.path, "rb") as handle:
                for line in handle:
                    if not line.endswith(b"\n"):
                        break
                    try:
                        records.append(json.loads(line))
                    except ValueError:
                        break
                    good += len(line)
            if good != os.path.getsize(self.path):
                with open(self.path, "r+b") as handle:
                    handle.truncate(good)
                    handle.flush()
                    os.fsync(handle.fileno())
        self.records = len(records)
        self._open()
        return records

    def _open(self):
        if self.fd is not None:
            os.close(self.fd)
        existed = os.path.exists(self.path)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        if not existed:
            self._sync_dir()

    def _sync_dir(self):
        dir_fd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    # -- writing -----------------------------------------------------------------
    @staticmethod
    def _encode(record: dict) -> bytes:
        return json.dumps(record, separators=(",", ":")).encode("utf-8") + b"\n"

    def append(self, record: dict) -> None:
        """Write one record and make it durable before returning."""
        data = self._encode(record)
        view = memoryview(data)
        while view:
            written = os.write(self.fd, view)
            view = view[written:]
        os.fdatasync(self.fd)
        self.records += 1

    def replace(self, record: dict) -> None:
        """Atomically make the journal hold only `record` (reset and import)."""
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as handle:
            handle.write(self._encode(record))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.path)
        self._sync_dir()
        self._open()
        self.records = 1
