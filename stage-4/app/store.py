"""Durable journal: one JSON record per line, flushed to disk before any answer.

A record is {"ev": <state event or null>, "idem": [scope, key, fingerprint, status, body] or null}.
A record torn by a kill is dropped when the journal is opened: its answer was never sent.
"""
import json
import os
import threading


class Journal:
    FILE = "journal.log"

    def __init__(self, data_dir: str):
        self.dir = data_dir
        self.path = os.path.join(data_dir, self.FILE)
        os.makedirs(data_dir, exist_ok=True)
        self.fd = None
        self.records = 0
        self.written = 0            # records written (under the application lock)
        self.durable = 0            # records known to be flushed to disk
        self.sync_lock = threading.Lock()

    # -- reading -----------------------------------------------------------------
    def load(self):
        """Yield every complete record in order (one at a time, not all in memory); when the
        records are used up, cut off a torn tail and open the journal for appends."""
        good = 0
        count = 0
        if os.path.exists(self.path):
            with open(self.path, "rb") as handle:
                for line in handle:
                    if not line.endswith(b"\n"):
                        break
                    try:
                        record = json.loads(line)
                    except ValueError:
                        break
                    good += len(line)
                    count += 1
                    yield record
            if good != os.path.getsize(self.path):
                with open(self.path, "r+b") as handle:
                    handle.truncate(good)
                    handle.flush()
                    os.fsync(handle.fileno())
        self.records = count
        self._open()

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
        """Write one record (call with the application lock held). It is not durable until
        `sync(written)` returns; the server answers only after that."""
        data = self._encode(record)
        view = memoryview(data)
        while view:
            written = os.write(self.fd, view)
            view = view[written:]
        self.records += 1
        self.written += 1

    def sync(self, upto: int) -> None:
        """Return once record number `upto` is on disk. Callers that wait together share one
        flush: the first flushes everything written so far, the others find it done."""
        if self.durable >= upto:
            return
        with self.sync_lock:
            if self.durable >= upto:
                return
            target = self.written
            os.fdatasync(self.fd)
            if target > self.durable:
                self.durable = target

    def replace(self, record: dict) -> None:
        """Atomically make the journal hold only `record` (reset and import)."""
        self.replace_records([record])

    def replace_records(self, records) -> None:
        """Atomically make the journal hold exactly these records."""
        with self.sync_lock:
            tmp = self.path + ".tmp"
            with open(tmp, "wb") as handle:
                for record in records:
                    handle.write(self._encode(record))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
            self._sync_dir()
            self._open()
            self.records = len(records)
            self.written += 1
            self.durable = self.written

    def lines(self) -> list:
        """The records as the raw JSON text of each line (call with the application lock held)."""
        if not os.path.exists(self.path):
            return []
        with open(self.path, "rb") as handle:
            return [line.rstrip(b"\n") for line in handle]

    def records_text(self) -> bytes:
        """The records as a JSON list, made without taking the lines apart (call with the lock held)."""
        if not os.path.exists(self.path):
            return b"[]"
        with open(self.path, "rb") as handle:
            return b"[" + handle.read().rstrip(b"\n").replace(b"\n", b",") + b"]"
