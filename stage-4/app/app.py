"""The application core: one lock, the state, and its journal.

Every request runs under `lock`. A change is journaled first, then applied; the server flushes the
journal to disk (callers waiting together share one flush) before it answers, so a process killed at any moment never loses an answer it has given.
"""
import hashlib
import threading
import time

from . import snapshot
from .state import State
from .store import Journal


class App:
    def __init__(self, data_dir: str):
        self.lock = threading.Lock()
        self.last_request = time.monotonic()      # read by the idle-time warm-up (warmup.py)
        self.state = State()
        self.journal = Journal(data_dir)
        self._replay(self.journal.load())

    # -- startup ------------------------------------------------------------------------
    def _replay(self, records):
        self.replay_into(self.state, records)

    # -- changes (call with the lock held) --------------------------------------------------
    def commit(self, ev, idem=None):
        """Journal `ev` (and an idempotency entry), then apply them."""
        self.journal.append({"ev": ev, "idem": idem})
        if ev is not None:
            self.state.apply(ev)
        if idem is not None:
            self.state.idem[(idem[0], idem[1])] = [idem[2], idem[3], idem[4]]

    def replay_into(self, state, records):
        """Apply logged records (as the journal holds them) to `state`."""
        state.replaying = True          # scans are settled once at the end, not one by one
        for rec in records:
            if not isinstance(rec, dict) or set(rec) - {"ev", "idem"}:
                raise ValueError("not a record")
            ev = rec.get("ev")
            if ev is not None:
                if ev["op"] == "reset":
                    state.finish_replay()
                    state.reset_to(ev["fixture"])
                    state.replaying = True
                elif ev["op"] == "import":
                    state.finish_replay()
                    snapshot.restore(state, ev["doc"])
                else:
                    state.apply(ev)
            entry = rec.get("idem")
            if entry is not None:
                if not (isinstance(entry, list) and len(entry) == 5):
                    raise ValueError("not an idempotency entry")
                state.idem[(entry[0], entry[1])] = [entry[2], entry[3], entry[4]]
        state.finish_replay()

    def replace_with_log(self, records):
        """Import of this service's own export: replay the records on a fresh state, and when
        they all apply, make them the journal."""
        scratch = State()
        self.replay_into(scratch, records)
        self.journal.replace_records(records)
        self.state = scratch

    def export_bytes(self) -> bytes:
        """The journal as a document: the records and a digest of them."""
        body = self.journal.records_text()
        return b"".join((b'{"format":"exposure-log","version":5,"digest":"',
                         hashlib.sha256(body).hexdigest().encode("ascii"), b'","records":',
                         body, b"}"))

    def replace_all(self, ev: dict):
        """Reset or import: the journal becomes this one event."""
        # Validate by applying to a scratch state first so a bad event never reaches the disk.
        scratch = State()
        if ev["op"] == "reset":
            scratch.reset_to(ev["fixture"])
        else:
            snapshot.restore(scratch, ev["doc"])
        self.journal.replace({"ev": ev, "idem": None})
        self.state = scratch
