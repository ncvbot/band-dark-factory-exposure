"""The application core: one lock, the state, and its journal.

Every request runs under `lock`. A change is journaled first, then applied; the server flushes the
journal to disk (callers waiting together share one flush) before it answers, so a process killed at any moment never loses an answer it has given.
"""
import threading

from . import snapshot
from .state import State
from .store import Journal


class App:
    def __init__(self, data_dir: str):
        self.lock = threading.Lock()
        self.state = State()
        self.journal = Journal(data_dir)
        self._replay(self.journal.load())

    # -- startup ------------------------------------------------------------------------
    def _replay(self, records):
        for rec in records:
            ev = rec.get("ev")
            if ev is not None:
                self._apply(ev)
            entry = rec.get("idem")
            if entry is not None:
                self.state.idem[(entry[0], entry[1])] = [entry[2], entry[3], entry[4]]

    def _apply(self, ev: dict):
        if ev["op"] == "reset":
            self.state.reset_to(ev["fixture"])
        elif ev["op"] == "import":
            snapshot.restore(self.state, ev["doc"])
        else:
            self.state.apply(ev)

    # -- changes (call with the lock held) --------------------------------------------------
    def commit(self, ev, idem=None):
        """Journal `ev` (and an idempotency entry), then apply them."""
        self.journal.append({"ev": ev, "idem": idem})
        if ev is not None:
            self.state.apply(ev)
        if idem is not None:
            self.state.idem[(idem[0], idem[1])] = [idem[2], idem[3], idem[4]]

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
