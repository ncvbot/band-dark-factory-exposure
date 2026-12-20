"""Idle-time preparation of the summaries of past days.

A summary of a past day costs a few milliseconds to derive (it is cached afterwards). While no
request has arrived for a moment, this thread derives the missing ones one day at a time, each
under the lock for only that long, so that a burst of reads of many different days finds them
ready. Anything a change makes stale is forgotten by the state and derived again the same way.
"""
import threading
import time

from . import moments

IDLE = 0.1          # seconds without a request before preparing
LOOKBACK = 400      # days before the highest day that are prepared
PAUSE = 0.01


def next_missing(state):
    low = max(state.floor, state.day - LOOKBACK)
    for day in range(state.day - 1, low - 1, -1):
        if (day, None) not in state.summaries:
            return day
    return None


def run(app):
    while True:
        time.sleep(PAUSE)
        if time.monotonic() - app.last_request < IDLE:
            continue
        if not app.lock.acquire(timeout=0.005):
            continue
        try:
            state = app.state
            day = next_missing(state)
            if day is not None:
                moments.summary(state, day, None)
        except Exception:
            time.sleep(1)
        finally:
            app.lock.release()


def start(app):
    threading.Thread(target=run, args=(app,), daemon=True).start()
