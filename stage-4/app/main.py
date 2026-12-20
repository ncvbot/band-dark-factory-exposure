"""Entry point: python -m app.main  (env PORT, DATA_DIR)."""
import gc
import os
import sys
import threading
import time

from . import routes_admin, routes_feed, routes_fleet, routes_plans, routes_ui  # noqa: F401  (register routes)
from . import warmup
from .app import App
from .server import serve


FREEZE_EVERY = 30.0       # seconds between freezes of what has survived


def settle_collector():
    """Cyclic collection for a large, long-lived heap: what was loaded is frozen (never scanned),
    young generations are small (a collection costs a few milliseconds, not hundreds), and what
    survives is frozen every FREEZE_EVERY seconds so that no collection ever has to scan the
    whole of the state."""
    gc.collect()
    gc.freeze()
    gc.set_threshold(5000, 10, 1000)
    gc.enable()

    def freeze_survivors():
        while True:
            time.sleep(FREEZE_EVERY)
            gc.freeze()
    threading.Thread(target=freeze_survivors, daemon=True).start()


def main():
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/data")
    gc.disable()                    # replaying the journal builds millions of records that live on
    app = App(data_dir)
    settle_collector()
    warmup.start(app)
    sys.stdout.write(f"exposure listening on {port}, state in {data_dir}\n")
    sys.stdout.flush()
    serve(app, port)


if __name__ == "__main__":
    main()
