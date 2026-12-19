"""Entry point: python -m app.main  (env PORT, DATA_DIR)."""
import gc
import os
import sys

from . import routes_admin, routes_feed, routes_fleet, routes_plans, routes_ui  # noqa: F401  (register routes)
from .app import App
from .server import serve


def main():
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/data")
    gc.disable()                    # replaying the journal builds millions of records that live on
    app = App(data_dir)
    gc.collect()
    gc.freeze()                     # what is loaded now is not scanned again
    gc.set_threshold(50000, 20, 100)
    gc.enable()
    sys.stdout.write(f"exposure listening on {port}, state in {data_dir}\n")
    sys.stdout.flush()
    serve(app, port)


if __name__ == "__main__":
    main()
