#!/usr/bin/env python3
import os
import signal
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _force_shutdown(signum, frame):
    print("\n  Shutting down...", flush=True)
    os._exit(0)


signal.signal(signal.SIGINT, _force_shutdown)

from argus.web.app import create_app

app = create_app()

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    print("\n  argus.ai Web UI starting...")
    print(f"  Open http://0.0.0.0:{port} in your browser\n")
    app.run(host="0.0.0.0", port=port, debug=True, use_reloader=True, threaded=True)
