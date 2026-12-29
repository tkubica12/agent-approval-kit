"""WSGI entry point for Azure Container Apps Express and local Docker."""

import os
import threading

from waitress import create_server

from . import create_app
from .store import BlobStore


def bind_host():
    return (os.getenv("KIT_BIND") or "0.0.0.0").strip() or "0.0.0.0"


def listen_port():
    raw = (os.getenv("KIT_PORT") or "").strip() or (os.getenv("PORT") or "").strip() or "8080"
    port = int(raw)
    if not 1 <= port <= 65535:
        raise ValueError("Listen port must be between 1 and 65535")
    return port


def cleanup_interval(store):
    raw = os.getenv("KIT_CLEANUP_INTERVAL_SECONDS")
    if raw is None or not raw.strip():
        return 0 if isinstance(store, BlobStore) else 86400
    seconds = int(raw.strip())
    if seconds < 0:
        raise ValueError("Cleanup interval must be non-negative")
    return seconds


def main():
    app = create_app()
    state = app.extensions["approval_state"]
    interval = cleanup_interval(state.store)
    server = create_server(app, host=bind_host(), port=listen_port(), threads=8, max_request_body_size=32768)
    try:
        if interval == 0:
            server.run()
            return
        worker = threading.Thread(target=server.run, daemon=True)
        worker.start()
        while worker.is_alive():
            worker.join(timeout=interval)
            if worker.is_alive():
                state.cleanup()
        raise RuntimeError("HTTP server stopped")
    finally:
        server.close()


if __name__ == "__main__":
    main()
