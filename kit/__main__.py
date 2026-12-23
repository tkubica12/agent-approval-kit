"""Local WSGI entry point; use a private network behind an HTTPS reverse proxy."""

import threading

from waitress import create_server

from . import create_app


def main():
    app = create_app()
    server = create_server(app, host="0.0.0.0", port=8080, max_request_body_size=32768)
    worker = threading.Thread(target=server.run, daemon=True)
    worker.start()
    try:
        while worker.is_alive():
            worker.join(timeout=120)
            if worker.is_alive():
                app.extensions["approval_state"].cleanup()
        raise RuntimeError("HTTP server stopped")
    finally:
        server.close()


if __name__ == "__main__":
    main()
