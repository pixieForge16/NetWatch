import logging
import threading
from werkzeug.serving import make_server
from config import HOST, PORT
from logging_config import configure_logging
from netwatch.app import create_app

def main():
    logger = configure_logging()
    app = create_app()
    monitor = app.extensions["traffic_monitor"]
    discovery = app.extensions["discovery_manager"]
    diagnostics = app.extensions["diagnostics_manager"]
    monitor.start()
    server = make_server(HOST, PORT, app, threaded=True)
    worker = threading.Thread(target=server.serve_forever, name="netwatch-local-http", daemon=False)
    worker.start()
    address, port = server.server_address[:2]
    url = f"http://{address}:{port}"
    try:
        import webview
        window = webview.create_window("NETWATCH", url, min_size=(960, 640), text_select=True)
        webview.start(debug=False)
    except Exception:
        logger.exception("Unable to launch NETWATCH desktop window")
        raise
    finally:
        server.shutdown()
        worker.join(timeout=5)
        server.server_close()
        monitor.stop()
        discovery.stop()
        diagnostics.stop()

if __name__ == "__main__":
    main()
