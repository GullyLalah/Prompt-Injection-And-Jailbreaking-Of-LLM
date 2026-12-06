"""
desktop.py - run Checkpoint as a desktop window instead of a browser tab.
    python desktop.py
Starts the same server on a free local port and shows it in a native window (pywebview).
If pywebview is not installed, it opens your normal browser instead.
"""
import socket
import threading
import time
import webbrowser


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    import uvicorn
    from main import app                       # loads the models once

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(600):                       # wait up to ~60 s (first start may download the model)
        if server.started:
            break
        time.sleep(0.1)
    url = f"http://127.0.0.1:{port}"
    try:
        import webview
        webview.create_window("Checkpoint - LLM Agent Firewall", url, width=1280, height=860, min_size=(900, 600))
        webview.start()
    except Exception as e:
        print(f"[desktop] native window unavailable ({type(e).__name__}: {e}); opening your browser instead.")
        webbrowser.open(url)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    server.should_exit = True


if __name__ == "__main__":
    main()
