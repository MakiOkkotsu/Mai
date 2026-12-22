"""MAI's starting point: run this file (or MAI.exe) to open the app.

Note to self, the big picture:
  MAI is really two pieces running together on this computer.
    1. A small web server (FastAPI + uvicorn, see mai/server.py) that does the real work:
       talking to NIST, reading/writing the encrypted database, building exports.
    2. A desktop window (pywebview, which uses Microsoft Edge WebView2) that simply shows
       the dashboard page served by that web server.
  This file starts piece 1 in the background, waits until it's ready, then opens piece 2.
  The server only listens on 127.0.0.1, which means "this computer only".
"""

import socket
import sys
import threading
import time
from pathlib import Path
from tkinter import messagebox

import uvicorn
import webview

# 127.0.0.1 is the "loopback" address: only programs on this same computer can reach it.
# Never change this to 0.0.0.0, that would let other devices on the network connect.
HOST = "127.0.0.1"
PREFERRED_PORT = 8000


def resource_path(relative: str) -> Path:
    """Find a bundled file (like the icon) both when running from source and from MAI.exe.

    When PyInstaller builds MAI.exe, it unpacks files into a temporary folder and stores
    that folder's path in sys._MEIPASS. When I run desktop.py directly, that doesn't exist,
    so I fall back to the folder this file is in.
    """
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / relative


def _bind_exclusive(port: int) -> socket.socket:
    """Open a listening socket on 127.0.0.1 that no other program can share."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # SO_EXCLUSIVEADDRUSE is a Windows option. Without it, another program could sneak onto
    # the same port and intercept MAI's traffic. With it, Windows refuses them.
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    try:
        sock.bind((HOST, port))
    except OSError:
        # Port is taken: close our half-made socket before passing the error on.
        sock.close()
        raise
    sock.listen(128)  # 128 = how many connections may wait in line; plenty for one user
    return sock


def open_listening_socket() -> socket.socket:
    """Grab port 8000 if it's free, otherwise any free port.

    Why MAI opens the socket itself (instead of letting uvicorn do it): this way MAI only
    ever talks to its own server. The old approach checked "is something answering on
    port 8000?", and a different program could have pretended to be MAI.
    Asking for port 0 tells Windows "pick any free port for me".
    """
    try:
        return _bind_exclusive(PREFERRED_PORT)
    except OSError:
        return _bind_exclusive(0)


def wait_for_server(server: uvicorn.Server, thread: threading.Thread, timeout: float = 15) -> None:
    """Pause until the background server says it's ready (or give up after 15 seconds)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if server.started:
            return
        # If the server thread already died, waiting longer won't help.
        if not thread.is_alive():
            break
        time.sleep(0.05)
    raise RuntimeError("MAI could not start its local service. Close MAI and try again.")


def main() -> None:
    # Step 1: load the server code. Importing mai.server also unlocks/creates the encrypted
    # database, so most "can't start" problems (missing key, missing library) show up here.
    # tkinter's messagebox is used for errors because the main window doesn't exist yet.
    try:
        from mai.server import app
    except Exception as exc:
        messagebox.showerror(
            "MAI could not start",
            "MAI could not initialize its local database or required dependencies.\n\n"
            f"{exc}",
        )
        return

    # Step 2: reserve a port for MAI.
    try:
        sock = open_listening_socket()
    except OSError as exc:
        messagebox.showerror("MAI could not start", f"MAI could not open a local port.\n\n{exc}")
        return
    port = sock.getsockname()[1]  # the port we actually got (8000 or the fallback)

    # Step 3: start the web server in a background thread.
    #   proxy_headers=False -> ignore "X-Forwarded-..." headers; there's no proxy in front of MAI
    #   server_header / date_header=False -> don't announce server details in every response
    #   daemon=True -> the thread stops automatically when the window closes and MAI exits
    config = uvicorn.Config(
        app,
        log_level="warning",
        proxy_headers=False,
        server_header=False,
        date_header=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        wait_for_server(server, thread)
    except RuntimeError as exc:
        messagebox.showerror("MAI could not start", str(exc))
        return

    # Step 4: window settings.
    # pywebview blocks downloads by default, which made the Export buttons do nothing.
    # Turning this on shows the normal Windows "Save As" dialog instead.
    webview.settings["ALLOW_DOWNLOADS"] = True
    # Links that open a new window (NVD, CVE.org) go to the user's normal browser.
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True

    # Show the address in the title only when we had to use a different port, so the user
    # can still find MAI in a browser if they want to.
    title = "MAI - NIST CVE Scanner"
    if port != PREFERRED_PORT:
        title += f" ({HOST}:{port})"

    # Step 5: open the window. webview.start() keeps running until the user closes it.
    webview.create_window(
        title,
        f"http://{HOST}:{port}",
        width=1040,
        height=720,
        min_size=(960, 640),
    )
    webview.start(icon=str(resource_path("static/katana.ico")))
    # Window closed: ask the server to shut down cleanly.
    server.should_exit = True


# This only runs when I start this file directly (python desktop.py), not when it's imported.
if __name__ == "__main__":
    main()
