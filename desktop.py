# Desktop entry point: runs the FastAPI server on localhost and shows it in a pywebview window.

import socket
import sys
import threading
import time
from pathlib import Path
from tkinter import messagebox

import uvicorn
import webview

HOST = "127.0.0.1"
PREFERRED_PORT = 8000


# Works both from source and from the PyInstaller build, which unpacks to sys._MEIPASS.
def resource_path(relative: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / relative


# Exclusive bind so no other process can listen on MAI's port at the same time.
def _bind_exclusive(port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    try:
        sock.bind((HOST, port))
    except OSError:
        sock.close()
        raise
    sock.listen(128)
    return sock


# Port 8000 if it's free, otherwise any free port.
def open_listening_socket() -> socket.socket:
    try:
        return _bind_exclusive(PREFERRED_PORT)
    except OSError:
        return _bind_exclusive(0)


def wait_for_server(server: uvicorn.Server, thread: threading.Thread, timeout: float = 15) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if server.started:
            return
        if not thread.is_alive():
            break
        time.sleep(0.05)
    raise RuntimeError("MAI could not start its local service. Close MAI and try again.")


# Right-click menu. pywebview turns WebView2's menu off unless debug mode is on (which
# would also enable DevTools), so this turns it back on and keeps only the editing items.
EDIT_MENU_ITEMS = {"undo", "redo", "cut", "copy", "paste", "pasteAndMatchStyle", "selectAll", "copyLinkLocation"}


def _keep_edit_items(sender, args) -> None:
    try:
        keep = [item for item in args.MenuItems if item.Name in EDIT_MENU_ITEMS]
        args.MenuItems.Clear()
        for item in keep:
            args.MenuItems.Add(item)
        if not keep:
            args.Handled = True
    except Exception:
        args.Handled = True


def enable_edit_context_menu() -> None:
    try:
        from webview.platforms import edgechromium
    except Exception:
        return
    original = edgechromium.EdgeChrome.on_webview_ready

    def on_webview_ready(self, sender, args):
        original(self, sender, args)
        try:
            if args.IsSuccess:
                sender.CoreWebView2.Settings.AreDefaultContextMenusEnabled = True
                sender.CoreWebView2.ContextMenuRequested += _keep_edit_items
        except Exception:
            pass

    edgechromium.EdgeChrome.on_webview_ready = on_webview_ready  # type: ignore[method-assign]


# Exposed to the page as window.pywebview.api. Only open_scan is public; pywebview
# doesn't expose names that start with an underscore.
SCAN_WINDOW_SIZE = (1000, 700)
SCAN_WINDOW_CASCADE = 30


class DesktopApi:
    def __init__(self, base_url: str) -> None:
        self._base_url = base_url
        self._scan_windows: dict[int, webview.Window] = {}
        self._main_window: webview.Window | None = None

    # Centres a scan window over the main window, on the same monitor, stepping each
    # extra window down and right so they don't stack exactly on top of each other.
    def _scan_window_position(self) -> tuple[int, int] | None:
        main = self._main_window
        if main is None:
            return None
        try:
            mx, my, mw, mh = main.x, main.y, main.width, main.height
        except Exception:
            return None
        width, height = SCAN_WINDOW_SIZE
        step = SCAN_WINDOW_CASCADE * (len(self._scan_windows) % 6)
        x = mx + (mw - width) // 2 + step
        y = my + (mh - height) // 2 + step

        cx, cy = mx + mw // 2, my + mh // 2
        try:
            screens = webview.screens or []
        except Exception:
            screens = []
        for screen in screens:
            if screen.x <= cx < screen.x + screen.width and screen.y <= cy < screen.y + screen.height:
                x = max(screen.x, min(x, screen.x + screen.width - width))
                y = max(screen.y, min(y, screen.y + screen.height - height))
                break
        return x, y

    # One window per scan: opening a scan that's already open brings its window back up.
    def open_scan(self, scan_id) -> bool:
        if isinstance(scan_id, bool) or not isinstance(scan_id, (int, float)) or scan_id != int(scan_id):
            return False
        scan_id = int(scan_id)
        if scan_id < 1:
            return False

        existing = self._scan_windows.get(scan_id)
        if existing is not None:
            existing.restore()
            existing.show()
            return True

        position = self._scan_window_position()
        window = webview.create_window(
            f"MAI - Scan #{scan_id}",
            f"{self._base_url}/?scan={scan_id}",
            width=SCAN_WINDOW_SIZE[0],
            height=SCAN_WINDOW_SIZE[1],
            x=position[0] if position else None,
            y=position[1] if position else None,
            min_size=(860, 560),
            text_select=True,
        )
        if window is None:
            return False
        self._scan_windows[scan_id] = window
        window.events.closed += lambda *_: self._scan_windows.pop(scan_id, None)
        return True

    # Closing the main MAI window also closes any scan windows it opened.
    def _close_scan_windows(self, *_) -> None:
        for window in list(self._scan_windows.values()):
            window.destroy()
        self._scan_windows.clear()


def main() -> None:
    try:
        from mai.server import app
    except Exception as exc:
        messagebox.showerror(
            "MAI could not start",
            "MAI could not initialize its local database or required dependencies.\n\n"
            f"{exc}",
        )
        return

    try:
        sock = open_listening_socket()
    except OSError as exc:
        messagebox.showerror("MAI could not start", f"MAI could not open a local port.\n\n{exc}")
        return
    port = sock.getsockname()[1]

    config = uvicorn.Config(
        app,
        # Uvicorn's default log setup crashes when there's no console (pythonw, MAI.exe).
        log_config=None,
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

    webview.settings["ALLOW_DOWNLOADS"] = True
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True

    title = "MAI - NIST CVE Scanner"
    if port != PREFERRED_PORT:
        title += f" ({HOST}:{port})"

    base_url = f"http://{HOST}:{port}"
    desktop_api = DesktopApi(base_url)
    main_window = webview.create_window(
        title,
        base_url,
        width=1040,
        height=720,
        min_size=(960, 640),
        js_api=desktop_api,
        text_select=True,
    )
    assert main_window is not None
    desktop_api._main_window = main_window
    main_window.events.closed += desktop_api._close_scan_windows
    enable_edit_context_menu()
    webview.start(icon=str(resource_path("static/katana.ico")))
    # webview.start() blocks until the window is closed, then the server shuts down.
    server.should_exit = True


if __name__ == "__main__":
    main()
