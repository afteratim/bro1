"""Single-user, disposable Chromium desktop. Runs as a root supervisor in Docker;
all graphical processes run as dedicated unprivileged UID 10001."""
import asyncio
import collections
import contextlib
import hmac
import json
import logging
import os
import re
from pathlib import Path
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from urllib.parse import quote, urlsplit

from aiohttp import web, WSMsgType

LOG = logging.getLogger("cloud-browser")
ROOT = Path(__file__).resolve().parent
STATE = Path("/tmp/personal-browser")
NOVNC = Path("/usr/share/novnc")
UID = GID = 10001
SCREEN_WIDTH = 960
SCREEN_HEIGHT = 640
MAX_CLIPBOARD_BYTES = 64 * 1024
SESSION_SECONDS = 12 * 3600
VNC_PORT = 5901
VNC_BANNER_TIMEOUT = 50
RFB_BANNER = re.compile(rb"RFB [0-9]{3}\.[0-9]{3}\n")
DISPLAY = ":99"
COOKIE = "cloud_browser_session"
SECURE_COOKIE = os.getenv("COOKIE_SECURE", "1") != "0"
PUBLIC_ORIGIN = os.getenv("PUBLIC_ORIGIN", "").rstrip("/")
LOGIN_ATTEMPTS = collections.deque()


def now():
    return time.monotonic()


def equal(a, b):
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def prepare_session_environment(directory):
    """Initialize only a newly created, private session directory.

    The supervisor creates a fresh directory on each Start/Reset. Chromium and
    desktop utilities share this environment; standard XDG data never falls
    back to a permanent browser user's home or configuration directories.
    """
    home = directory / "home"
    paths = {
        "HOME": home,
        "XDG_CONFIG_HOME": directory / "config",
        "XDG_DATA_HOME": directory / "data",
        "XDG_STATE_HOME": directory / "state",
        "XDG_RUNTIME_DIR": directory / "runtime",
        "XDG_CACHE_HOME": directory / "cache",
        "TMPDIR": directory / "tmp",
    }
    for path in [*paths.values(), directory / "profile",
                 directory / "profile/Default", directory / "downloads"]:
        path.mkdir(mode=0o700)
        os.chown(path, UID, GID)
    prefs = directory / "profile/Default/Preferences"
    prefs.write_text(json.dumps({
        "download": {
            "default_directory": str(directory / "downloads"),
            "prompt_for_download": False,
            "directory_upgrade": True
        },
        "savefile": {"default_directory": str(directory / "downloads")},
        "profile": {"default_content_setting_values": {"notifications": 2}},
        "browser": {"check_default_browser": False}
    }))
    os.chown(prefs, UID, GID)
    os.chmod(prefs, 0o600)
    # Honor the same downloads folder in desktop file-picker dialogs.
    user_dirs = paths["XDG_CONFIG_HOME"] / "user-dirs.dirs"
    user_dirs.write_text("XDG_DOWNLOAD_DIR=" + json.dumps(str(directory / "downloads")) + "\n")
    os.chown(user_dirs, UID, GID)
    os.chmod(user_dirs, 0o600)
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
        "USER": "browser", "LOGNAME": "browser", "DISPLAY": DISPLAY,
        **{key: str(value) for key, value in paths.items()},
    }
    env["TMP"] = env["TEMP"] = env["TMPDIR"]
    return env


class Browser:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.processes = []
        self.sockets = set()
        self.directory = None
        self.generation = None
        self.env = None
        self.state = "stopped"
        self.reason = "Ready to start a fresh browser."
        self.session = None

    @property
    def downloads(self):
        return self.directory / "downloads" if self.directory else None

    def status(self):
        return {
            "state": self.state, "generation": self.generation,
            "viewers": len(self.sockets), "reason": self.reason,
            "width": SCREEN_WIDTH, "height": SCREEN_HEIGHT,
        }

    def spawn(self, args, env):
        # No APP_PASSWORD, Render secrets, or inherited service credentials in child.
        process = subprocess.Popen(
            args, env=env, cwd=str(self.directory), user=UID, group=GID,
            extra_groups=[], start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            # x11vnc reports connection/handshake failures on stderr. Keep its
            # diagnostics visible in hosting logs, not URL or clipboard text.
            stderr=None if args[0] == "x11vnc" else subprocess.DEVNULL,
        )
        self.processes.append(process)
        return process

    async def run_as_browser(self, code, *args, timeout=12):
        # Render may remove CAP_KILL: even a root process then cannot signal a
        # process owned by a different uid. Use a fixed, credential-free helper
        # running as the SAME dedicated uid as the graphical processes.
        if UID == 0 or os.geteuid() != 0:
            raise RuntimeError("A separate nonroot browser user is required.")
        child = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-c", code, *map(str, args),
            user=UID, group=GID, extra_groups=[], cwd="/",
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
            stderr=None,
        )
        # Helpers have bounded loops and no browser-supplied command text.
        code = await asyncio.wait_for(child.wait(), timeout)
        if code != 0:
            raise RuntimeError("Browser cleanup helper failed (exit %s)." % code)

    async def signal_browser_group(self, pid, sig):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            return
        except PermissionError:
            await self.run_as_browser(
                "import os,sys\ntry: os.killpg(int(sys.argv[1]),int(sys.argv[2]))"
                "\nexcept ProcessLookupError: pass\n", pid, int(sig))

    async def sweep_browser_processes(self):
        # All browser workers (including orphaned Chromium and clipboard
        # processes) use a dedicated uid. Drop privileges before killing them.
        # Inspect the real UID in /proc/status, exclude ourselves and zombies,
        # and fail closed if a live process survives instead of deleting data.
        await self.run_as_browser("""
import os, signal, time
from pathlib import Path
uid = os.getuid()
me = os.getpid()
def live():
    result = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal() or int(entry.name) == me:
            continue
        try:
            lines = (entry / 'status').read_text().splitlines()
            fields = {line.split(':', 1)[0]: line.split(':', 1)[1].strip()
                      for line in lines if ':' in line}
            if int(fields['Uid'].split()[0]) == uid and fields['State'][0] not in 'ZX':
                result.append(int(entry.name))
        except (FileNotFoundError, ProcessLookupError, PermissionError, KeyError, IndexError):
            continue
    return result
def send(pid, sig):
    try: os.kill(pid, sig)
    except ProcessLookupError: pass
for pid in live():
    send(pid, signal.SIGTERM)
time.sleep(0.3)
end = time.monotonic() + 4
while True:
    remaining = live()
    if not remaining:
        break
    if time.monotonic() >= end:
        raise RuntimeError('Browser processes still alive after cleanup')
    for pid in remaining:
        send(pid, signal.SIGKILL)
    time.sleep(0.2)
""")

    async def run_desktop(self, args, input_data=None, output_limit=65536,
                          capture=False, timeout=6):
        """Run only fixed, allowlisted desktop commands, as the disposable browser user."""
        if self.env is None or self.directory is None:
            raise RuntimeError("Desktop environment is unavailable.")
        if args[0] not in ("xdotool", "xclip", "chromium"):
            raise RuntimeError("Unsupported desktop command.")
        proc = await asyncio.create_subprocess_exec(
            *args, env=self.env, cwd=str(self.directory), user=UID, group=GID,
            extra_groups=[], start_new_session=True,
            stdin=asyncio.subprocess.PIPE if input_data is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE if capture else asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        async def exchange():
            if input_data is not None:
                proc.stdin.write(input_data)
                await proc.stdin.drain()
                proc.stdin.close()
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    await proc.stdin.wait_closed()
            result = bytearray()
            if capture:
                while True:
                    block = await proc.stdout.read(8192)
                    if not block:
                        break
                    result.extend(block)
                    if len(result) > output_limit:
                        raise ValueError("Remote text exceeds the clipboard size limit.")
            code = await proc.wait()
            if code:
                raise RuntimeError("Desktop command could not complete.")
            return bytes(result)
        try:
            return await asyncio.wait_for(exchange(), timeout)
        except BaseException:
            if proc.returncode is None:
                try:
                    await self.signal_browser_group(proc.pid, signal.SIGKILL)
                except Exception:
                    LOG.exception("Could not terminate desktop command; Reset or Stop browser.")
            with contextlib.suppress(Exception):
                await asyncio.wait_for(proc.wait(), 1)
            raise

    async def set_clipboard(self, text):
        # xclip owns the remote X11 clipboard in the background until replaced.
        await self.run_desktop(
            ["xclip", "-selection", "clipboard", "-in", "-silent"],
            text.encode("utf-8"))

    async def get_clipboard(self):
        result = await self.run_desktop(
            ["xclip", "-selection", "clipboard", "-out"],
            capture=True, output_limit=MAX_CLIPBOARD_BYTES)
        return result.decode("utf-8", errors="replace")

    async def desktop_key(self, key):
        await self.run_desktop(["xdotool", "key", "--clearmodifiers", key])

    async def release_modifiers(self):
        # Clear held X11 modifiers; do not use --clearmodifiers, which
        # would restore the very keys that need to stay released.
        await self.run_desktop([
            "xdotool", "keyup", "Control_L", "Control_R", "Shift_L",
            "Shift_R", "Alt_L", "Alt_R", "Super_L", "Super_R",
            "Meta_L", "Meta_R"
        ])

    async def focus_browser(self):
        result = await self.run_desktop(
            ["xdotool", "search", "--onlyvisible", "--class", "[Cc]hromium"],
            capture=True, output_limit=4096)
        matches = [item for item in result.decode("ascii", errors="ignore").split()
                   if item.isdecimal()]
        if not matches:
            raise RuntimeError("Chromium window is not ready.")
        active = None
        with contextlib.suppress(Exception):
            active = (await self.run_desktop(["xdotool", "getactivewindow"],
                       capture=True, output_limit=64)).decode().strip()
        # Prefer the currently active browser window, but not detached DevTools.
        ordered = ([active] if active in matches else []) + [x for x in matches if x != active]
        for window in ordered:
            with contextlib.suppress(RuntimeError, asyncio.TimeoutError):
                title = (await self.run_desktop(["xdotool", "getwindowname", window],
                          capture=True, output_limit=4096)).decode("utf-8", errors="replace")
                if title.lower().startswith("devtools"):
                    continue
                await self.run_desktop(["xdotool", "windowactivate", "--sync", window])
                return
        raise RuntimeError("Chromium window is not ready.")

    async def open_url(self, url):
        await self.focus_browser()
        await self.desktop_key("ctrl+l")
        await self.set_clipboard(url)
        await self.desktop_key("ctrl+v")
        await asyncio.sleep(0.25)
        await self.desktop_key("Return")

    async def open_incognito(self, url):
        # Chromium's single-instance mechanism forwards this request to the
        # running browser for the SAME user-data-dir. No restart, new profile,
        # shell interpolation or remote-debugging port is needed.
        await self.focus_browser()
        args = ["chromium", "--user-data-dir=" + str(self.directory / "profile")]
        if os.getenv("CHROMIUM_NO_SANDBOX", "1") == "1":
            args.append("--no-sandbox")
        args.extend(["--incognito", url])
        await self.run_desktop(args, timeout=15)

    async def wait_for(self, predicate, process, name, timeout=15):
        end = now() + timeout
        while now() < end:
            if process.poll() is not None:
                raise RuntimeError(name + " exited before becoming ready.")
            if predicate():
                return
            await asyncio.sleep(0.15)
        raise RuntimeError(name + " did not become ready in time.")

    @staticmethod
    def vnc_ready(flag):
        # x11vnc writes PORT= once its real listener is initialized. Do not
        # create short-lived TCP probes; they can clog a slow instance and
        # cause libvncserver's WebSocket autodetection to report errors.
        try:
            fd = os.open(flag, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                return (stat.S_ISREG(info.st_mode) and info.st_uid == UID
                        and source.read(64).strip() == f"PORT={VNC_PORT}".encode())
        except OSError:
            return False

    async def start(self):
        async with self.lock:
            if self.state in ("running", "error"):
                return self.status()
            return await self._start_locked()

    async def reset(self):
        async with self.lock:
            await self._stop_locked("Resetting browser.")
            if self.state == "error":
                return self.status()
            return await self._start_locked()

    async def stop(self, reason="Browser stopped. Session files deleted."):
        async with self.lock:
            await self._stop_locked(reason)
            return self.status()

    async def _start_locked(self):
        self.state = "starting"
        self.reason = "Starting a fresh browser..."
        self.generation = secrets.token_urlsafe(16)
        try:
            directory = STATE / self.generation
            # Create atomically, with no reuse of an existing directory.
            directory.mkdir(mode=0o700)
            self.directory = directory
            os.chown(directory, UID, GID)
            env = prepare_session_environment(directory)
            self.env = env
            # Restore the V1 Xvfb/x11vnc display engine. Chromium, URL controls
            # and clipboard still run as the dedicated disposable browser user.
            desktop = self.spawn([
                "Xvfb", DISPLAY, "-screen", "0", f"{SCREEN_WIDTH}x{SCREEN_HEIGHT}x24",
                "-nolisten", "tcp", "-ac"
            ], env)
            await self.wait_for(lambda: Path("/tmp/.X11-unix/X99").exists(),
                                desktop, "Virtual X display", timeout=30)
            wm = self.spawn(["openbox", "--sm-disable"], env)
            await asyncio.sleep(0.3)
            if wm.poll() is not None:
                raise RuntimeError("Window manager exited.")
            flags = [
                "chromium", "--user-data-dir=" + str(directory / "profile"),
                "--disk-cache-dir=" + str(directory / "cache"),
                "--no-first-run", "--no-default-browser-check",
                "--disable-dev-shm-usage", "--disable-gpu",
                "--disable-background-networking", "--disable-extensions",
                "--disable-sync", "--mute-audio", "--password-store=basic",
                "--disable-breakpad",
                "--renderer-process-limit=2", "--window-position=0,0",
                f"--window-size={SCREEN_WIDTH},{SCREEN_HEIGHT}", "--start-maximized",
                "--disk-cache-size=16777216",
            ]
            if os.getenv("CHROMIUM_NO_SANDBOX", "1") == "1":
                flags.append("--no-sandbox")
            chrome = self.spawn(flags + ["about:blank"], env)
            await asyncio.sleep(1.0)
            if chrome.poll() is not None:
                raise RuntimeError("Chromium exited. Check memory and sandbox settings.")
            # Keep the VNC server on loopback only. The public endpoint is the
            # authenticated application WebSocket, never the raw VNC port.
            flag = directory / "runtime" / "vnc-ready"
            screen = self.spawn([
                "x11vnc", "-norc", "-display", DISPLAY, "-localhost",
                "-listen", "127.0.0.1", "-no6", "-noipv6", "-nolookup",
                "-rfbport", str(VNC_PORT), "-flag", str(flag),
                "-nopw", "-forever", "-shared", "-noxdamage",
                "-wait", "50", "-defer", "50"
            ], env)
            await self.wait_for(lambda: self.vnc_ready(flag), screen,
                                "x11vnc listener readiness", timeout=35)
            LOG.info("x11vnc listener ready on loopback; waiting for a real viewer.")
            self.state = "running"
            self.reason = "Fresh browser is running. Open a website or connect to the screen."
            LOG.info("Browser started")
        except Exception:
            LOG.exception("Browser startup failed")
            await self._stop_locked("Could not start browser. Check hosting logs and memory.")
        return self.status()

    async def _stop_locked(self, reason):
        self.state = "stopping"
        self.reason = "Stopping and deleting the previous browser session."
        # Immediately invalidate the old generation. In-flight download streams
        # must not continue reading from the old session during teardown.
        self.generation = None
        # Disconnect old viewers before terminating processes and deleting data.
        for ws in tuple(self.sockets):
            with contextlib.suppress(Exception):
                await ws.close(code=1000, message=b"Browser session ended")
        self.sockets.clear()
        try:
            if self.processes or self.directory:
                await self.sweep_browser_processes()
            for proc in self.processes:
                # Reap direct children without blocking the event loop.
                await asyncio.to_thread(proc.wait, 3)
            self.processes.clear()
        except Exception:
            LOG.exception("Browser process cleanup failed")
            self.state = "error"
            self.reason = "Browser processes could not be stopped. Restart the hosting service."
            self.generation = None
            return
        # Remove only the dedicated virtual display's known artifacts, never
        # global /tmp contents. A restricted root process might need the same
        # UID helper to remove browser-owned files from a sticky directory.
        self.env = None
        try:
            for stale in (Path("/tmp/.X99-lock"), Path("/tmp/.X11-unix/X99")):
                try:
                    stale.unlink()
                except FileNotFoundError:
                    pass
                except PermissionError:
                    await self.run_as_browser(
                        "from pathlib import Path\nimport sys\n"
                        "Path(sys.argv[1]).unlink(missing_ok=True)\n", str(stale))
                if os.path.lexists(stale):
                    raise RuntimeError("Virtual display cleanup could not be verified.")
            if self.directory:
                try:
                    shutil.rmtree(self.directory)
                except FileNotFoundError:
                    if os.path.lexists(self.directory):
                        raise
                if os.path.lexists(self.directory):
                    raise RuntimeError("Session directory cleanup could not be verified.")
        except (OSError, RuntimeError, asyncio.TimeoutError):
            LOG.exception("Session or virtual display cleanup failed")
            self.state = "error"
            self.reason = "Cleanup failed. Restart the hosting service before using again."
            return
        self.directory = None
        self.generation = None
        self.state = "stopped"
        self.reason = reason
        LOG.info("Browser stopped: %s", reason)


B = Browser()


def session(request):
    item = B.session
    token = request.cookies.get(COOKIE, "")
    if item and token and now() < item["expiry"] and equal(token, item["token"]):
        return item
    return None


def require_session(request):
    item = session(request)
    if not item:
        raise web.HTTPUnauthorized(text="Log in again.")
    return item


def same_origin(request):
    # Managed cloud proxies terminate TLS; optionally pin the public origin.
    origin = PUBLIC_ORIGIN or (("https://" if SECURE_COOKIE else "http://") + request.host)
    if request.headers.get("Origin", "") != origin:
        raise web.HTTPForbidden(text="Origin rejected.")


def require_action(request):
    item = require_session(request)
    same_origin(request)
    if not equal(request.headers.get("X-CSRF-Token", ""), item["csrf"]):
        raise web.HTTPForbidden(text="Invalid CSRF token.")
    return item


@web.middleware
async def security(request, handler):
    try:
        response = await handler(request)
    except web.HTTPException as exc:
        response = exc
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if SECURE_COOKIE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


async def home(request):
    item = session(request)
    nonce = secrets.token_urlsafe(18)
    template = (ROOT / "index.html").read_text()
    template = template.replace("__NONCE__", nonce).replace(
        "__BOOT__", json.dumps({"authenticated": bool(item), "csrf": item["csrf"] if item else ""}))
    result = web.Response(text=template, content_type="text/html")
    result.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'nonce-" + nonce + "'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
        "connect-src 'self' wss: ws:; worker-src 'self' blob:; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return result


async def login(request):
    same_origin(request)
    while LOGIN_ATTEMPTS and now() - LOGIN_ATTEMPTS[0] > 60:
        LOGIN_ATTEMPTS.popleft()
    if len(LOGIN_ATTEMPTS) >= 10:
        raise web.HTTPTooManyRequests(text="Too many login attempts. Try again in one minute.")
    LOGIN_ATTEMPTS.append(now())
    if request.content_type != "application/json":
        raise web.HTTPBadRequest(text="Expected JSON.")
    try:
        data = await request.json()
        password = data.get("password") if isinstance(data, dict) else None
    except (ValueError, UnicodeError):
        password = None
    if not isinstance(password, str) or not equal(password, request.app["password"]):
        raise web.HTTPUnauthorized(text="Incorrect password.")
    async with B.lock:
        await B._stop_locked("Ready to start a fresh browser.")
        if B.state == "error":
            B.session = None
            raise web.HTTPServiceUnavailable(text=B.reason)
        B.session = {"token": secrets.token_urlsafe(32),
                     "csrf": secrets.token_urlsafe(32),
                     "expiry": now() + SESSION_SECONDS}
    LOGIN_ATTEMPTS.clear()
    result = web.json_response({"ok": True})
    result.set_cookie(COOKIE, B.session["token"], max_age=SESSION_SECONDS,
                      httponly=True, secure=SECURE_COOKIE, samesite="Strict", path="/")
    return result


async def logout(request):
    require_action(request)
    async with B.lock:
        require_action(request)
        await B._stop_locked("Logged out. Session files deleted.")
        B.session = None
    result = web.json_response({"ok": True})
    result.del_cookie(COOKIE, path="/")
    return result


async def status(request):
    require_session(request)
    return web.json_response(B.status())


async def action(request):
    require_action(request)
    name = request.match_info["action"]
    # Serialize the security check with changes to the desktop/session.
    async with B.lock:
        require_action(request)
        if name == "start":
            if B.state == "error":
                raise web.HTTPServiceUnavailable(text=B.reason)
            if B.state == "running":
                return web.json_response(B.status())
            await B._start_locked()
        elif name == "reset":
            await B._stop_locked("Resetting browser.")
            if B.state != "error":
                await B._start_locked()
        elif name == "stop":
            await B._stop_locked("Browser stopped. Session files deleted.")
        else:
            raise web.HTTPNotFound()
        return web.json_response(B.status())


def normalize_url(value):
    if not isinstance(value, str):
        raise ValueError("Enter a website address.")
    value = value.strip()
    if not value or len(value) > 4096 or any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ValueError("Enter a valid website address without spaces.")
    if "://" not in value:
        # Reject other URL schemes (e.g. javascript:, data:, file:), but permit
        # normal host:port input such as example.com:443.
        if ":" in value.split("/", 1)[0] and not value.startswith("["):
            _, _, suffix = value.partition(":")
            if not suffix.split("/", 1)[0].split("?", 1)[0].isdigit():
                raise ValueError("Only HTTP and HTTPS website addresses are supported.")
        value = "https://" + value
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError as exc:
        raise ValueError("Enter a valid website address.") from exc
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("Only HTTP and HTTPS website addresses are supported.")
    if parts.username is not None or parts.password is not None or "\\" in value:
        raise ValueError("Do not include embedded credentials or backslashes in the address.")
    return value


async def desktop_action(request):
    require_action(request)
    name = request.match_info["command"]
    try:
        data = await request.json()
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object.")
    except (ValueError, UnicodeError):
        raise web.HTTPBadRequest(text="Invalid JSON.")
    async with B.lock:
        require_action(request)
        if B.state != "running" or data.get("generation") != B.generation:
            raise web.HTTPConflict(text="The browser session has changed. Refresh the screen.")
        try:
            if name == "release-modifiers":
                # Run in the real remote X11 display on every tab focus change,
                # not only when the VNC connection reconnects. The desktop lock
                # also lets pending clipboard/URL actions finish first.
                await B.release_modifiers()
                LOG.info("Remote keyboard modifiers released on viewer focus change.")
                return web.json_response({"ok": True})
            if name in ("navigate", "navigate-incognito"):
                url = normalize_url(data.get("url"))
                if name == "navigate-incognito":
                    await B.open_incognito(url)
                else:
                    await B.open_url(url)
                return web.json_response({"ok": True, "url": url})
            if name in ("clipboard-set", "clipboard-paste"):
                value = data.get("text")
                if not isinstance(value, str) or "\x00" in value:
                    raise ValueError("Clipboard must contain plain text.")
                if len(value.encode("utf-8")) > MAX_CLIPBOARD_BYTES:
                    raise ValueError("Clipboard text exceeds 64 KB.")
                await B.set_clipboard(value)
                if name == "clipboard-paste":
                    await B.desktop_key("ctrl+v")
                return web.json_response({"ok": True})
            if name == "clipboard-read":
                return web.json_response({"text": await B.get_clipboard()})
            if name == "clipboard-copy":
                await B.desktop_key("ctrl+c")
                await asyncio.sleep(0.25)
                return web.json_response({"text": await B.get_clipboard()})
            if name == "devtools":
                await B.focus_browser()
                await B.desktop_key("F12")
                return web.json_response({"ok": True})
            raise web.HTTPNotFound()
        except web.HTTPException:
            raise
        except (ValueError, UnicodeError) as exc:
            raise web.HTTPBadRequest(text=str(exc))
        except (RuntimeError, OSError, asyncio.TimeoutError):
            # Avoid logging URL or clipboard contents.
            LOG.warning("Desktop action could not complete: %s", name)
            raise web.HTTPServiceUnavailable(
                text="Remote desktop is not ready or the clipboard is empty. Try again.")


async def vnc(request):
    require_session(request)
    same_origin(request)
    requested_generation = request.query.get("generation")
    if B.state != "running" or requested_generation != B.generation:
        raise web.HTTPConflict(text="Browser is not running.")

    # noVNC sends ordinary binary WebSocket messages. Its original default
    # offers no subprotocol; clients offering "binary" may also connect.
    ws = web.WebSocketResponse(protocols=("binary",), max_msg_size=4 * 1024 * 1024,
                               timeout=2, compress=False)
    if not ws.can_prepare(request).ok:
        raise web.HTTPBadRequest(text="Expected WebSocket upgrade.")

    # A dropped connection may have left keys held in X11. Clear them
    # before the new viewer can send keyboard events. Serialize with
    # desktop actions and verify that the browser generation is unchanged.
    async with B.lock:
        if (not session(request) or B.state != "running" or
                requested_generation != B.generation):
            raise web.HTTPConflict(text="Browser session changed.")
        try:
            await B.release_modifiers()
        except (RuntimeError, OSError, asyncio.TimeoutError):
            LOG.warning("Could not clear modifiers before screen connection.")

    writer = None
    relay = None
    sent = received = 0
    upgraded = False
    upstream_ready = False
    upstream_ended = False
    reason = "viewer closed"
    started = now()

    async def send_to_viewer():
        nonlocal sent, reason, upstream_ready, upstream_ended
        try:
            banner = await asyncio.wait_for(reader.readexactly(12),
                                            timeout=VNC_BANNER_TIMEOUT)
            if RFB_BANNER.fullmatch(banner) is None:
                reason = "invalid local VNC protocol"
                LOG.warning("Local VNC server returned invalid protocol banner")
            else:
                upstream_ready = True
                await ws.send_bytes(banner)
                sent = len(banner)
                LOG.info("VNC handshake received: %s after %.2fs",
                         banner.decode("ascii").strip(), now() - started)
                while not ws.closed:
                    data = await reader.read(65536)
                    if not data:
                        reason = "local VNC server closed TCP stream"
                        break
                    await ws.send_bytes(data)
                    sent += len(data)
        except asyncio.CancelledError:
            raise
        except asyncio.IncompleteReadError as exc:
            reason = "local VNC server closed before version banner"
            LOG.warning("%s (%s of 12 bytes)", reason, len(exc.partial))
        except asyncio.TimeoutError:
            reason = "local VNC version banner timed out"
            LOG.warning("%s after %ss", reason, VNC_BANNER_TIMEOUT)
        except Exception as exc:
            reason = "VNC-to-WebSocket relay failed"
            LOG.warning("VNC-to-WebSocket relay failed: %s: %s",
                        type(exc).__name__, exc)
        upstream_ended = True
        if not ws.closed:
            with contextlib.suppress(Exception):
                await ws.close(code=1001, message=b"Local screen stream ended")

    try:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", VNC_PORT), timeout=8)
            sock = writer.get_extra_info("socket")
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except (OSError, asyncio.TimeoutError) as exc:
            LOG.warning("Local VNC TCP connection failed: %s", type(exc).__name__)
            raise web.HTTPServiceUnavailable(text="Screen streaming unavailable.")

        if (not session(request) or B.state != "running" or
                requested_generation != B.generation):
            raise web.HTTPConflict(text="Browser session changed.")

        # Upgrade immediately after the TCP connection, not after the slow
        # RFB banner. The authenticated viewer may wait up to 50 seconds for
        # the banner while the HTTP handler remains responsive to close/reset.
        await ws.prepare(request)
        upgraded = True
        if (not session(request) or B.state != "running" or
                requested_generation != B.generation):
            reason = "session changed during upgrade"
            return ws
        B.sockets.add(ws)
        LOG.info("Screen WebSocket connected; waiting for local VNC handshake.")
        relay = asyncio.create_task(send_to_viewer())

        while not ws.closed:
            message = await ws.receive()
            if message.type == WSMsgType.BINARY:
                if not upstream_ready:
                    reason = "viewer sent RFB data before server banner"
                    await ws.close(code=1002, message=b"Await VNC version banner")
                    break
                writer.write(message.data)
                await writer.drain()
                received += len(message.data)
            elif message.type == WSMsgType.TEXT:
                reason = "unexpected text WebSocket frame"
                LOG.warning("Viewer sent a text frame; expected binary RFB")
                await ws.close(code=1003, message=b"Binary VNC frames required")
                break
            elif message.type == WSMsgType.ERROR:
                reason = "WebSocket read error"
                LOG.warning("WebSocket read error: %s", type(ws.exception()).__name__)
                break
            elif message.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED):
                break
    except web.HTTPException:
        raise
    except asyncio.CancelledError:
        reason = "request cancelled"
        raise
    except Exception as exc:
        reason = "WebSocket/TCP relay error"
        LOG.warning("Screen relay error: %s: %s", type(exc).__name__, exc)
        if not ws.prepared:
            raise web.HTTPServiceUnavailable(text="Screen relay failed.")
    finally:
        # Release tracking and close TCP even if the hosting server cancels
        # this handler while an awaited cleanup operation is in progress.
        B.sockets.discard(ws)
        if writer is not None:
            writer.close()
        try:
            if relay is not None:
                if not relay.done():
                    if upstream_ended:
                        # Give the upstream-initiated close handshake time to finish.
                        with contextlib.suppress(Exception):
                            await asyncio.wait_for(asyncio.shield(relay), timeout=2.5)
                    if not relay.done():
                        relay.cancel()
                await asyncio.gather(relay, return_exceptions=True)
            if writer is not None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(writer.wait_closed(), timeout=2)
            if upgraded and not ws.closed:
                with contextlib.suppress(Exception):
                    await ws.close()
        finally:
            if relay is not None and not relay.done():
                relay.cancel()
            if upgraded:
                LOG.info("Screen viewer disconnected: %s; code=%s; "
                         "to viewer=%s bytes; from viewer=%s bytes; duration=%.2fs",
                         reason, ws.close_code, sent, received, now() - started)
    return ws

def safe_filename(name):
    return bool(name and name not in (".", "..") and len(name) <= 255
                and "/" not in name and "\\" not in name and "\x00" not in name
                and not name.endswith((".crdownload", ".tmp", ".part")))


async def downloads(request):
    require_session(request)
    entries = []
    if B.state == "running" and B.downloads:
        try:
            fd = os.open(B.downloads, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            raise web.HTTPNotFound()
        try:
            with os.scandir(fd) as listing:
                for p in listing:
                    try:
                        info = p.stat(follow_symlinks=False)
                        if (safe_filename(p.name) and stat.S_ISREG(info.st_mode)
                                and info.st_uid == UID and info.st_nlink == 1):
                            entries.append({"name": p.name, "size": info.st_size})
                    except FileNotFoundError:
                        pass
        finally:
            os.close(fd)
    entries.sort(key=lambda x: x["name"].lower())
    return web.json_response({"files": entries})


async def download(request):
    require_session(request)
    generation = request.query.get("generation")
    name = request.match_info["name"]
    if B.state != "running" or B.generation != generation or not safe_filename(name):
        raise web.HTTPNotFound()
    try:
        directory_fd = os.open(B.downloads, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        finally:
            os.close(directory_fd)
    except OSError:
        raise web.HTTPNotFound()
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != UID or info.st_nlink != 1:
            raise web.HTTPNotFound()
        response = web.StreamResponse(headers={
            "Content-Type": "application/octet-stream",
            "Content-Length": str(info.st_size),
            "Content-Disposition": "attachment; filename*=UTF-8''" + quote(name, safe=""),
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        })
        await response.prepare(request)
        while B.state == "running" and B.generation == generation and session(request):
            data = source.read(65536)
            if not data:
                break
            await response.write(data)
        await response.write_eof()
        return response


async def asset(request):
    require_session(request)
    path = (NOVNC / request.match_info["path"]).resolve()
    # Debian may symlink bundled pako sources to nodejs packages.
    allowed = [NOVNC.resolve(), Path("/usr/share/nodejs/pako")]
    if not any(path.is_relative_to(base) for base in allowed) or not path.is_file():
        raise web.HTTPNotFound()
    return web.FileResponse(path)


async def health(request):
    # Never starts the desktop.
    return web.Response(text="ok")


async def session_watch():
    # Monitor authentication and child process health, not browsing inactivity.
    while True:
        await asyncio.sleep(2)
        async with B.lock:
            if B.session and now() >= B.session["expiry"]:
                await B._stop_locked("Login expired. Session files deleted.")
                B.session = None
            elif B.state == "running" and any(proc.poll() is not None for proc in B.processes):
                await B._stop_locked("A browser component stopped. Start a new session.")


async def lifecycle(app):
    if STATE.exists():
        shutil.rmtree(STATE)
    STATE.mkdir(mode=0o711)
    task = asyncio.create_task(session_watch())
    yield
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    async with B.lock:
        await B._stop_locked("Server shutting down.")


def create_app(password):
    if len(password) < 12:
        raise RuntimeError("Set APP_PASSWORD to a strong password of at least 12 characters.")
    if PUBLIC_ORIGIN:
        origin = urlsplit(PUBLIC_ORIGIN)
        if (origin.scheme != ("https" if SECURE_COOKIE else "http") or not origin.netloc
                or origin.path or origin.query or origin.fragment or origin.username):
            raise RuntimeError("PUBLIC_ORIGIN must be the external origin, without a path.")
    app = web.Application(middlewares=[security], client_max_size=512 * 1024)
    app["password"] = password
    app.cleanup_ctx.append(lifecycle)
    app.add_routes([
        web.get("/", home), web.get("/healthz", health),
        web.post("/api/login", login), web.post("/api/logout", logout),
        web.get("/api/status", status), web.post("/api/browser/{action}", action),
        web.post("/api/desktop/{command}", desktop_action),
        web.get("/api/downloads", downloads), web.get("/api/file/{name}", download),
        web.get("/vnc", vnc), web.get("/novnc/{path:.*}", asset),
    ])
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    web.run_app(create_app(os.getenv("APP_PASSWORD", "")),
                host="0.0.0.0", port=int(os.getenv("PORT", "10000")),
                access_log=None, shutdown_timeout=5)
