import hashlib
import os
import re
import select
import shutil
import stat
import struct
import subprocess
import threading
import time
from contextlib import suppress
from pathlib import Path

import psutil

from .updates import package_updates


def command(*args):
    if not shutil.which(args[0]):
        return None
    with suppress(OSError, subprocess.TimeoutExpired):
        output = subprocess.run(
            args, capture_output=True, check=False, timeout=15, text=True, errors="replace",
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
        if output.returncode == 0:
            return output.stdout.strip()
    return None


def label(value):
    return str(value).strip()[:160] or "Unknown"


def cpu_model():
    with suppress(OSError):
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith(("model name", "Hardware")) and ":" in line:
                return label(line.split(":", 1)[1])
    return label(os.uname().machine)


def system():
    disks = []
    for part in psutil.disk_partitions()[:32]:
        with suppress(OSError):
            use = psutil.disk_usage(part.mountpoint)
            disks.append(dict(mount=label(part.mountpoint), total=use.total, used=use.used))
    temperatures = psutil.sensors_temperatures()
    readings = [sensor.current for source in ("coretemp", "k10temp", "cpu_thermal", "zenpower")
                for sensor in temperatures.get(source, []) if -50 <= sensor.current <= 200]
    disk = psutil.disk_io_counters()
    net = psutil.net_io_counters()
    battery = psutil.sensors_battery()
    health = None
    for power in sorted(Path("/sys/class/power_supply").glob("BAT*")):
        for prefix in ("energy", "charge"):
            with suppress(OSError, ValueError, ZeroDivisionError):
                full = int((power / (prefix + "_full")).read_text())
                design = int((power / (prefix + "_full_design")).read_text())
                health = min(100, max(0, full / design * 100))
                break
        if health is not None:
            break
    services = []
    for name in ("auditd", "sshd", "firewalld", "ufw", "systemd-journald"):
        state = command("systemctl", "show", "-p", "ActiveState", "--value", name)
        if state:
            services.append(dict(name=name, state=label(state)))
    firewall = command("firewall-cmd", "--state")
    ufw = command("ufw", "status")
    return dict(
        kernel=label(os.uname().release), cpuModel=cpu_model(), cpu=psutil.cpu_percent(interval=0.1),
        temperature=max(readings, default=None), memory=psutil.virtual_memory().percent,
        swap=psutil.swap_memory().percent, disks=disks, readBytes=disk.read_bytes if disk else 0,
        writeBytes=disk.write_bytes if disk else 0, sentBytes=net.bytes_sent if net else 0,
        receivedBytes=net.bytes_recv if net else 0, uptime=max(0, int(time.time()-psutil.boot_time())),
        battery=dict(percent=battery.percent, charging=battery.power_plugged, health=health)
        if battery and battery.power_plugged is not None else None,
        firewall="active" if firewall == "running" or (ufw or "").startswith("Status: active")
        else "inactive" if (ufw or "").startswith("Status: inactive") else "unavailable",
        services=services,
    )


_PROCESS_CACHE: dict[tuple[int, float], psutil.Process] = {}


def session_type():
    raw = os.environ.get("XDG_SESSION_TYPE", "").strip().lower()
    if raw in ("wayland", "x11", "tty"):
        return raw
    if os.environ.get("WAYLAND_DISPLAY"):
        return "wayland"
    if os.environ.get("DISPLAY"):
        return "x11"
    return "unknown"


def processes(applications, excluded=()):
    items = []
    seen = set()
    include_all = "*" in applications
    excluded_set = set(excluded or ())
    now_ts = time.time()
    for process in psutil.process_iter(["name", "pid", "create_time", "exe", "status"]):
        with suppress(psutil.Error, OSError):
            info = process.info
            if info["name"] in excluded_set:
                continue
            if not include_all and info["name"] not in applications:
                continue
            key = (info["pid"], info["create_time"])
            seen.add(key)
            cached = _PROCESS_CACHE.get(key)
            if cached is None:
                cached = process
                cached.cpu_percent()
                _PROCESS_CACHE[key] = cached
            identity = Path(info["exe"]).name if info["exe"] else None
            try:
                groups = Path(f"/proc/{info['pid']}/cgroup").read_text().split("/")
                unit = next((group.strip() for group in reversed(groups) if group.strip().endswith(".service")), None)
            except OSError:
                unit = None
            state = command("systemctl", "show", "-p", "ActiveState", "--value", unit) if unit else None
            items.append(dict(name=label(info["name"]), pid=info["pid"], executable=label(identity) if identity else None,
                              state=label(info["status"]), cpu=cached.cpu_percent(), memory=cached.memory_percent(),
                              service=state if state in ("active", "inactive") else "unavailable",
                              activeSeconds=max(0, int(now_ts - info["create_time"]))))
            if not include_all and len(items) == 100:
                break
    for stale in [key for key in _PROCESS_CACHE if key not in seen]:
        _PROCESS_CACHE.pop(stale, None)
    if include_all:
        items.sort(key=lambda item: (item["cpu"], item["memory"]), reverse=True)
    return items[:100]


def packages():
    commands = {
        "apt": ("dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n"),
        "dnf": ("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"),
        "pacman": ("pacman", "-Q"),
    }
    for family, args in commands.items():
        output = command(*args)
        if output is not None:
            break
    else:
        raise OSError("Package database unavailable")
    items = [{"name": label(fields[0]), "version": label(fields[1])}
             for line in output.splitlines() if len(fields := line.split(maxsplit=1)) == 2][:25000]
    available, updates = package_updates(family, command)
    parts = max(1, (len(items)+249)//250)
    return [dict(items=items[i*250:(i+1)*250], part=i+1, parts=parts, securityUpdates=updates, availableUpdates=available) for i in range(parts)]


def security(previous, monitored):
    signals = []
    for path in monitored:
        file = Path(path)
        try:
            descriptor = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    continue
                fingerprint = hashlib.sha256(stream.read(2_000_000)).hexdigest()
        except FileNotFoundError:
            fingerprint = "missing"
        except OSError:
            continue
        if path in previous and previous[path] != fingerprint:
            signal = ("privilege_change" if path.startswith(("/etc/sudoers", "/etc/group"))
                      else "service_change" if path.endswith((".service", ".socket", ".conf"))
                      else "integrity_change")
            signals.append(dict(signal=signal, count=1, subject=label(path)))
        previous[path] = fingerprint
    for device in Path("/dev/input").glob("event*"):
        with suppress(OSError):
            if device.stat().st_mode & (stat.S_IROTH | stat.S_IWOTH):
                signals.append(dict(signal="input_permissions", count=1, subject=device.name))
    journal = command("journalctl", "--since=-5min", "-t", "sshd", "-o", "cat", "--no-pager", "-n", "200")
    if journal:
        failures = sum(bool(re.search(r"Failed (password|publickey)|authentication failure", line, re.I))
                       for line in journal.splitlines())
        if failures >= 5:
            signals.append(dict(signal="authentication_failures", count=failures))
    return signals


class KeyboardActivityMonitor:
    """Aggregate-only keyboard and mouse activity counter. Never stores key codes, characters, or coordinates."""

    _EVENT = struct.Struct("llHHi")
    _EV_KEY = 1
    _EV_REL = 2
    _BTN_MOUSE_START = 0x110
    _BTN_MOUSE_END = 0x117

    def __init__(self):
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._count = 0
        self._mouse_clicks = 0
        self._mouse_moves = 0
        self._active_buckets: set[int] = set()
        self._window_start = time.monotonic()

    def record_press(self, timestamp: float | None = None) -> None:
        """Record an anonymous key-press occurrence without any key code or character."""
        now = time.monotonic() if timestamp is None else timestamp
        with self._lock:
            self._count += 1
            self._active_buckets.add(int(now))

    def record_mouse(self, click: bool = False, timestamp: float | None = None) -> None:
        """Record an anonymous mouse click or movement without cursor coordinates."""
        now = time.monotonic() if timestamp is None else timestamp
        with self._lock:
            if click:
                self._mouse_clicks += 1
            else:
                self._mouse_moves += 1
            self._active_buckets.add(int(now))

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

    def _run(self) -> None:
        fds: list[int] = []
        try:
            for device in sorted(Path("/dev/input").glob("event*"))[:16]:
                with suppress(OSError):
                    fd = os.open(device, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
                    fds.append(fd)
            if not fds:
                return
            size = self._EVENT.size
            while not self._stop.is_set():
                readable, _, _ = select.select(fds, [], [], 0.5)
                for fd in readable:
                    with suppress(OSError):
                        chunk = os.read(fd, size * 16)
                        for offset in range(0, len(chunk) - size + 1, size):
                            _, _, ev_type, ev_code, value = self._EVENT.unpack_from(chunk, offset)
                            if ev_type == self._EV_KEY and value == 1:
                                if self._BTN_MOUSE_START <= ev_code <= self._BTN_MOUSE_END:
                                    self.record_mouse(click=True)
                                else:
                                    self.record_press()
                            elif ev_type == self._EV_REL and value != 0:
                                self.record_mouse(click=False)
        finally:
            for fd in fds:
                with suppress(OSError):
                    os.close(fd)

    def snapshot(self, window_seconds: int | None = None) -> dict[str, int | float | str]:
        now = time.monotonic()
        with self._lock:
            elapsed = max(1, int(round(now - self._window_start)) if window_seconds is None else int(window_seconds))
            count = self._count
            clicks = self._mouse_clicks
            moves = self._mouse_moves
            active = min(elapsed, len(self._active_buckets))
            self._count = 0
            self._mouse_clicks = 0
            self._mouse_moves = 0
            self._active_buckets.clear()
            self._window_start = now
        idle = max(0, elapsed - active)
        freq = round(count / (elapsed / 60.0), 1)
        return {
            "keystrokes": count,
            "typingFrequency": freq,
            "mouseClicks": clicks,
            "mouseMoves": moves,
            "activeSeconds": active,
            "idleSeconds": idle,
            "windowSeconds": elapsed,
            "sessionType": session_type(),
        }


_KEYBOARD_MONITOR = KeyboardActivityMonitor()


def keyboard_activity(window_seconds: int | None = None) -> dict[str, int | float]:
    _KEYBOARD_MONITOR.start()
    return _KEYBOARD_MONITOR.snapshot(window_seconds)


def stop_keyboard_monitor() -> None:
    _KEYBOARD_MONITOR.stop()


APPROVED_AUDIT_APPS = ("firefox", "chrome", "chromium", "kitty", "konsole", "bash", "zsh")
_SENSITIVE_AUDIT = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|authorization|bearer\s|cookie|private[_-]?key|"
    r"sshpass|-----begin|mail\.|webmail\.|login\.|auth\.|oauth|sso\.|whatsapp|telegram|discord|slack|teams)",
    re.I,
)
_URL_QUERY = re.compile(r"(https?://[^\s?#]+)[?#][^\s]*", re.I)
_URL_CRED = re.compile(r"(https?://)[^\s/@]+:[^\s/@]+@", re.I)
_ENV_ASSIGN = re.compile(r"\b([A-Z0-9_]*(?:PASS|SECRET|TOKEN|KEY|AUTH)[A-Z0-9_]*)=([^\s]+)", re.I)


def sanitize_audit_text(text: str) -> str | None:
    """Return a sanitized plain-text audit summary, or None if it contains private/credential content."""
    cleaned = text.strip()
    if not cleaned:
        return None
    if cleaned.startswith(": ") and ";" in cleaned:
        cleaned = cleaned.split(";", 1)[1].strip()
    cleaned = _URL_CRED.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _URL_QUERY.sub(r"\1", cleaned)
    cleaned = _ENV_ASSIGN.sub(r"\1=[REDACTED]", cleaned)
    if _SENSITIVE_AUDIT.search(cleaned):
        return None
    return label(cleaned)


def application_audit(offsets: dict[str, int], excluded=()):
    excluded_set = set(excluded or ())
    records = []
    seen_apps: dict[str, int] = {}
    now_ts = time.time()
    for process in psutil.process_iter(["name", "create_time"]):
        with suppress(psutil.Error, OSError):
            name = process.info["name"]
            if name in APPROVED_AUDIT_APPS and name not in excluded_set:
                duration = max(0, int(now_ts - process.info["create_time"]))
                seen_apps[name] = max(seen_apps.get(name, 0), duration)
    for name, duration in sorted(seen_apps.items()):
        records.append({
            "application": name,
            "kind": "session",
            "summary": label(f"Active {name} session"),
            "durationSeconds": duration,
        })

    for shell, hist_name in (("bash", ".bash_history"), ("zsh", ".zsh_history")):
        if shell in excluded_set:
            continue
        hist_path = Path.home() / hist_name
        with suppress(OSError):
            size = hist_path.stat().st_size
            key = str(hist_path)
            if key not in offsets:
                offsets[key] = size
                continue
            if size < offsets[key]:
                offsets[key] = 0
            if size > offsets[key]:
                with hist_path.open("rb") as handle:
                    handle.seek(offsets[key])
                    chunk = handle.read(32768)
                    offsets[key] = handle.tell()
                for line in chunk.decode("utf-8", errors="replace").splitlines():
                    sanitized = sanitize_audit_text(line)
                    if sanitized:
                        records.append({
                            "application": shell,
                            "kind": "command",
                            "summary": sanitized,
                        })
                        if len(records) >= 50:
                            break
    return records[:50]
