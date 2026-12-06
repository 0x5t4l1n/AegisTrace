import hashlib
import os
import re
import shutil
import stat
import subprocess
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


def processes(applications):
    items = []
    seen = set()
    for process in psutil.process_iter(["name", "pid", "create_time", "exe", "status"]):
        with suppress(psutil.Error, OSError):
            info = process.info
            if info["name"] not in applications:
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
                              service=state if state in ("active", "inactive") else "unavailable"))
            if len(items) == 100:
                break
    for stale in [key for key in _PROCESS_CACHE if key not in seen]:
        _PROCESS_CACHE.pop(stale, None)
    return items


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
