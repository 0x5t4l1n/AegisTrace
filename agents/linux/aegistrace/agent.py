import json
import os
import platform
import random
import socket
import sqlite3
import time
import uuid
from datetime import UTC, datetime
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import VERSION, collectors

CATEGORIES = {"system", "processes", "packages", "security"}
INTERVALS = {"heartbeat": 60, "system": 60, "processes": 300, "packages": 3600}
LIMIT = 500
BODY_LIMIT = 240_000


def validate_policy(data):
    if not isinstance(data, dict) or set(data) != {*INTERVALS, "enabled", "applications"}:
        raise ValueError("Invalid collection policy")
    for name, minimum in INTERVALS.items():
        if type(data[name]) is not int or not minimum <= data[name] <= 604800:
            raise ValueError("Invalid " + name + " interval")
    for name, maximum in (("enabled", 4), ("applications", 100)):
        values = data[name]
        if not isinstance(values, list) or len(values) > maximum or any(
            not isinstance(value, str) or not value.strip() or len(value) > 160 for value in values
        ):
            raise ValueError("Invalid " + name)
    if not set(data["enabled"]) <= CATEGORIES:
        raise ValueError("Unknown telemetry category")
    return data


def validate_url(value):
    url = urlsplit(value)
    loopback = url.scheme == "http" and url.hostname in {"127.0.0.1", "::1"}
    if (url.scheme != "https" and not loopback or not url.hostname or url.username is not None
            or url.query or url.fragment or url.path not in ("", "/")):
        raise ValueError("Enter an HTTPS API origin or a loopback development address")
    return value.rstrip("/")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(origin, route, payload=None, token=None):
    headers = {"Accept": "application/json", "User-Agent": f"AegisTrace-Agent/{VERSION}"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload, separators=(",", ":")).encode()
    if token:
        headers["Authorization"] = "Bearer " + token
    req = Request(validate_url(origin) + "/api/v1/" + route, data=body, headers=headers)
    with build_opener(NoRedirect()).open(req, timeout=20) as response:
        return json.loads(response.read(262144))


def write_state(path, value):
    temporary = path.with_name("." + path.name + "." + uuid.uuid4().hex)
    try:
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
            json.dump(value, handle, indent=2)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def envelope(category, data, observed=None):
    return dict(id=str(uuid.uuid4()), version=1, category=category, data=data,
                at=observed or datetime.now(UTC).isoformat().replace("+00:00", "Z"))


def enroll(directory, origin, code, name):
    path = directory / "agent.json"
    if path.exists():
        raise ValueError("An endpoint is already enrolled in this state directory")
    origin = validate_url(origin)
    distro = platform.freedesktop_os_release().get("PRETTY_NAME", "Linux")
    response = request(origin, "enroll", dict(code=code, name=name or socket.gethostname(),
                                             os=collectors.label(distro), agentVersion=VERSION))
    write_state(path, {**response, "origin": origin, "enabled": ["system"], "intervals": {}, "paths": []})


class Buffer:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS queue (seq INTEGER PRIMARY KEY, category TEXT, payload TEXT)")

    def append(self, events):
        with self.db:
            self.db.executemany("INSERT INTO queue(category,payload) VALUES(?,?)",
                                [(event["category"], json.dumps(event, ensure_ascii=True)) for event in events])
            self.db.execute("DELETE FROM queue WHERE seq IN (SELECT seq FROM queue ORDER BY seq DESC LIMIT -1 OFFSET ?)", (LIMIT,))

    def pending(self):
        self.purge_expired()
        size = 100
        for seq, payload in self.db.execute("SELECT seq,payload FROM queue ORDER BY seq LIMIT 20"):
            size += len(payload) + 1
            if size > BODY_LIMIT:
                break
            yield seq, json.loads(payload)

    def purge_expired(self):
        with self.db:
            self.db.execute("DELETE FROM queue WHERE julianday(json_extract(payload,'$.at'))<julianday('now','-7 days')")

    def complete(self, rows):
        with self.db:
            self.db.executemany("DELETE FROM queue WHERE seq=?", [(row[0],) for row in rows])


def run(directory):
    path = directory / "agent.json"
    queue = Buffer(directory / "telemetry.sqlite")
    tasks = {"system": collectors.system, "processes": collectors.processes,
             "packages": collectors.packages, "security": collectors.security}
    policy = None
    if not path.is_file():
        raise ValueError("Enrollment is required")
    heartbeat_at = retry_at = flush_at = 0
    failures = 0
    previous_token = None
    due = {}
    previous = {}
    clock_delta = time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic()
    while True:
        config = json.loads(path.read_text())
        allowed = set(config["enabled"])
        token, origin = config["token"], config["origin"]
        now = time.monotonic()
        if token != previous_token:
            policy = None
            heartbeat_at = retry_at = 0
            previous_token = token
        try:
            if now >= max(heartbeat_at, retry_at):
                candidate = validate_policy(request(origin, "device/heartbeat", {"agentVersion": VERSION}, token)["policy"])
                if policy is not None and candidate != policy and "security" in allowed and "security" in candidate["enabled"]:
                    queue.append([envelope("security", {"signal": "policy_change", "count": 1})])
                policy = candidate
                heartbeat_at = now + max(policy["heartbeat"], config["intervals"].get("heartbeat", 0))
                write_state(directory / "status.json", {"connected": True, "policy": policy, "version": VERSION,
                                                       "heartbeat": datetime.now(UTC).isoformat()})
            if policy:
                enabled = allowed.intersection(policy["enabled"])
                with queue.db:
                    queue.db.execute(
                        "DELETE FROM queue WHERE category NOT IN (SELECT value FROM json_each(?))",
                        (json.dumps(list(enabled)),),
                    )
                for category in enabled:
                    if now < due.get(category, 0):
                        continue
                    minimum = 300 if category == "security" else policy[category]
                    due[category] = now + max(minimum, config["intervals"].get(category, 0))
                    try:
                        args = {"processes": (policy["applications"],), "security": (previous, config["paths"])}
                        data = tasks[category](*args.get(category, ()))
                        items = data if category in ("security", "packages") else [data]
                        observed = datetime.now(UTC).isoformat().replace("+00:00", "Z")
                        queue.append([envelope(category, item, observed) for item in items])
                        if category == "system" and "security" in enabled:
                            delta = time.clock_gettime(time.CLOCK_BOOTTIME)-time.monotonic()
                            if delta-clock_delta > 2:
                                queue.append([envelope("security", {"signal": "suspend_resume", "count": 1})])
                            clock_delta = delta
                    except (OSError, ValueError, ArithmeticError) as error:
                        print(f"{category} collector unavailable ({type(error).__name__})", flush=True)
                        if "security" in enabled:
                            queue.append([envelope("security", {"signal": "health_failure", "count": 1, "subject": category})])
                if now >= max(retry_at, flush_at):
                    rows = list(queue.pending())
                    if rows:
                        try:
                            request(origin, "device/telemetry", {"events": [event for _, event in rows]}, token)
                        except HTTPError as error:
                            if error.code not in (400, 413, 415):
                                raise
                            if len(rows) == 1:
                                print("Server rejected a telemetry event", flush=True)
                            else:
                                for row in rows:
                                    try:
                                        request(origin, "device/telemetry", {"events": [row[1]]}, token)
                                    except HTTPError as item_error:
                                        if item_error.code not in (400, 413, 415):
                                            raise
                                        print("Server rejected a telemetry event", flush=True)
                        queue.complete(rows)
                        flush_at = now + 6
                    failures = 0
        except (OSError, ValueError, KeyError) as error:
            failures += 1
            retry_at = now + min(900, 2 ** min(failures, 9)) + random.random()
            if isinstance(error, HTTPError) and error.code == 429:
                retry_at = max(retry_at, now + 60)
            if isinstance(error, HTTPError) and error.code == 401:
                policy = None
            write_state(directory / "status.json", {"connected": False, "error": type(error).__name__, "version": VERSION})
        time.sleep(2)
