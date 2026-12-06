"""Run against a local Wrangler instance with the default policy and a fresh D1 migration."""

import argparse
import json
import subprocess
import sys
import sqlite3
import threading
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
from unittest.mock import patch
from urllib.error import HTTPError

import psutil

from aegistrace import agent

ORIGIN = "http://127.0.0.1:8787"


def admin(route, data=None, post=False):
    request = Request(
        ORIGIN + "/api/v1/admin/" + route,
        data=json.dumps(data).encode() if data else None,
        headers={"Content-Type": "application/json", "Origin": ORIGIN},
        method="POST" if post else "GET",
    )
    with urlopen(request, timeout=10) as result:
        return json.load(result)


class NetworkGate(BaseHTTPRequestHandler):
    offline = threading.Event()

    def do_POST(self):
        self.forward()

    def do_GET(self):
        self.forward()

    def forward(self):
        if self.offline.is_set():
            self.send_error(503)
            return
        length = int(self.headers.get("Content-Length", 0))
        req = Request(ORIGIN + self.path, method=self.command,
                      data=self.rfile.read(length) if length else None,
                      headers={name: self.headers[name] for name in ("Authorization", "Content-Type") if name in self.headers})
        try:
            result = urlopen(req, timeout=5)
        except HTTPError as error:
            result = error
        with result:
            self.send_response(result.code)
            self.send_header("Content-Type", result.headers.get("Content-Type", "application/json"))
            self.end_headers()
            self.wfile.write(result.read())

    def log_message(self, *_):
        pass


def wait_for(predicate, timeout):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if predicate():
            return
        time.sleep(.25)
    raise RuntimeError("Timed out waiting for agent state")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true")
    options = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", 0), NetworkGate) as gate, tempfile.TemporaryDirectory() as tmp:
        thread = threading.Thread(target=gate.serve_forever, daemon=True)
        thread.start()
        proxy = "http://127.0.0.1:" + str(gate.server_port)
        directory = Path(tmp)
        code = admin("enrollment", {"policyId": "default"}, True)["code"]
        with patch.object(agent.platform, "freedesktop_os_release", return_value={"PRETTY_NAME": "Synthetic Linux"}):
            agent.enroll(directory, proxy, code, "Synthetic Linux integration")
        endpoint = json.loads((directory / "agent.json").read_text())["id"]
        child = """
from pathlib import Path
from sys import argv
from aegistrace import agent
agent.collectors.system = lambda: dict(kernel="synthetic", cpuModel="synthetic", cpu=20, memory=30, swap=0,
    temperature=None, disks=[], readBytes=0, writeBytes=0, sentBytes=0, receivedBytes=0, uptime=60,
    battery=None, firewall="unavailable", services=[])
agent.run(Path(argv[1]))
"""
        process = subprocess.Popen([sys.executable, "-c", child, tmp])
        try:
            def records():
                return admin("endpoints/" + endpoint)["system"]

            wait_for(records, 12)
            assert json.loads(records()[0]["body"])["cpu"] == 20
            assert json.loads((directory / "status.json").read_text())["connected"] is True
            print("Agent enrollment, heartbeat and synthetic telemetry passed", flush=True)
            if options.offline:
                tracked = psutil.Process(process.pid)
                cpu_start = sum(tracked.cpu_times()[:2])
                start = time.monotonic()
                NetworkGate.offline.set()

                def buffered():
                    status = json.loads((directory / "status.json").read_text())
                    with sqlite3.connect(directory / "telemetry.sqlite") as database:
                        return not status["connected"] and database.execute("SELECT count(*) FROM queue").fetchone()[0] > 0

                wait_for(buffered, 80)
                assert len(records()) == 1
                NetworkGate.offline.clear()
                wait_for(lambda: len(records()) >= 2, 20)
                elapsed = time.monotonic() - start
                cpu_seconds = sum(tracked.cpu_times()[:2]) - cpu_start
                rss_mib = tracked.memory_info().rss / 2**20
                print(f"Outage buffered and recovered. {elapsed:.1f}s elapsed, {cpu_seconds:.3f}s CPU, {rss_mib:.1f} MiB RSS at recovery.", flush=True)
        finally:
            process.terminate()
            process.wait(timeout=10)
            admin("endpoints/" + endpoint + "/remove", post=True)


if __name__ == "__main__":
    main()
