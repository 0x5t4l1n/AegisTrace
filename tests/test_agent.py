import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from kernvigil import collectors
from kernvigil.agent import LIMIT, Buffer, envelope, validate_policy, validate_url, within_schedule


class AgentTest(unittest.TestCase):
    def test_policy_is_data_only(self):
        policy = dict(heartbeat=60, system=60, processes=300, packages=86400, enabled=["system"], applications=[])
        self.assertEqual(validate_policy(policy), policy)
        with self.assertRaises(ValueError):
            validate_policy(dict(policy, command="test"))

    def test_remote_requires_https(self):
        for value in ("http://example.test", "https://user:pass@example.test", "https://example.test/debug"):
            with self.assertRaises(ValueError):
                validate_url(value)
        self.assertEqual(validate_url("https://example.test/"), "https://example.test")

    def test_queue_is_bounded_and_retries_same_identifiers(self):
        with tempfile.TemporaryDirectory() as directory:
            queue = Buffer(Path(directory) / "local.sqlite")
            queue.append([envelope("processes", []) for _ in range(LIMIT + 10)])
            self.assertEqual(queue.db.execute("SELECT count(*) FROM queue").fetchone()[0], LIMIT)
            rows = list(queue.pending())
            self.assertEqual(rows, list(queue.pending()))
            queue.complete(rows)
            self.assertEqual(queue.db.execute("SELECT count(*) FROM queue").fetchone()[0], LIMIT - len(rows))
            queue.db.close()

    def test_queue_purges_expired_events(self):
        with tempfile.TemporaryDirectory() as directory:
            queue = Buffer(Path(directory) / "local.sqlite")
            old_ts = (datetime.now(UTC) - timedelta(days=8)).isoformat().replace("+00:00", "Z")
            fresh_ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
            queue.append([
                envelope("system", {"cpu": 10}, observed=old_ts),
                envelope("system", {"cpu": 20}, observed=fresh_ts),
            ])
            rows = list(queue.pending())
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][1]["data"]["cpu"], 20)
            queue.db.close()

    def test_policy_rejects_invalid_intervals_and_categories(self):
        base = dict(heartbeat=60, system=60, processes=300, packages=86400, enabled=["system"], applications=[])
        with self.assertRaises(ValueError):
            validate_policy(dict(base, heartbeat=30))
        with self.assertRaises(ValueError):
            validate_policy(dict(base, enabled=["keystrokes"]))
        with self.assertRaises(ValueError):
            validate_policy(dict(base, applications=["app"] * 101))

    def test_system_collector_shape_and_bounds(self):
        data = collectors.system()
        for field in ("kernel", "cpuModel", "cpu", "memory", "swap", "disks", "uptime", "firewall", "services"):
            self.assertIn(field, data)
        self.assertGreaterEqual(data["cpu"], 0)
        self.assertLessEqual(data["memory"], 100)

    def test_processes_collector_filters_by_allowlist(self):
        items = collectors.processes(["definitely-not-a-real-process-name-xyz"])
        self.assertEqual(items, [])

    def test_processes_collector_caches_and_prunes_pid_reuse(self):
        class FakeProcess:
            def __init__(self, pid, create_time, name, cpu_values):
                self.info = {"name": name, "pid": pid, "create_time": create_time, "exe": "/usr/bin/" + name, "status": "running"}
                self._cpu = iter(cpu_values)

            def cpu_percent(self):
                return next(self._cpu)

            def memory_percent(self):
                return 1.5

        collectors._PROCESS_CACHE.clear()
        p1 = FakeProcess(4242, 100.0, "firefox", [0.0, 12.5])
        with patch.object(collectors.psutil, "process_iter", return_value=[p1]), patch.object(collectors, "command", return_value=None):
            first = collectors.processes(["firefox"])
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["cpu"], 12.5)
        self.assertIn((4242, 100.0), collectors._PROCESS_CACHE)

        p2 = FakeProcess(4242, 200.0, "firefox", [0.0, 3.0])
        with patch.object(collectors.psutil, "process_iter", return_value=[p2]), patch.object(collectors, "command", return_value=None):
            second = collectors.processes(["firefox"])
        self.assertEqual(second[0]["cpu"], 3.0)
        self.assertNotIn((4242, 100.0), collectors._PROCESS_CACHE)
        self.assertIn((4242, 200.0), collectors._PROCESS_CACHE)
        collectors._PROCESS_CACHE.clear()

    def test_security_collector_detects_file_integrity_and_sshd_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sudoers.d" / "test"
            target.parent.mkdir(parents=True)
            target.write_text("root ALL=(ALL) ALL\n")
            previous = {}
            with patch.object(collectors, "command", return_value=None):
                self.assertEqual(collectors.security(previous, [str(target)]), [])
            target.write_text("root ALL=(ALL) NOPASSWD:ALL\n")
            fake_journal = "\n".join(["Failed password for invalid user admin from 192.0.2.1"] * 5)
            with patch.object(collectors, "command", return_value=fake_journal):
                signals = collectors.security(previous, [str(target)])
            names = {item["signal"] for item in signals}
            self.assertIn("integrity_change", names)
            self.assertIn("authentication_failures", names)

    def test_keyboard_activity_monitor_is_aggregate_only(self):
        monitor = collectors.KeyboardActivityMonitor()
        monitor.record_press(100.1)
        monitor.record_press(100.4)
        monitor.record_press(102.2)
        monitor.record_mouse(click=True, timestamp=103.0)
        monitor.record_mouse(click=False, timestamp=103.5)
        snap = monitor.snapshot(window_seconds=60)
        self.assertEqual(snap["keystrokes"], 3)
        self.assertEqual(snap["mouseClicks"], 1)
        self.assertEqual(snap["mouseMoves"], 1)
        self.assertEqual(snap["activeSeconds"], 3)
        self.assertEqual(snap["idleSeconds"], 57)
        self.assertEqual(snap["typingFrequency"], 3.0)
        self.assertEqual(set(snap), {"keystrokes", "typingFrequency", "mouseClicks", "mouseMoves", "activeSeconds", "idleSeconds", "windowSeconds", "sessionType"})

    def test_policy_accepts_keyboard_activity_category(self):
        policy = dict(
            heartbeat=60, system=60, processes=300, packages=86400, keyboard=120,
            enabled=["system", "keyboard_activity"], applications=[],
            excludedApplications=["keepassxc"], schedule={"startHour": 9, "endHour": 18},
        )
        self.assertEqual(validate_policy(policy), policy)
        self.assertTrue(within_schedule(policy["schedule"], hour=10))
        self.assertFalse(within_schedule(policy["schedule"], hour=20))
        self.assertTrue(within_schedule({"startHour": 22, "endHour": 6}, hour=23))
        self.assertFalse(within_schedule({"startHour": 22, "endHour": 6}, hour=12))

    def test_processes_excludes_protected_applications(self):
        class FakeProcess:
            def __init__(self, pid, name):
                self.info = {"name": name, "pid": pid, "create_time": 100.0, "exe": "/usr/bin/" + name, "status": "running"}

            def cpu_percent(self):
                return 0.5

            def memory_percent(self):
                return 1.0

        with patch.object(collectors.psutil, "process_iter", return_value=[FakeProcess(1, "keepassxc"), FakeProcess(2, "code")]), \
                patch.object(collectors, "command", return_value=None):
            items = collectors.processes(["*"], excluded=["keepassxc"])
        self.assertEqual([item["name"] for item in items], ["code"])

    def test_sanitize_audit_text_redacts_secrets_and_drops_private_comms(self):
        self.assertEqual(collectors.sanitize_audit_text("git status"), "git status")
        self.assertEqual(
            collectors.sanitize_audit_text("curl https://docs.example.com/api?token=secret123#frag"),
            "curl https://docs.example.com/api",
        )
        self.assertIsNone(collectors.sanitize_audit_text("API_TOKEN=supersecret123 ./deploy.sh"))
        self.assertIsNone(collectors.sanitize_audit_text("echo my_password_is_123"))
        self.assertIsNone(collectors.sanitize_audit_text("open https://mail.example.com"))
        self.assertIsNone(collectors.sanitize_audit_text("open https://login.example.com/oauth"))

    def test_application_audit_collects_approved_sessions_and_sanitized_history(self):
        class FakeProc:
            def __init__(self, name):
                self.info = {"name": name, "create_time": 100.0}

        with tempfile.TemporaryDirectory() as home:
            hist = Path(home) / ".bash_history"
            hist.write_text("ls -la\n")
            offsets = {}
            with patch.object(collectors.Path, "home", return_value=Path(home)), \
                    patch.object(collectors.psutil, "process_iter", return_value=[FakeProc("firefox"), FakeProc("bash")]):
                first = collectors.application_audit(offsets, excluded=["firefox"])
            self.assertEqual([r["application"] for r in first], ["bash"])
            with hist.open("a") as fh:
                fh.write("git diff\nPASSWORD=secret ./auth.sh\n")
            with patch.object(collectors.Path, "home", return_value=Path(home)), \
                    patch.object(collectors.psutil, "process_iter", return_value=[FakeProc("bash")]):
                second = collectors.application_audit(offsets)
            summaries = [r["summary"] for r in second]
            self.assertIn("git diff", summaries)
            self.assertFalse(any("secret" in s for s in summaries))
