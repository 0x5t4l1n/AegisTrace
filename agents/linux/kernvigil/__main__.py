import argparse
import getpass
import json
import os
import platform
import subprocess
from pathlib import Path

from . import VERSION, agent, collectors


def main():
    parser = argparse.ArgumentParser(prog="kernvigil")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--state", type=Path, default=Path(os.environ.get("STATE_DIRECTORY", "/var/lib/kernvigil")))
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("run", "status", "preview", "inspect", "diagnose", "stop", "rotate", "window"):
        actions.add_parser(name)
    uninstall = actions.add_parser("uninstall")
    uninstall.add_argument("--confirm", action="store_true", help="Remove the distribution package")
    enrollment = actions.add_parser("enroll")
    enrollment.add_argument("--url", required=True)
    enrollment.add_argument("--name")
    config = actions.add_parser("configure")
    config.add_argument("--enable", nargs="*", choices=sorted(agent.CATEGORIES), required=True)
    config.add_argument("--interval", action="append", default=[], metavar="CATEGORY=SECONDS")
    config.add_argument("--monitor", type=Path, action="append", default=[])
    config.add_argument("--keyboard-consent", action="store_true", help="Grant explicit consent for aggregate keyboard activity counts")
    config.add_argument("--revoke-keyboard-consent", action="store_true", help="Revoke keyboard activity monitoring consent")
    config.add_argument("--audit-consent", action="store_true", help="Grant explicit consent for sanitized approved-application audit records")
    config.add_argument("--revoke-audit-consent", action="store_true", help="Revoke application audit consent")
    args = parser.parse_args()
    os.umask(0o077)
    directory = args.state
    try:
        match args.action:
            case "enroll":
                directory.mkdir(parents=True, exist_ok=True, mode=0o700)
                agent.enroll(directory, args.url, getpass.getpass("Enrollment code: "), args.name)
                print("Endpoint enrolled. Start kernvigil.service after reviewing collection settings.")
            case "run":
                agent.run(directory)
            case "window":
                try:
                    from .window import launch
                except ImportError:
                    parser.exit(1, "Install the Python Tk package to use the optional window.\n")
                launch(directory)
            case "configure":
                path = directory / "agent.json"
                state = json.loads(path.read_text())
                intervals = {}
                for interval in args.interval:
                    category, value = interval.split("=", 1)
                    minimum = {**agent.INTERVALS, "security": 300, "keyboard": 60}.get(category)
                    if minimum is None or not minimum <= int(value) <= 604800:
                        raise ValueError("Invalid interval")
                    intervals[category] = int(value)
                paths = [item.resolve() for item in args.monitor]
                if len(paths) > 32 or any(not item.is_relative_to("/etc") or item == Path("/etc") for item in paths):
                    raise ValueError("Choose up to 32 system paths under /etc")
                if args.revoke_keyboard_consent:
                    state["keyboardConsent"] = False
                elif args.keyboard_consent:
                    print("NOTICE: KernVigil Keyboard Activity Monitoring collects ONLY aggregate counts "
                          "(keystroke count, typing frequency, active and idle duration). "
                          "It never records typed characters, key codes, passwords, or private communications.")
                    if input("Grant explicit consent to enable aggregate keyboard activity monitoring? [y/N]: ").strip().lower() not in {"y", "yes"}:
                        raise ValueError("Keyboard activity monitoring consent declined")
                    state["keyboardConsent"] = True
                if "keyboard_activity" in args.enable and not state.get("keyboardConsent", False):
                    raise ValueError("Explicit --keyboard-consent is required before enabling keyboard_activity")
                if args.revoke_audit_consent:
                    state["auditConsent"] = False
                elif args.audit_consent:
                    print("NOTICE: KernVigil Enterprise Application Audit records sanitized plain-text activity "
                          "only for approved browsers and terminals (firefox, chrome, chromium, kitty, konsole, bash, zsh). "
                          "Passwords, tokens, private communications, and raw keystrokes are excluded.")
                    if input("Grant explicit consent to enable sanitized application audit? [y/N]: ").strip().lower() not in {"y", "yes"}:
                        raise ValueError("Application audit consent declined")
                    state["auditConsent"] = True
                if "application_audit" in args.enable and not state.get("auditConsent", False):
                    raise ValueError("Explicit --audit-consent is required before enabling application_audit")
                state.update(enabled=args.enable, intervals=intervals, paths=list(map(str, paths)))
                agent.write_state(path, state)
            case "rotate":
                path = directory / "agent.json"
                state = json.loads(path.read_text())
                token = getpass.getpass("New device credential: ").strip()
                agent.request(state["origin"], "device/policy", token=token)
                state["token"] = token
                agent.write_state(path, state)
            case "preview":
                print(json.dumps(collectors.system(), indent=2))
            case "inspect":
                state = json.loads((directory / "agent.json").read_text()) if (directory / "agent.json").exists() else {}
                status = json.loads((directory / "status.json").read_text()) if (directory / "status.json").exists() else {}
                report = {
                    "version": VERSION,
                    "sessionType": collectors.session_type(),
                    "keyboardConsent": bool(state.get("keyboardConsent", False)),
                    "auditConsent": bool(state.get("auditConsent", False)),
                    "localEnabled": state.get("enabled", []),
                    "activePolicy": status.get("policy"),
                    "withinSchedule": status.get("withinSchedule"),
                    "lastHeartbeat": status.get("heartbeat"),
                    "sampleSystem": collectors.system(),
                }
                print(json.dumps(report, indent=2))
            case "status" | "diagnose":
                print("KernVigil", VERSION)
                subprocess.run(["systemctl", "is-active", "kernvigil.service"], check=False)
                if (directory / "status.json").exists():
                    print((directory / "status.json").read_text())
                if args.action == "diagnose":
                    subprocess.run(["journalctl", "-u", "kernvigil.service", "-n", "20", "--no-pager"], check=False)
            case "stop":
                subprocess.run(["systemctl", "stop", "kernvigil.service"], check=True)
            case "uninstall":
                if not args.confirm or os.geteuid() != 0:
                    raise ValueError("Uninstallation requires an administrator and --confirm")
                subprocess.run(["systemctl", "disable", "--now", "kernvigil.service"], check=True)
                info = platform.freedesktop_os_release()
                family = {info.get("ID", ""), *info.get("ID_LIKE", "").split()}
                manager = (
                    ["apt-get", "remove", "kernvigil"] if family & {"debian", "ubuntu"}
                    else ["dnf", "remove", "kernvigil"] if family & {"fedora", "rhel"}
                    else ["pacman", "-R", "kernvigil"] if "arch" in family else None
                )
                if manager is None:
                    raise ValueError("Remove the agent using the original package manager")
                subprocess.run(manager, check=True)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"KernVigil operation failed ({type(error).__name__}). Check local permissions, service status, and API configuration.\n")


if __name__ == "__main__":
    main()
