"""Optional local console. It uses the permissions of its launching user."""

import json
import subprocess
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from tkinter import ttk

from . import VERSION, agent, collectors


def launch(directory):
    root = tk.Tk()
    root.title(f"KernVigil {VERSION}")
    root.minsize(480, 430)
    panel = ttk.Frame(root, padding=16)
    panel.pack(fill="both", expand=True)
    panel.columnconfigure(1, weight=1)

    origin, name, code = tk.StringVar(), tk.StringVar(), tk.StringVar()
    for row, (caption, variable) in enumerate((
        ("Worker HTTPS origin", origin), ("Device name", name), ("One-time enrollment code", code),
    )):
        ttk.Label(panel, text=caption).grid(row=row, column=0, sticky="w", pady=4)
        ttk.Entry(panel, textvariable=variable, show="*" if variable is code else "").grid(
            row=row, column=1, sticky="ew", pady=4,
        )

    output = tk.Text(panel, height=15, wrap="word", state="disabled")
    output.grid(row=5, column=0, columnspan=2, sticky="nsew", pady=8)
    panel.rowconfigure(5, weight=1)
    buttons = ttk.Frame(panel)
    buttons.grid(row=4, column=0, columnspan=2, sticky="w")
    status = tk.StringVar(value="Open Status to inspect enrollment and service state.")
    ttk.Label(panel, textvariable=status, wraplength=440).grid(row=6, column=0, columnspan=2, sticky="w")
    pool = ThreadPoolExecutor(max_workers=1)
    controls = []

    def show(text):
        output.configure(state="normal")
        output.delete("1.0", tk.END)
        output.insert("1.0", text)
        output.configure(state="disabled")

    def submit(task):
        for control in controls:
            control.configure(state="disabled")
        status.set("Working…")
        future = pool.submit(task)

        def poll():
            if not future.done():
                root.after(100, poll)
                return
            try:
                show(future.result())
                status.set("Ready")
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                status.set(f"Operation unavailable ({type(error).__name__}). Check local permissions and API configuration.")
            finally:
                for control in controls:
                    control.configure(state="normal")

        root.after(100, poll)

    def enrollment():
        values = origin.get(), code.get(), name.get()
        code.set("")

        def enroll():
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            agent.enroll(directory, *values)
            return "Endpoint enrolled. Review the policy before starting the systemd service."

        submit(enroll)

    def connection():
        unit = subprocess.run(
            ["systemctl", "is-active", "kernvigil.service"],
            capture_output=True, text=True, timeout=8, check=False,
        ).stdout.strip()
        path = directory / "status.json"
        stored = path.read_text() if path.exists() else "No heartbeat status available in this state directory."
        return f"Systemd service: {unit or 'unavailable'}\n{stored}"

    def stop():
        subprocess.run(["systemctl", "stop", "kernvigil.service"], check=True, timeout=30)
        return connection()

    def diagnose():
        result = subprocess.run(
            ["journalctl", "-u", "kernvigil.service", "-n", "20", "--no-pager"],
            capture_output=True, text=True, timeout=8, check=True,
        )
        return result.stdout

    def inspect_telemetry():
        state_file = directory / "agent.json"
        status_file = directory / "status.json"
        state = json.loads(state_file.read_text()) if state_file.exists() else {}
        status = json.loads(status_file.read_text()) if status_file.exists() else {}
        return json.dumps({
            "sessionType": collectors.session_type(),
            "keyboardConsent": bool(state.get("keyboardConsent", False)),
            "localEnabled": state.get("enabled", []),
            "policy": status.get("policy"),
            "withinSchedule": status.get("withinSchedule"),
            "sampleSystem": collectors.system(),
        }, indent=2)

    for caption, action in [
        ("Enroll", enrollment),
        ("Status", lambda: submit(connection)),
        ("My Telemetry", lambda: submit(inspect_telemetry)),
        ("Preview", lambda: submit(lambda: json.dumps(collectors.system(), indent=2))),
        ("Diagnostics", lambda: submit(diagnose)),
        ("Stop service", lambda: submit(stop)),
    ]:
        control = ttk.Button(buttons, text=caption, command=action)
        control.pack(side="left", padx=(0, 6))
        controls.append(control)

    try:
        root.mainloop()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
