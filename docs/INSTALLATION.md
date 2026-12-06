# Linux installation

Use a systemd-based release with Python 3.12 or later and psutil. Ubuntu 24.04+, a current Fedora or Arch release, or Debian with Python 3.12+ can run the agent. Older distributions may need a separately installed interpreter and the Python installation method.

Build a wheel with `python3 -m build`. Build a DEB with `sh packaging/build-deb.sh` after building the wheel. Install it with `sudo apt install ./dist/aegistrace_0.1.0_all.deb`. For Fedora, build the RPM from a source archive named `aegistrace-0.1.0.tar.gz` with a matching top-level directory and install it with `dnf install ./package.rpm`. For Arch, use the supplied PKGBUILD with the same local source archive, then install the package with `pacman -U`. For Python-only use, install the wheel in a dedicated virtual environment and provide an absolute path to its executable in a local copy of the systemd unit.

## Configure and enroll

1. Create a policy and a one-time enrollment code on the Endpoints page.
2. Run `sudo -u aegistrace aegistrace enroll --url https://your-worker.example --name workstation`. Enter the code at the prompt.
3. Review `aegistrace preview`. The local operator can run `sudo -u aegistrace aegistrace configure --enable system processes packages security --interval system=120 --monitor /etc/group`. The effective categories are the intersection of local and server policy. Process names must also appear in the server allowlist. Monitor only approved system paths.
4. Start the service with `sudo systemctl start aegistrace.service`, or use `sudo systemctl enable --now aegistrace.service` for startup at boot.

Use `sudo aegistrace status` to inspect the connection and collection policy, `sudo aegistrace diagnose` to inspect recent journal entries, and `sudo aegistrace stop` to stop collection. Use `sudo systemctl disable --now aegistrace.service` to stop collection across reboot. The Linux application is a CLI, and collection runs under a separate systemd service. No desktop display server access is needed.

To rotate credentials, choose **rotate endpoint** in Device Details. Run `sudo -u aegistrace aegistrace rotate` and enter the new credential. Rotation invalidates the old credential immediately.

## Uninstall

Revoke the endpoint and run `sudo aegistrace uninstall --confirm`, or disable and stop its unit and remove the package with `apt remove aegistrace`, `dnf remove aegistrace` or `pacman -R aegistrace`. If you want to erase its local credentials and queued telemetry, remove `/var/lib/aegistrace` after stopping the unit. Use **remove endpoint** in Device Details to delete associated cloud records. Administrative audit records stay subject to audit retention.

On desktops with Python Tk installed, `aegistrace window` opens the optional local enrollment, status, preview, and diagnostics interface. The window uses its launching account's existing permissions. Use the CLI for administrator-owned service configuration and uninstall. Closing the window does not stop the systemd service.

## Distribution update availability

APT uses a simulated upgrade and checks available security origin metadata. Fedora uses cached DNF upgrade and advisory queries. Arch uses `pacman -Qu` against locally available package metadata; security-specific counts are unavailable. The agent does not refresh package databases or install updates. Run package metadata refresh through normal system administration and keep Arch systems on their normal full-upgrade workflow.
