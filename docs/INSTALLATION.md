# Linux installation

Use a systemd-based release with Python 3.12 or later and psutil. Ubuntu 24.04+, a current Fedora or Arch release, or Debian with Python 3.12+ can run the agent. Older distributions may need a separately installed interpreter and the Python installation method.

Install directly from PyPI ([kernvigil on PyPI](https://pypi.org/project/kernvigil/1.0.0rc2/)) in a dedicated virtual environment:

```sh
python3 -m venv .venv
.venv/bin/pip install kernvigil==1.0.0rc2
.venv/bin/kernvigil --version
```

Or build from source: build a wheel with `python3 -m build`. Build a DEB with `sh packaging/build-deb.sh` after building the wheel. Install it with `sudo apt install ./dist/kernvigil_1.0.0~rc2_all.deb`. For Fedora, build the RPM from `dist/kernvigil-1.0.0rc2.tar.gz` (`rpmbuild -bb packaging/kernvigil.spec`) and install it with `sudo dnf install ./kernvigil-1.0.0~rc2-1.*.noarch.rpm`. For Arch, use `packaging/PKGBUILD` with `makepkg -si`. For Python-only use, install the wheel (`pip install kernvigil-1.0.0rc2-py3-none-any.whl`) in a dedicated virtual environment.

### Verification Status
- **Verified**: Python wheel/sdist, DEB, RPM, and Arch package builds (CI), plus unprivileged Fedora CLI enrollment, telemetry, `inspect`, and `keyboard_activity` (`input` group).
- **Requires target-host root validation**: System-wide `dnf`/`apt`/`pacman` package installation and `systemctl enable --now kernvigil.service` across reboots.

## KernVigil Admin Installation

```sh
# From source (http://127.0.0.1:8080, set KERNVIGIL_ADMIN_PORT to customize)
npm ci && npm run build && npm run admin

# Or via Docker / GHCR (v1.0.0-rc.2)
docker run -d --name kernvigil-admin -p 127.0.0.1:8080:8080 \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -v kernvigil-admin-state:/state ghcr.io/0x5t4l1n/kernvigil:v1.0.0-rc.2
```

## Configure and enroll

1. Create a policy and a one-time enrollment code on the Endpoints page.
2. Run `sudo -u kernvigil kernvigil enroll --url https://your-worker.example --name workstation`. Enter the code at the prompt.
3. Review `kernvigil preview`. The local operator can run `sudo -u kernvigil kernvigil configure --enable system processes packages security --interval system=120 --monitor /etc/group`. The effective categories are the intersection of local and server policy. Process names must also appear in the server allowlist. Monitor only approved system paths.
4. Start the service with `sudo systemctl start kernvigil.service`, or use `sudo systemctl enable --now kernvigil.service` for startup at boot.

Use `sudo kernvigil status` to inspect the connection and collection policy, `sudo kernvigil diagnose` to inspect recent journal entries, and `sudo kernvigil stop` to stop collection. Use `sudo systemctl disable --now kernvigil.service` to stop collection across reboot. The Linux application is a CLI, and collection runs under a separate systemd service. No desktop display server access is needed.

To rotate credentials, choose **rotate endpoint** in Device Details. Run `sudo -u kernvigil kernvigil rotate` and enter the new credential. Rotation invalidates the old credential immediately.

## Uninstall

Revoke the endpoint and run `sudo kernvigil uninstall --confirm`, or disable and stop its unit and remove the package with `apt remove kernvigil`, `dnf remove kernvigil` or `pacman -R kernvigil`. If you want to erase its local credentials and queued telemetry, remove `/var/lib/kernvigil` after stopping the unit. Use **remove endpoint** in Device Details to delete associated cloud records. Administrative audit records stay subject to audit retention.

On desktops with Python Tk installed, `kernvigil window` opens the optional local enrollment, status, preview, and diagnostics interface. The window uses its launching account's existing permissions. Use the CLI for administrator-owned service configuration and uninstall. Closing the window does not stop the systemd service.

## Distribution update availability

APT uses a simulated upgrade and checks available security origin metadata. Fedora uses cached DNF upgrade and advisory queries. Arch uses `pacman -Qu` against locally available package metadata; security-specific counts are unavailable. The agent does not refresh package databases or install updates. Run package metadata refresh through normal system administration and keep Arch systems on their normal full-upgrade workflow.
