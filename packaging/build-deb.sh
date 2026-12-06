#!/bin/sh
set -eu
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
sh packaging/stage.sh "$stage"
version="$(sed 's/-rc\./~rc/' VERSION)"
mkdir -p "$stage/DEBIAN"
cat > "$stage/DEBIAN/control" <<META
Package: kernvigil
Version: $version
Architecture: all
Maintainer: KernVigil Contributors
Depends: python3 (>= 3.12), python3-psutil, systemd
Section: admin
Priority: optional
Description: KernVigil endpoint telemetry agent
META
cat > "$stage/DEBIAN/postinst" <<'SCRIPT'
#!/bin/sh
set -e
systemd-sysusers kernvigil.conf
systemd-tmpfiles --create kernvigil.conf
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
SCRIPT
cat > "$stage/DEBIAN/prerm" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now kernvigil.service
fi
SCRIPT
chmod 755 "$stage/DEBIAN" "$stage/DEBIAN/postinst" "$stage/DEBIAN/prerm"
dpkg-deb --root-owner-group --build "$stage" "dist/kernvigil_${version}_all.deb"
