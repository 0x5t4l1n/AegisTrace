#!/bin/sh
set -eu
root="$1"
install -d "$root/usr/lib/kernvigil" "$root/usr/bin"
python3 -m pip install --no-compile --no-deps --target "$root/usr/lib/kernvigil" dist/kernvigil-*.whl
rm -rf "$root/usr/lib/kernvigil/bin"
install -Dm755 packaging/launcher "$root/usr/bin/kernvigil"
install -Dm644 packaging/kernvigil.service "$root/usr/lib/systemd/system/kernvigil.service"
install -Dm644 packaging/kernvigil.sysusers "$root/usr/lib/sysusers.d/kernvigil.conf"
install -Dm644 packaging/kernvigil.tmpfiles "$root/usr/lib/tmpfiles.d/kernvigil.conf"
install -Dm644 LICENSE "$root/usr/share/licenses/kernvigil/LICENSE"
